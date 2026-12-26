"""Self-service cloud control plane; no local administrator-token routes."""
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlsplit
import re
import os
import secrets
from uuid import UUID

from cryptography.fernet import InvalidToken
from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from typing import Literal
from pydantic import StrictInt,BaseModel,Field,StrictBool,StrictStr

from .config import Config, private_file
from .provider import GitHubProvider, ProviderUnavailable, authorization_url
from .store import CloudStore, EnrollmentConflict, WorkspaceDenied, now
from .teams import permitted
from .queue import QueueUnavailable
from .google import GoogleConfig,GoogleProvider
from .languages import enabled_languages,language

WEB=Path(__file__).parent/'web'
OPAQUE=re.compile(r'[A-Za-z0-9_-]{43,100}')


class RepositorySelection(BaseModel):
    repository_ids:list[StrictStr]=Field(min_length=1,max_length=50)
    pr_checks_enabled:StrictBool=False


class TeamCreate(BaseModel):
    name:StrictStr=Field(min_length=1,max_length=100)


class TeamInvite(BaseModel):
    github_login:StrictStr=Field(min_length=1,max_length=39)
    role:Literal['admin','analyst','viewer']


class InviteAccept(BaseModel):
    code:StrictStr=Field(min_length=43,max_length=100)


class MemberRole(BaseModel):
    role:Literal['admin','analyst','viewer']


class PullRequestSettings(BaseModel):
    enabled:StrictBool


class PolicySettings(BaseModel):
    profile:Literal["standard","strict"]
    revision:StrictInt=Field(ge=1,le=1000000)



def create_app(config=None,store=None,provider=None,google_provider=None):
    config=config or Config.from_env()
    store=store or CloudStore(private_file('CG_CLOUD_DATABASE_DSN_FILE'))
    provider=provider or GitHubProvider(config)
    if google_provider is None and os.environ.get("CG_CLOUD_GOOGLE_CLIENT_ID"):
        google_provider=GoogleProvider(GoogleConfig(os.environ["CG_CLOUD_GOOGLE_CLIENT_ID"],
            private_file("CG_CLOUD_GOOGLE_CLIENT_SECRET_FILE"),config.origin))
    app=FastAPI(title='ChainGuard Cloud',docs_url=None,redoc_url=None,openapi_url=None)
    app.add_middleware(TrustedHostMiddleware,allowed_hosts=[urlsplit(config.origin).hostname])

    @app.middleware('http')
    async def harden(request,call_next):
        response=await call_next(request)
        response.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff',
              'X-Frame-Options':'DENY','Referrer-Policy':'no-referrer',
              'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"})
        if not config.development:
            response.headers['Strict-Transport-Security']='max-age=31536000'
        return response

    def cookie(response,name,value,age):
        response.set_cookie(name,value,max_age=age,secure=not config.development,httponly=True,samesite='lax',path='/')

    def clear(response,name):
        response.delete_cookie(name,secure=not config.development,httponly=True,samesite='lax',path='/')

    def present(request,name):
        value=request.cookies.get(name,'')
        return value if OPAQUE.fullmatch(value) else None

    @app.exception_handler(WorkspaceDenied)
    async def workspace_denied(request,exc):
        return JSONResponse({'detail':str(exc)},status_code=403)

    @app.exception_handler(EnrollmentConflict)
    async def enrollment_conflict(request,exc):
        return JSONResponse({'detail':str(exc)},status_code=409)

    def authenticated(request:Request):
        raw=present(request,config.session_cookie)
        principal=store.session(raw) if raw else None
        if not principal:
            raise HTTPException(401,'Sign in to your workspace')
        actor=principal['workspace_id']
        supplied=request.headers.get('x-cg-workspace')
        # Browser evidence downloads are ordinary links and need an explicit scope.
        if request.method=='GET' and request.url.path.endswith('/evidence'):
            query=request.query_params.get('workspace')
            if supplied and query and supplied!=query:raise HTTPException(400,'Conflicting workspace selection')
            supplied=supplied or query
        principal={**principal,'actor_id':actor,'role':'owner','workspace_type':'personal','workspace_name':'Personal workspace'}
        if supplied:
            try:workspace=UUID(supplied)
            except ValueError:raise HTTPException(400,'Invalid workspace selection')
            if workspace!=actor:
                access=store.workspace_access(actor,workspace)
                if not access:raise HTTPException(403,'Workspace access unavailable')
                principal.update(workspace_id=workspace,role=access['role'],workspace_type=access['kind'],workspace_name=access['name'])
        return principal

    def scope(principal):
        return {'actor':principal['actor_id']} if principal['workspace_type']=='team' else {}

    def require(capability):
        def authorized(principal=Depends(authenticated)):
            if not permitted(principal['role'],capability):raise HTTPException(403,'Insufficient workspace role')
            return principal
        return authorized

    manager=require('manage')
    scanner=require('scan')
    owner=require('owner')

    def require_team(principal):
        if principal['workspace_type']!='team':raise HTTPException(400,'Select a team workspace')

    def same_origin(request:Request):
        if request.headers.get('origin')!=config.origin:
            raise HTTPException(403,'Invalid request origin')

    def public_repo(repo):
        return {**repo,'id':str(repo['id']),'installation_id':str(repo['installation_id'])}

    def github_token(principal):
        try:
            return config.cipher.decrypt(bytes(principal['github_credential'])).decode()
        except InvalidToken:
            raise HTTPException(401,'Sign in again')

    def authorized_repositories(principal,admin=False):
        if not principal.get("github_credential"):return []
        try:
            if principal['workspace_type']=='team':
                return provider.repositories(github_token(principal),require_admin=admin)
            return provider.repositories(github_token(principal))
        except ProviderUnavailable:
            raise HTTPException(502,'GitHub authorization or discovery unavailable; sign in again if access changed')

    @app.get('/healthz')
    def health():
        return {'status':'ok','plane':'cloud-control'}

    @app.get('/readyz')
    def readiness():
        if not store.ready():raise HTTPException(503,'Database unavailable')
        return {'status':'ready'}


    def start_oauth(kind,link_session=None):
        state,browser,verifier=(secrets.token_urlsafe(48) for _ in range(3))
        if kind.startswith('google'):
            if not google_provider:raise HTTPException(503,'Google sign-in is not configured')
            url=google_provider.authorization_url(state,verifier)
        else:
            url=authorization_url(config,state,verifier)
        store.create_attempt(state,browser,config.cipher.encrypt(verifier.encode()),kind,link_session)
        response=JSONResponse({'url':url}) if link_session else RedirectResponse(url,status_code=303)
        cookie(response,config.oauth_cookie,browser,600)
        return response

    @app.get('/api/auth/providers')
    def providers():
        return {'github':True,'google':google_provider is not None}

    @app.get('/auth/github')
    def login():
        return start_oauth('github-login')

    @app.get('/auth/google')
    def login_google():
        return start_oauth('google-login')

    @app.post('/api/auth/github/link',dependencies=[Depends(same_origin)])
    def link_github(request:Request,principal=Depends(authenticated)):
        return start_oauth('github-link',present(request,config.session_cookie))

    @app.post('/api/auth/google/link',dependencies=[Depends(same_origin)])
    def link_google(request:Request,principal=Depends(authenticated)):
        return start_oauth('google-link',present(request,config.session_cookie))

    def complete(request,state,code,provider_name):
        browser=present(request,config.oauth_cookie)
        if not browser or not OPAQUE.fullmatch(state) or not re.fullmatch(r'[A-Za-z0-9._~+/-]{1,2048}',code):
            raise HTTPException(400,'Invalid authorization callback')
        previous=present(request,config.session_cookie)
        flow=store.consume_flow(state,browser,provider_name,previous)
        if flow is None:
            raise HTTPException(400,'Expired or invalid authorization attempt')
        try:
            verifier=config.cipher.decrypt(bytes(flow['verifier'])).decode()
            session=secrets.token_urlsafe(48)
            encrypted=None
            if provider_name=='github':
                identity,login,token,ttl=provider.exchange(code,verifier)
                encrypted=config.cipher.encrypt(token.encode())
            else:
                if not google_provider:raise ProviderUnavailable('Google sign-in disabled')
                identity,login=google_provider.exchange(code,verifier)
                ttl=3600
            expiry=now()+timedelta(seconds=ttl)
            if flow['flow_kind'].endswith('-link'):
                store.link_identity(previous,provider_name,identity,login,session,encrypted,expiry)
            elif provider_name=='github':
                store.create_session(identity,login,session,encrypted,expiry,previous=previous)
            else:
                store.google_session(identity,login,session,expiry,previous=previous)
        except (InvalidToken,ProviderUnavailable):
            raise HTTPException(502,'Provider authorization failed; restart sign-in')
        except EnrollmentConflict as exc:
            raise HTTPException(409,str(exc))
        response=RedirectResponse('/',status_code=303)
        cookie(response,config.session_cookie,session,ttl)
        clear(response,config.oauth_cookie)
        return response

    @app.get('/auth/github/callback')
    def callback(request:Request,state:str='',code:str=''):
        return complete(request,state,code,'github')

    @app.get('/auth/google/callback')
    def google_callback(request:Request,state:str='',code:str=''):
        return complete(request,state,code,'google')

    @app.get('/api/me')
    def me(principal=Depends(authenticated)):
        return {'workspace_id':str(principal['workspace_id']),'github_login':principal.get('github_login'),'google_email':principal.get('google_email'),
                'github_authorized':bool(principal.get('github_credential')),
                'workspace_type':principal['workspace_type'],'workspace_name':principal['workspace_name'],'role':principal['role'],'personal_workspace_id':str(principal['actor_id']),'checks_enabled':os.environ.get('CG_CLOUD_CHECKS_ENABLED')=='1','install_url':'https://github.com/apps/'+config.app_slug+'/installations/new'}

    @app.get('/api/workspaces')
    def workspaces(principal=Depends(authenticated)):
        return {'workspaces':store.workspaces(principal['actor_id'])}

    @app.post('/api/workspaces',status_code=201,dependencies=[Depends(same_origin)])
    def create_team(body:TeamCreate,principal=Depends(authenticated)):
        name=body.name.strip()
        if not name or any(ord(c)<32 or ord(c)==127 for c in name):raise HTTPException(400,'Invalid workspace name')
        if not principal.get('github_credential'):raise HTTPException(403,'Connect GitHub before creating a team')
        return store.create_team(principal['actor_id'],name)

    @app.post('/api/workspaces/join',dependencies=[Depends(same_origin)])
    def join_team(body:InviteAccept,principal=Depends(authenticated)):
        if not principal.get('github_credential') or not OPAQUE.fullmatch(body.code):
            raise HTTPException(403,'Connect GitHub and enter a valid invitation')
        return store.accept_invite(principal['actor_id'],body.code)

    @app.get('/api/team')
    def team(principal=Depends(authenticated)):
        require_team(principal)
        workspace,actor=principal['workspace_id'],principal['actor_id']
        invites=store.team_invites(workspace,actor) if principal['role']=='owner' else []
        return {'members':store.team_members(workspace,actor),
                'invitations':[{**x,'target_github_id':str(x['target_github_id'])} for x in invites],
                'activity':store.team_activity(workspace,actor)}

    @app.post('/api/team/invitations',status_code=201,dependencies=[Depends(same_origin)])
    def team_invite(body:TeamInvite,principal=Depends(owner)):
        require_team(principal)
        if not principal.get('github_credential'):raise HTTPException(403,'Connect GitHub first')
        try:target=provider.resolve_user(github_token(principal),body.github_login)
        except ProviderUnavailable as exc:raise HTTPException(404,'GitHub user unavailable') from exc
        token=secrets.token_urlsafe(48)
        expiry=store.invite(principal['workspace_id'],principal['actor_id'],target,body.role,token)
        return {'code':token,'expires_at':expiry,'github_login':target['login'],'role':body.role}

    @app.delete('/api/team/invitations/{target}',dependencies=[Depends(same_origin)])
    def cancel_invite(target:int,principal=Depends(owner)):
        require_team(principal)
        if not 0<target<2**63 or not store.revoke_invite(principal['workspace_id'],principal['actor_id'],target):
            raise HTTPException(404,'Invitation unavailable')
        return {'state':'revoked'}

    @app.patch('/api/team/members/{member}',dependencies=[Depends(same_origin)])
    def change_member(member:UUID,body:MemberRole,principal=Depends(owner)):
        require_team(principal)
        if not store.update_member(principal['workspace_id'],principal['actor_id'],member,body.role):
            raise HTTPException(404,'Member unavailable or immutable owner')
        return {'role':body.role}

    @app.delete('/api/team/members/{member}',dependencies=[Depends(same_origin)])
    def remove_member(member:UUID,principal=Depends(owner)):
        require_team(principal)
        if not store.update_member(principal['workspace_id'],principal['actor_id'],member):
            raise HTTPException(404,'Member unavailable or immutable owner')
        return {'state':'removed'}

    @app.post('/api/logout',dependencies=[Depends(same_origin)])
    def logout(request:Request):
        raw=present(request,config.session_cookie)
        if raw:
            store.logout(raw)
        response=JSONResponse({'status':'signed_out'})
        clear(response,config.session_cookie)
        return response

    @app.get('/api/repositories/available')
    def available(principal=Depends(authenticated)):
        return {'repositories':[public_repo(x) for x in authorized_repositories(principal,admin=True)] if permitted(principal['role'],'manage') else []}

    @app.get('/api/repositories')
    def repositories(principal=Depends(authenticated)):
        # Fresh user-access-token intersection; never expose stale enrollment data after access loss.
        accessible={x['id']:x for x in authorized_repositories(principal)}
        enrolled=store.list_repositories(principal['workspace_id'],**scope(principal))
        result=[]
        for row in enrolled:
            current=accessible.get(row['github_repository_id'])
            if current and current['installation_id']==row['github_installation_id']:
                result.append({**public_repo(current),'connected_at':row['connected_at'],'accessible':True,'pr_checks_enabled':row.get('pr_checks_enabled',False),'default_monitor_enabled':row.get('default_monitor_enabled',False),'policy_profile':row.get('policy_profile','standard'),'policy_revision':row.get('policy_revision',1)})
            elif principal['workspace_type']=='personal' or permitted(principal['role'],'manage'):
                result.append({'id':str(row['github_repository_id']),'accessible':False,'connected_at':row['connected_at']})
        enrolled_ids={str(row['github_repository_id']) for row in enrolled}
        return {'repositories':result,'available':[public_repo(x) for x in accessible.values() if str(x['id']) not in enrolled_ids and permitted(principal['role'],'manage') and (principal['workspace_type']=='personal' or x.get('admin'))]}

    @app.post('/api/repositories/connect',status_code=201,dependencies=[Depends(same_origin)])
    def connect_selection(selection:RepositorySelection,principal=Depends(manager)):
        ids=selection.repository_ids
        if any(not re.fullmatch(r'[1-9][0-9]{0,18}',value) or int(value)>=2**63 for value in ids) or len(set(ids))!=len(ids):
            raise HTTPException(400,'Invalid repository selection')
        accessible={str(repo['id']):repo for repo in authorized_repositories(principal,admin=True)}
        if any(value not in accessible for value in ids):
            raise HTTPException(404,'One or more selected repositories are unavailable; refresh GitHub access')
        selected=[accessible[value] for value in ids]
        try:store.enroll_many(principal['workspace_id'],selected,selection.pr_checks_enabled,**scope(principal))
        except EnrollmentConflict as exc:raise HTTPException(409,str(exc)) from exc
        return {'repositories':[public_repo(repo) for repo in selected],'state':'connected','pr_checks_enabled':selection.pr_checks_enabled}

    def enrolled_repo(principal,repo_id,admin=False):
        match=next((x for x in authorized_repositories(principal,admin=admin) if x['id']==repo_id),None)
        if match is None or not any(row['github_repository_id']==repo_id and row['github_installation_id']==match['installation_id']
            for row in store.list_repositories(principal['workspace_id'],**scope(principal))):
            raise HTTPException(404,'Connected repository not available')
        return match

    @app.post('/api/repositories/{repo_id}/pr-checks',dependencies=[Depends(same_origin)])
    def pr_settings(repo_id:int,settings:PullRequestSettings,principal=Depends(manager)):
        match=enrolled_repo(principal,repo_id,admin=True)
        if not store.set_pr_checks(principal['workspace_id'],match,settings.enabled,**scope(principal)):
            raise HTTPException(404,'Connected repository not available')
        return {'enabled':settings.enabled}

    @app.post('/api/repositories/{repo_id}/default-monitor',dependencies=[Depends(same_origin)])
    def default_monitor(repo_id:int,settings:PullRequestSettings,principal=Depends(manager)):
        match=enrolled_repo(principal,repo_id,admin=True)
        if not store.set_default_monitor(principal['workspace_id'],match,settings.enabled,**scope(principal)):
            raise HTTPException(404,'Connected repository not available')
        return {'enabled':settings.enabled}

    @app.post('/api/repositories/{repo_id}/policy',status_code=202,dependencies=[Depends(same_origin)])
    def repository_policy(repo_id:int,settings:PolicySettings,principal=Depends(manager)):
        match=enrolled_repo(principal,repo_id,admin=True)
        try:
            head=provider.default_head(github_token(principal),match)
            return store.change_policy(principal['workspace_id'],match,settings.profile,settings.revision,head,**scope(principal))
        except ProviderUnavailable as exc:raise HTTPException(502,'Default branch lookup failed') from exc
        except QueueUnavailable as exc:raise HTTPException(409,str(exc)) from exc

    @app.get('/api/repositories/{repo_id}/pull-requests')
    def pull_requests(repo_id:int,principal=Depends(authenticated)):
        match=enrolled_repo(principal,repo_id)
        try:return {'pull_requests':provider.pull_requests(github_token(principal),match)}
        except ProviderUnavailable as exc:raise HTTPException(502,'Pull requests unavailable; verify GitHub App access') from exc

    @app.post('/api/repositories/{repo_id}/pull-requests/{number}/scan',status_code=202,dependencies=[Depends(same_origin)])
    def scan_pull_request(repo_id:int,number:int,principal=Depends(scanner)):
        match=enrolled_repo(principal,repo_id)
        try:
            pr=provider.pull_request(github_token(principal),match,number)
            if not pr:raise HTTPException(409,'Only open same-repository pull requests are supported')
            return store.schedule_pr(principal['workspace_id'],match,pr,**scope(principal))
        except ProviderUnavailable as exc:raise HTTPException(502,'Pull request head lookup unavailable') from exc
        except QueueUnavailable as exc:raise HTTPException(409,str(exc)) from exc

    @app.post('/api/repositories/{repo_id}',status_code=201,dependencies=[Depends(same_origin)])
    def enroll(repo_id:int,principal=Depends(manager)):
        match=next((x for x in authorized_repositories(principal,admin=True) if x['id']==repo_id),None)
        if match is None:
            raise HTTPException(404,'Repository not available for enrollment')
        try:
            store.enroll(principal['workspace_id'],match,**scope(principal))
        except EnrollmentConflict as exc:
            raise HTTPException(409,str(exc)) from exc
        return {'repository':public_repo(match),'state':'connected','scanning_enabled':True}

    @app.delete('/api/repositories/{repo_id}',dependencies=[Depends(same_origin)])
    def disconnect(repo_id:int,principal=Depends(manager)):
        if not 0<repo_id<2**63 or not store.disconnect(principal['workspace_id'],repo_id,**scope(principal)):
            raise HTTPException(404,'Repository not found')
        return {'state':'disconnected'}

    @app.post('/api/repositories/{repo_id}/scan',status_code=202,dependencies=[Depends(same_origin)])
    def manual_scan(repo_id:int,principal=Depends(scanner)):
        match=next((x for x in authorized_repositories(principal) if x['id']==repo_id),None)
        if match is None:
            raise HTTPException(404,'Repository not available')
        try:
            commit=provider.default_head(github_token(principal),match)
            return store.schedule(principal['workspace_id'],match,commit,**scope(principal))
        except ProviderUnavailable:
            raise HTTPException(502,'Default branch lookup failed')
        except QueueUnavailable as exc:
            raise HTTPException(409,str(exc))

    def accessible_ids(principal,admin=False):
        return {x['id']:x['installation_id'] for x in authorized_repositories(principal,admin=admin)}

    def public_scan(row):
        return {**row,'id':str(row['id']),'github_repository_id':str(row['github_repository_id']),
                'github_installation_id':str(row['github_installation_id'])}

    @app.get('/api/posture')
    def posture(principal=Depends(authenticated)):
        return store.posture(principal['workspace_id'],accessible_ids(principal),**scope(principal))

    @app.get('/api/repositories/{repo_id}/vulnerabilities')
    def repository_vulnerabilities(repo_id:int,principal=Depends(authenticated)):
        if not 0<repo_id<2**63:raise HTTPException(404,'Repository not found')
        history=store.vulnerability_history(principal['workspace_id'],repo_id,accessible_ids(principal),**scope(principal))
        if history is None:raise HTTPException(404,'Repository not found')
        return history

    @app.get('/api/scans')
    def scans(principal=Depends(authenticated)):
        return {'scans':[public_scan(row) for row in store.list_scans(principal['workspace_id'],accessible_ids(principal),**scope(principal))]}

    @app.get('/api/scans/{identifier}')
    def scan_detail(identifier:UUID,principal=Depends(authenticated)):
        row=store.get_scan(principal['workspace_id'],identifier,accessible_ids(principal),**scope(principal))
        if row is None:
            raise HTTPException(404,'Scan not found')
        from .queue import retryable_scan,resolvable_scan
        from ..resolution import configured_image
        return {**public_scan(row),'retry_available':permitted(principal['role'],'scan') and retryable_scan(row),
                'resolution_available':bool(configured_image()) and permitted(principal['role'],'manage') and resolvable_scan(row)}

    @app.post('/api/scans/{identifier}/retry',status_code=202,dependencies=[Depends(same_origin)])
    def retry_scan(identifier:UUID,principal=Depends(scanner)):
        try:
            row=store.retry_scan(principal['workspace_id'],identifier,accessible_ids(principal),**scope(principal))
        except QueueUnavailable as exc:
            raise HTTPException(409,str(exc)) from exc
        if row is None:raise HTTPException(404,'Scan not found')
        return row

    @app.post('/api/scans/{identifier}/resolve-dependencies',status_code=202,dependencies=[Depends(same_origin)])
    def resolve_dependencies(identifier:UUID,consent:bool=False,principal=Depends(manager)):
        from ..resolution import configured_image
        if not configured_image():raise HTTPException(503,'Python dependency resolver is not configured')
        if not consent:raise HTTPException(400,'Explicit consent to public registry dependency resolution is required')
        try:
            row=store.resolve_scan(principal['workspace_id'],identifier,accessible_ids(principal,admin=True),**scope(principal))
        except QueueUnavailable as exc:
            raise HTTPException(409,str(exc)) from exc
        if row is None:raise HTTPException(404,'Scan not found')
        return row

    @app.get('/api/scans/{identifier}/dependency-inventory')
    def dependency_inventory(identifier:UUID,principal=Depends(authenticated)):
        from hashlib import sha256
        from ..resolution import validate_pins
        row=store.get_scan(principal['workspace_id'],identifier,accessible_ids(principal),**scope(principal))
        result=(row or {}).get('result') or {}
        candidate=result.get('dependency_resolution') or {}
        pins=candidate.get('pins')
        if not result.get('signed_evidence') or candidate.get('state')!='scanned' or not isinstance(pins,str):
            raise HTTPException(404,'Scanned candidate inventory unavailable')
        try:
            valid=validate_pins(pins.encode())==pins and sha256(pins.encode()).hexdigest()==candidate.get('pins_sha256')
        except ValueError:
            valid=False
        if not valid:raise HTTPException(409,'Candidate evidence integrity check failed')
        return PlainTextResponse(pins,headers={'Content-Disposition':'attachment; filename="requirements.txt"'})

    @app.get('/api/scans/{identifier}/evidence')
    def scan_evidence(identifier:UUID,principal=Depends(authenticated)):
        row=store.get_scan(principal['workspace_id'],identifier,accessible_ids(principal),**scope(principal))
        envelope=(row.get('result') or {}).get('signed_evidence') if row else None
        if not envelope:
            raise HTTPException(404,'Signed evidence unavailable')
        return JSONResponse(envelope,headers={'Content-Disposition':f'attachment; filename="assessment-{identifier}.json"'})

    ai_enabled=os.environ.get('CG_CLOUD_AI_ENABLED')=='1'
    publish_enabled=ai_enabled and os.environ.get('CG_CLOUD_AI_PUBLISH')=='1'
    ai_provider=os.environ.get('CG_AI_PROVIDER','openai')

    @app.get('/api/scans/{identifier}/remediations')
    def remediations(identifier:UUID,principal=Depends(authenticated)):
        rows=store.remediations(principal['workspace_id'],identifier,accessible_ids(principal),**scope(principal))
        if rows is None:raise HTTPException(404,'Scan not found')
        can_manage=permitted(principal['role'],'manage')
        if principal['workspace_type']=='team' and can_manage:
            can_manage=store.get_scan(principal['workspace_id'],identifier,accessible_ids(principal,admin=True),**scope(principal)) is not None
        return {'enabled':ai_enabled and can_manage,'publish_enabled':publish_enabled and can_manage,'provider':ai_provider,'languages':enabled_languages(),'runtime_tests':os.environ.get('CG_AI_RUNTIME_TESTS')=='1','proposals':rows}

    @app.post('/api/scans/{identifier}/remediations',status_code=202,dependencies=[Depends(same_origin)])
    def request_remediation(identifier:UUID,finding_index:int,consent:bool=False,retry:bool=False,principal=Depends(manager)):
        if not ai_enabled:raise HTTPException(503,'AI remediation is not enabled')
        if not consent:raise HTTPException(400,'Explicit source-sharing and AI processing consent required')
        try:
            row=store.request_remediation(principal['workspace_id'],identifier,finding_index,accessible_ids(principal,admin=True),retry=retry,**scope(principal))
        except QueueUnavailable as exc:
            raise HTTPException(409,str(exc))
        if row is None:raise HTTPException(404,'Scan not found')
        return row

    @app.post('/api/scans/{identifier}/remediations/{task}/publish',status_code=202,dependencies=[Depends(same_origin)])
    def approve_remediation(identifier:UUID,task:UUID,proposal_sha256:str,approve:bool=False,principal=Depends(manager)):
        if not publish_enabled:raise HTTPException(503,'Draft publication is not enabled')
        if not approve or not re.fullmatch(r'[0-9a-f]{64}',proposal_sha256):
            raise HTTPException(400,'Explicit approval of the reviewed proposal digest required')
        if not store.approve_remediation(principal['workspace_id'],identifier,task,proposal_sha256,accessible_ids(principal,admin=True),**scope(principal)):
            raise HTTPException(409,'Proposal unavailable, changed, or another remediation is active')
        return {'status':'publish_queued'}

    @app.get('/api/operations')
    def operations(principal=Depends(authenticated)):
        return store.operations(principal['workspace_id'],accessible_ids(principal),**scope(principal))

    @app.get('/api/audit')
    def audit(principal=Depends(authenticated)):
        events=store.audit(principal['workspace_id'],**scope(principal))
        if principal['workspace_type']=='team':
            allowed=accessible_ids(principal)
            events=[event for event in events if event['repository_id'] in allowed]
        return {'events':[{**event,'repository_id':str(event['repository_id'])} for event in events]}

    @app.get('/')
    def index():
        return FileResponse(WEB/'index.html')

    app.mount('/assets',StaticFiles(directory=WEB),name='assets')
    return app
