#!/usr/bin/env python3
"""Idempotent local cloud workspace launcher for WSL/Linux; operator use only."""
from pathlib import Path
import argparse
import getpass
import fcntl
import hashlib
import json
import os
import re
import secrets
import shlex
import socket
import signal
import subprocess
import sys
import time
from urllib.request import build_opener, ProxyHandler

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))

from chainguard.cloud.config import Config
from chainguard.cloud.languages import RUNTIME_ENV,RUNTIME_IMAGES
from chainguard.evidence import generate
from cryptography.fernet import Fernet

ROLES=('cg_runtime','cg_ingress','cg_worker','cg_remediator','cg_discovery')
MIGRATIONS=('001-control-plane.sql','002-scan-pipeline.sql','003-identity-linking.sql','004-remediation.sql','005-remediation-retry.sql','006-scan-retry.sql','007-github-workflow.sql','008-repository-policy.sql','009-manual-rescan.sql','010-posture-index.sql','011-default-monitor.sql','012-team-workspaces.sql','013-operations.sql','014-dependency-resolution.sql')
SCANNER_ENV=('CG_SEMGREP_IMAGE','CG_GITLEAKS_IMAGE','CG_TRIVY_IMAGE','CG_TRIVY_CACHE','CG_PYTHON_RESOLVER_IMAGE')
TAG='postgres:17.12'
IMAGE=re.compile(r'(?:docker\.io/library/)?postgres@sha256:[a-f0-9]{64}')


def private_value(directory,name,create):
    path=directory/name
    if not path.exists():
        value=create()
        if not value or '\n' in value or '\r' in value:
            raise RuntimeError(f'Invalid value for {name}')
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,'w') as stream:stream.write(value+'\n')
    if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
        raise RuntimeError(f'Unsafe configuration file: {name}')
    return path.read_text().strip()


def docker(*args,env=None):
    return subprocess.check_output(['docker',*args],cwd=ROOT,text=True,env=env).strip()


def image_digest(directory):
    def resolve():
        print('Resolving approved PostgreSQL developer image...',flush=True)
        docker('pull',TAG)
        refs=json.loads(docker('image','inspect',TAG,'--format','{{json .RepoDigests}}'))
        match=next((x for x in refs if IMAGE.fullmatch(x)),None)
        if not match:raise RuntimeError('No valid PostgreSQL image digest')
        return match
    value=private_value(directory,'postgres-image',resolve)
    if not IMAGE.fullmatch(value):
        raise RuntimeError('Invalid persisted PostgreSQL digest')
    return value


def migrate(admin_dsn,role_credentials):
    import psycopg
    from psycopg import sql
    with psycopg.connect(admin_dsn,connect_timeout=10) as conn:
        with conn.transaction():
            conn.execute('SELECT pg_advisory_xact_lock(126446812)')
            conn.execute("""CREATE TABLE IF NOT EXISTS public.cg_schema_migrations
                (name text PRIMARY KEY, sha256 text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())""")
            for role,credential in role_credentials.items():
                existing=conn.execute('SELECT rolsuper,rolbypassrls,rolcreatedb,rolcreaterole,rolcanlogin FROM pg_roles WHERE rolname=%s',(role,)).fetchone()
                if not existing:
                    conn.execute(sql.SQL('CREATE ROLE {} LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD {}').format(
                        sql.Identifier(role),sql.Literal(credential)))
                elif any(existing[:4]) or not existing[4]:
                    raise RuntimeError('Existing runtime database role is unsafe')
            for name in MIGRATIONS:
                body=(ROOT/'deploy'/'cloud'/name).read_text()
                digest=hashlib.sha256(body.encode()).hexdigest()
                existing=conn.execute('SELECT sha256 FROM public.cg_schema_migrations WHERE name=%s',(name,)).fetchone()
                if existing:
                    if existing[0]!=digest:raise RuntimeError('Applied migration was changed; create a new migration')
                    continue
                lines=body.splitlines()
                if lines.count('BEGIN;')!=1 or lines.count('COMMIT;')!=1:
                    raise RuntimeError('Migration transaction boundary invalid')
                # Apply schema changes and record checksum in one owner transaction.
                conn.execute('\n'.join(x for x in lines if x not in ('BEGIN;','COMMIT;')))
                conn.execute('INSERT INTO public.cg_schema_migrations VALUES(%s,%s,now())',(name,digest))


def database_port(directory,requested):
    from psycopg.conninfo import conninfo_to_dict
    existing=directory/'cg_runtime-dsn'
    stored=None
    if existing.exists():
        stored=int(conninfo_to_dict(private_value(directory,'cg_runtime-dsn',lambda:''))['port'])
    port=requested if requested is not None else (stored if stored is not None else 5433)
    if not 1024<=port<=65535 or port in (8001,8002,8003) or (stored is not None and port!=stored):
        raise RuntimeError('Invalid database port or mismatched persisted database configuration')
    return port


def provider_credentials(provider,model,groq_key,worker_enabled):
    from chainguard.cloud.config import private_file
    from chainguard.cloud.repair_model import operator_config
    if provider not in ('openai','ollama','groq'):raise RuntimeError('Unsupported AI provider')
    key_path=os.environ.get('CG_AI_API_KEY_FILE')
    env_key=groq_key if provider=='groq' else None
    enabled=bool(worker_enabled and model and (provider=='ollama' or env_key or key_path))
    if not enabled:return False,{}
    credential=env_key or (private_file('CG_AI_API_KEY_FILE') if provider in ('openai','groq') else None)
    operator_config(provider,model,credential)
    # Temporary environment credential takes precedence over any stale file path.
    if env_key:return True,{'GROQ_API_KEY':env_key}
    if provider in ('openai','groq'):return True,{'CG_AI_API_KEY_FILE':str(Path(key_path).expanduser().resolve())}
    return True,{}



class StartupCheckError(RuntimeError):
    pass


def load_scanner_configuration(path):
    """Read only allowlisted literal assignments; never execute a shell file."""
    path=Path(path).expanduser()
    if not path.exists():return
    if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
        raise StartupCheckError('Scanner configuration file must be private (mode 0600)')
    if path.stat().st_size>8192:raise StartupCheckError('Scanner configuration is too large')
    values={}
    for line in path.read_text().splitlines():
        parts=shlex.split(line,comments=True)
        if not parts:continue
        if parts[0]=='export':parts=parts[1:]
        if len(parts)!=1 or '=' not in parts[0]:raise StartupCheckError('Scanner configuration requires literal assignments')
        key,value=parts[0].split('=',1)
        if key not in SCANNER_ENV or key in values:raise StartupCheckError('Unknown or duplicate scanner setting')
        if key=='CG_TRIVY_CACHE':
            value=value.replace('${HOME}',str(Path.home())).replace('$HOME',str(Path.home()))
            value=str(Path(value).expanduser())
        if not value or '$' in value or '`' in value or '\n' in value:raise StartupCheckError('Invalid scanner setting')
        values[key]=value
    for key,value in values.items():os.environ.setdefault(key,value)


def configure_ai(groq_key,enable_prs=False):
    # A temporary Groq credential implies Groq only when provider is unspecified.
    # No credential, provider, or model is silently substituted when explicitly configured.
    if groq_key and not os.environ.get('CG_AI_PROVIDER'):
        os.environ['CG_AI_PROVIDER']='groq'
    if os.environ.get('CG_AI_PROVIDER')=='groq':
        os.environ.setdefault('CG_AI_MODEL','openai/gpt-oss-120b')
    if enable_prs:os.environ['CG_CLOUD_AI_PUBLISH']='1'


def scanner_preflight():
    from chainguard.external import IMAGE as PINNED_IMAGE
    for key in SCANNER_ENV[:3]:
        image=os.environ.get(key,'')
        if not PINNED_IMAGE.fullmatch(image):
            raise StartupCheckError(f'{key} missing or not digest-pinned; configure approved scanner images')
        try:docker('image','inspect',image,'--format','{{.Id}}')
        except (OSError,subprocess.SubprocessError) as exc:
            raise StartupCheckError(f'{key} image unavailable; verify Docker Desktop and pull the approved digest') from exc
    resolver=os.environ.get('CG_PYTHON_RESOLVER_IMAGE')
    if resolver:
        if not PINNED_IMAGE.fullmatch(resolver):raise StartupCheckError('CG_PYTHON_RESOLVER_IMAGE must be digest-pinned')
        try:docker('image','inspect',resolver,'--format','{{.Id}}')
        except (OSError,subprocess.SubprocessError) as exc:
            raise StartupCheckError('Python resolver image unavailable; pull the configured digest') from exc
    cache=os.environ.get('CG_TRIVY_CACHE')
    if not cache or not (Path(cache)/'db'/'trivy.db').is_file():
        raise StartupCheckError('Trivy vulnerability database missing; provision the approved offline cache')
    print('Scanner preflight: approved local images and Trivy database present.',flush=True)


def runtime_preflight():
    from chainguard.external import IMAGE
    for key in dict.fromkeys(RUNTIME_IMAGES.values()):
        image=os.environ.get(key)
        if not image:continue
        if not IMAGE.fullmatch(image):raise StartupCheckError(f'{key} must be an approved digest-pinned image')
        try:docker('image','inspect',image,'--format','{{.Id}}')
        except (OSError,subprocess.SubprocessError) as exc:
            raise StartupCheckError(f'{key} image unavailable; provision the approved image') from exc
    if os.environ.get('CG_AI_RUNTIME_TESTS')=='1' and not any(os.environ.get(key) for key in ('CG_AI_PYTHON_IMAGE','CG_AI_JAVASCRIPT_IMAGE')):
        raise StartupCheckError('Functional tests require an approved Python or JavaScript runtime image')


def check_listener(port):
    # Do not terminate an unrelated service or start database setup over an occupied port.
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        try:sock.bind(('127.0.0.1',port))
        except OSError as exc:raise StartupCheckError(f'Port {port} is already in use; stop the existing ChainGuard instance or other listener') from exc


def service_ready(port=8002):
    try:
        # Never route a loopback health probe through an inherited proxy.
        opener=build_opener(ProxyHandler({}))
        with opener.open(f'http://127.0.0.1:{port}/readyz',timeout=2) as response:
            return response.status==200 and json.load(response).get('status')=='ready'
    except (OSError,ValueError,TypeError,AttributeError):return False


def database_backup(directory,destination):
    """Private, no-overwrite pg_dump of the existing developer database."""
    config_directory(directory)
    destination=Path(destination).expanduser().absolute()
    if not destination.parent.is_dir() or destination.exists() or destination.is_symlink():
        raise StartupCheckError('Backup destination must be a new file in an existing private directory')
    if destination.parent.stat().st_mode & 0o077:
        raise StartupCheckError('Backup directory must be private (mode 0700)')
    port=database_port(directory,None)
    env={k:v for k,v in os.environ.items() if k in ('PATH','HOME','DOCKER_HOST','DOCKER_CONTEXT','XDG_RUNTIME_DIR')}
    if not (directory/'postgres-image').is_file():raise StartupCheckError('Initialize the cloud database before backing it up')
    env.update(CG_CLOUD_CONFIG_DIR=str(directory),CG_CLOUD_POSTGRES_IMAGE=image_digest(directory),CG_CLOUD_POSTGRES_PORT=str(port))
    # Compose finds the existing container; it never creates, migrates or stops a service.
    container=docker('compose','--project-name','chainguard-cloud-dev','-f','deploy/cloud/compose.dev.yml','ps','-q','postgres',env=env)
    if not re.fullmatch(r'[a-f0-9]{12,64}',container):raise StartupCheckError('Existing PostgreSQL container is not running')
    fd=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,'wb') as stream:
            subprocess.run(['docker','exec',container,'pg_dump','--format=custom','--username=postgres','--dbname=cg_cloud'],
                stdout=stream,stderr=subprocess.DEVNULL,check=True,timeout=300,env=env)
            stream.flush();os.fsync(stream.fileno())
        if destination.stat().st_size==0:raise StartupCheckError('Backup is empty')
    except BaseException:
        destination.unlink(missing_ok=True)
        raise
    print('Private database backup saved. Store configuration/signing keys separately; test restore on a disposable database.',flush=True)


def config_directory(directory):
    directory.mkdir(mode=0o700,parents=True,exist_ok=True)
    if directory.is_symlink() or directory.stat().st_mode & 0o077:
        raise StartupCheckError('Configuration directory must be private (mode 0700)')


def launch_lock(directory):
    config_directory(directory)
    lease=os.fdopen(os.open(directory/'launcher.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600),'a')
    try:
        if os.fstat(lease.fileno()).st_mode & 0o077:raise StartupCheckError('Launcher lock must be private')
        fcntl.flock(lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError as exc:
        lease.close()
        raise StartupCheckError('ChainGuard is already running with this configuration') from exc
    except Exception:
        lease.close()
        raise
    return lease


def bootstrap(directory,args,groq_key=None):
    from psycopg.conninfo import make_conninfo
    from chainguard.cloud.store import CloudStore
    from chainguard.cloud.queue import IngressStore,WorkerStore,DiscoveryStore
    from chainguard.cloud.remediation_queue import RemediationStore
    config_directory(directory)
    key=Path(args.github_key).expanduser().resolve()
    if not key.is_file() or key.stat().st_mode & 0o077:
        raise RuntimeError('Existing GitHub App private key must be mode 0600')
    app_id=private_value(directory,'app-id',lambda:args.app_id or input('GitHub App numeric ID: ').strip())
    if not re.fullmatch(r'[0-9]{1,20}',app_id):raise RuntimeError('Invalid App ID')
    slug=private_value(directory,'app-slug',lambda:args.app_slug or input('GitHub App slug: ').strip())
    client_id=private_value(directory,'client-id',lambda:args.client_id or input('GitHub App OAuth client ID: ').strip())
    client_credential=private_value(directory,'github-client-secret',lambda:getpass.getpass('GitHub App OAuth client secret (hidden): '))
    encryption=private_value(directory,'encryption-key',lambda:Fernet.generate_key().decode())
    Config('http://127.0.0.1:8002',client_id,client_credential,slug,Fernet(encryption.encode()),True)
    private_value(directory,'webhook-secret',lambda:secrets.token_urlsafe(48))
    admin=private_value(directory,'postgres-admin',lambda:secrets.token_urlsafe(36))
    role_credentials={role:private_value(directory,role+'-credential',lambda:secrets.token_urlsafe(36)) for role in ROLES}
    port=database_port(directory,args.db_port)
    env=dict(os.environ,CG_CLOUD_CONFIG_DIR=str(directory),CG_CLOUD_POSTGRES_IMAGE=image_digest(directory),CG_CLOUD_POSTGRES_PORT=str(port))
    docker('compose','--project-name','chainguard-cloud-dev','-f','deploy/cloud/compose.dev.yml','up','-d','--wait',env=env)
    dsn=dict(host='127.0.0.1',port=port,dbname='cg_cloud')
    migrate(make_conninfo(**dsn,user='postgres',password=admin),role_credentials)
    stores=(CloudStore,IngressStore,WorkerStore,RemediationStore,DiscoveryStore)
    for role,store in zip(ROLES,stores):
        expected=make_conninfo(**dsn,user=role,password=role_credentials[role])
        actual=private_value(directory,role+'-dsn',lambda:expected)
        if actual!=expected:raise RuntimeError('Stored database DSN differs from the local deployment')
        store(actual)
    private,public=directory/'assessment-key.pem',directory/'assessment-public.pem'
    if not private.exists() and not public.exists():generate(private,public)
    if not private.is_file() or not public.is_file():raise RuntimeError('Incomplete assessment keypair')
    print('Database initialized and runtime roles verified. Cloud assessment keypair ready.',flush=True)
    values={
        'CG_CLOUD_DEV':'1','CG_CLOUD_ORIGIN':'http://127.0.0.1:8002','CG_CLOUD_GITHUB_APP_SLUG':slug,
        'CG_CLOUD_GITHUB_CLIENT_ID':client_id,'CG_CLOUD_GITHUB_CLIENT_SECRET_FILE':str(directory/'github-client-secret'),
        'CG_CLOUD_ENCRYPTION_KEY_FILE':str(directory/'encryption-key'),'CG_CLOUD_DATABASE_DSN_FILE':str(directory/'cg_runtime-dsn'),
        'CG_CLOUD_INGRESS_DSN_FILE':str(directory/'cg_ingress-dsn'),'CG_CLOUD_WORKER_DSN_FILE':str(directory/'cg_worker-dsn'),
        'CG_CLOUD_DISCOVERY_DSN_FILE':str(directory/'cg_discovery-dsn'),
        'CG_CLOUD_CHECKS_ENABLED':'1' if getattr(args,'enable_checks',False) or os.environ.get('CG_CLOUD_CHECKS_ENABLED')=='1' else '0',
        'CG_CLOUD_WEBHOOK_SECRET_FILE':str(directory/'webhook-secret'),'CG_GITHUB_APP_ID':app_id,
        'CG_GITHUB_PRIVATE_KEY_FILE':str(key),'CG_CLOUD_EVIDENCE_PRIVATE_KEY_FILE':str(private),
        'CG_CLOUD_EVIDENCE_PUBLIC_KEY_FILE':str(public)
    }
    if os.environ.get('CG_CLOUD_GOOGLE_CLIENT_ID'):
        from chainguard.cloud.google import GoogleConfig
        from chainguard.cloud.config import private_file
        GoogleConfig(os.environ['CG_CLOUD_GOOGLE_CLIENT_ID'],private_file('CG_CLOUD_GOOGLE_CLIENT_SECRET_FILE'),values['CG_CLOUD_ORIGIN'])
        values.update(CG_CLOUD_GOOGLE_CLIENT_ID=os.environ['CG_CLOUD_GOOGLE_CLIENT_ID'],CG_CLOUD_GOOGLE_CLIENT_SECRET_FILE=os.environ['CG_CLOUD_GOOGLE_CLIENT_SECRET_FILE'])
    provider=os.environ.get('CG_AI_PROVIDER','openai')
    enabled,ai_secret=provider_credentials(provider,os.environ.get('CG_AI_MODEL'),groq_key,not args.no_worker)
    values.update(CG_CLOUD_AI_ENABLED='1' if enabled else '0',
                  CG_CLOUD_AI_PUBLISH='1' if enabled and os.environ.get('CG_CLOUD_AI_PUBLISH')=='1' else '0',
                  CG_AI_PROVIDER=provider)
    if enabled:
        repair_private,repair_public=directory/'remediation-key.pem',directory/'remediation-public.pem'
        if not repair_private.exists() and not repair_public.exists():generate(repair_private,repair_public)
        if not repair_private.is_file() or not repair_public.is_file():raise RuntimeError('Incomplete remediation keypair')
        values.update(CG_CLOUD_REMEDIATION_PRIVATE_KEY_FILE=str(repair_private),
                      CG_CLOUD_REMEDIATION_PUBLIC_KEY_FILE=str(repair_public))
        values.update(CG_AI_MODEL=os.environ['CG_AI_MODEL'],
            CG_CLOUD_REMEDIATOR_DSN_FILE=str(directory/'cg_remediator-dsn'),**ai_secret)
        print('AI remediation provider: '+provider+' / '+values['CG_AI_MODEL'],flush=True)
    values.update({k:os.environ[k] for k in RUNTIME_ENV if k in os.environ})
    return values


def role_env(common,values,keys):
    # Only the role-specific paths are exposed; don't inherit unrelated credentials.
    return {**common,**{k:values[k] for k in keys}}


def supervise(values,with_worker,with_ingress):
    common={k:v for k,v in os.environ.items() if k in ('PATH','HOME','LANG','LC_ALL','PYTHONPATH','DOCKER_HOST',
        'DOCKER_CONTEXT','XDG_RUNTIME_DIR','CG_SEMGREP_IMAGE','CG_GITLEAKS_IMAGE','CG_TRIVY_IMAGE','CG_TRIVY_CACHE','CG_PYTHON_RESOLVER_IMAGE')}
    api_keys=('CG_CLOUD_DEV','CG_CLOUD_ORIGIN','CG_CLOUD_GITHUB_APP_SLUG','CG_CLOUD_GITHUB_CLIENT_ID',
              'CG_CLOUD_GITHUB_CLIENT_SECRET_FILE','CG_CLOUD_ENCRYPTION_KEY_FILE','CG_CLOUD_DATABASE_DSN_FILE',
              'CG_CLOUD_AI_ENABLED','CG_CLOUD_AI_PUBLISH','CG_AI_PROVIDER','CG_CLOUD_CHECKS_ENABLED')
    api_keys+=tuple(k for k in ('CG_CLOUD_GOOGLE_CLIENT_ID','CG_CLOUD_GOOGLE_CLIENT_SECRET_FILE',*RUNTIME_ENV) if k in values)
    worker_keys=('CG_CLOUD_WORKER_DSN_FILE','CG_GITHUB_APP_ID','CG_GITHUB_PRIVATE_KEY_FILE',
                 'CG_CLOUD_EVIDENCE_PRIVATE_KEY_FILE','CG_CLOUD_EVIDENCE_PUBLIC_KEY_FILE','CG_CLOUD_CHECKS_ENABLED')
    ingress_keys=('CG_CLOUD_ORIGIN','CG_CLOUD_INGRESS_DSN_FILE','CG_CLOUD_WEBHOOK_SECRET_FILE')
    uvicorn=[sys.executable,'-m','uvicorn']
    commands=[('API',uvicorn+['chainguard.cloud.api:create_app','--factory','--host','127.0.0.1','--port','8002','--no-access-log'],api_keys)]
    if with_worker:
        commands.append(('worker',[sys.executable,'-m','chainguard.cloud.worker'],worker_keys))
        commands.append(('PR discovery',[sys.executable,'-m','chainguard.cloud.discovery'],
                         ('CG_CLOUD_DISCOVERY_DSN_FILE','CG_GITHUB_APP_ID','CG_GITHUB_PRIVATE_KEY_FILE')))
    if with_worker and values.get('CG_CLOUD_AI_ENABLED')=='1':
        repair_keys=('CG_GITHUB_APP_ID','CG_GITHUB_PRIVATE_KEY_FILE','CG_CLOUD_EVIDENCE_PUBLIC_KEY_FILE',
                     'CG_CLOUD_REMEDIATION_PRIVATE_KEY_FILE','CG_CLOUD_REMEDIATION_PUBLIC_KEY_FILE','CG_CLOUD_REMEDIATOR_DSN_FILE','CG_AI_MODEL','CG_AI_PROVIDER','CG_CLOUD_AI_PUBLISH')
        repair_keys+=tuple(k for k in ('CG_AI_API_KEY_FILE','GROQ_API_KEY',*RUNTIME_ENV) if k in values)
        commands.append(('remediation worker',[sys.executable,'-m','chainguard.cloud.remediator'],repair_keys))
    if with_ingress:commands.append(('webhook ingress',uvicorn+['chainguard.cloud.ingress:create_app','--factory','--host','127.0.0.1','--port','8003','--no-access-log'],ingress_keys))
    children=[]
    print('Cloud workspace: http://127.0.0.1:8002',flush=True)
    print('GitHub App callback: http://127.0.0.1:8002/auth/github/callback',flush=True)
    try:
        for name,command,keys in commands:
            children.append((name,subprocess.Popen(command,cwd=ROOT,env=role_env(common,values,keys),start_new_session=True)))
        deadline=time.monotonic()+25
        while not service_ready():
            if time.monotonic()>=deadline or any(p.poll() is not None for _,p in children):
                print('Cloud readiness check failed; stopping local services.',flush=True)
                return 1
            time.sleep(.5)
        print('Cloud readiness: API and database reachable.',flush=True)
        while True:
            for name,process in children:
                if process.poll() is not None:
                    print(f'{name} stopped; stopping local cloud services',flush=True)
                    return 1
            time.sleep(.5)
    except KeyboardInterrupt:return 0
    finally:
        for _,process in reversed(children):
            if process.poll() is None: process.terminate()
        for _,process in reversed(children):
            try:process.wait(timeout=15)
            except subprocess.TimeoutExpired:process.kill();process.wait()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db-port',type=int,help='Loopback PostgreSQL port; reuse saved port by default')
    parser.add_argument('--config-dir',default='~/.config/chainguard-cloud')
    parser.add_argument('--github-key',default=os.environ.get('CG_GITHUB_PRIVATE_KEY_FILE','~/.config/chainguard/github-app.pem'))
    parser.add_argument('--app-id',default=os.environ.get('CG_GITHUB_APP_ID'))
    parser.add_argument('--app-slug')
    parser.add_argument('--client-id')
    parser.add_argument('--setup-only',action='store_true')
    parser.add_argument('--no-worker',action='store_true')
    parser.add_argument('--ingress',action='store_true')
    parser.add_argument('--enable-prs',action='store_true',help='Enable human-approved AI draft PR publication')
    parser.add_argument('--enable-functional-tests',action='store_true',help='Opt in to existing Python/JavaScript tests in approved restricted runtime images')
    parser.add_argument('--enable-checks',action='store_true',help='Publish GitHub check-run annotations (requires App Checks write permission)')
    parser.add_argument('--scanner-config',default='~/.config/chainguard/scanners.env')
    parser.add_argument('--status',action='store_true',help='Check the running cloud API and database readiness')
    parser.add_argument('--backup',metavar='FILE',help='Create a private database backup without changing the running service')
    parser.add_argument('--doctor',action='store_true',help='Check local scanner and listener prerequisites without starting services')
    args=parser.parse_args()
    def stop(_signal,_frame):raise KeyboardInterrupt
    signal.signal(signal.SIGTERM,stop)
    try:
        # Avoid forwarding a temporary credential to Docker bootstrap subprocesses.
        groq_key=os.environ.pop('GROQ_API_KEY',None)
        configure_ai(groq_key,args.enable_prs)
        if args.enable_functional_tests:os.environ['CG_AI_RUNTIME_TESTS']='1'
        load_scanner_configuration(args.scanner_config)
        directory=Path(args.config_dir).expanduser().absolute()
        if args.status:
            ready=service_ready()
            print('Cloud API and database ready.' if ready else 'Cloud API or database unavailable.',flush=True)
            return 0 if ready else 1
        if args.backup:
            database_backup(directory,args.backup)
            return 0
        if args.doctor:
            if not args.no_worker:scanner_preflight();runtime_preflight()
            check_listener(8002)
            if args.ingress:check_listener(8003)
            print('Cloud preflight passed. No services started.',flush=True)
            return 0
        with launch_lock(directory):
            if not args.setup_only:
                check_listener(8002)
                if args.ingress:check_listener(8003)
                if not args.no_worker:scanner_preflight();runtime_preflight()
            values=bootstrap(directory,args,groq_key)
            if args.setup_only:return 0
            return supervise(values,not args.no_worker,args.ingress)
    except KeyboardInterrupt:return 0
    except StartupCheckError as exc:
        print(f'Cloud preflight failed: {exc}',file=sys.stderr)
        return 1
    except Exception as exc:
        # Never print DSNs, provider responses, credential values or subprocess logs.
        print(f'Cloud setup failed ({type(exc).__name__}). Check Docker, operator credentials, ports and existing migration state.',file=sys.stderr)
        return 1


if __name__=='__main__':raise SystemExit(main())
