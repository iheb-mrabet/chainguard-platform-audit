"""Dedicated HMAC-authenticated GitHub webhook ingress. No customer session API."""
import hashlib
import json
import re
from urllib.parse import urlsplit
import os

from fastapi import FastAPI, Request, HTTPException, Header
from fastapi.middleware.trustedhost import TrustedHostMiddleware

from ..github import verify, DELIVERY, SHA
from .config import private_file
from .provider import numeric_id
from .queue import IngressStore,DeliveryConflict,QueueUnavailable

MAX_BODY=2*1024*1024


def event_data(event,body):
    payload=json.loads(body)
    if not isinstance(payload,dict):
        raise ValueError('Invalid event')
    if event not in ('push','pull_request','installation','installation_repositories','repository'):
        return {'action':'ignore'}
    iid=payload['installation']['id']
    if not numeric_id(iid):
        raise ValueError('Invalid installation')
    if event=='installation' and payload.get('action') in ('deleted','suspend'):
        return {'action':'revoke_installation','installation':iid}
    if event=='installation_repositories' and payload.get('action')=='removed':
        rows=payload['repositories_removed']
        if not isinstance(rows,list) or len(rows)>500 or any(not isinstance(x,dict) or not numeric_id(x.get('id')) for x in rows):
            raise ValueError('Invalid removed repositories')
        return {'action':'revoke_repositories','installation':iid,'repositories':[x['id'] for x in rows]}
    if event=='repository' and payload.get('action')=='deleted':
        rid=payload['repository']['id']
        if not numeric_id(rid): raise ValueError('Invalid repository')
        return {'action':'revoke_repositories','installation':iid,'repositories':[rid]}
    if event=='pull_request':
        if payload.get('action') not in ('opened','reopened','synchronize','ready_for_review'):
            return {'action':'ignore'}
        from .pull_requests import target
        rid=payload['repository']['id']
        if not numeric_id(rid):raise ValueError('Invalid repository')
        pr=target(payload['pull_request'],rid)
        if not pr or pr['draft']:return {'action':'ignore'}
        return {'action':'pull_request','installation':iid,'repository':rid,'commit':pr['commit'],'branch':pr['branch'],'number':pr['number']}
    if event!='push':
        return {'action':'ignore'}
    rid=payload['repository']['id'];commit=payload['after'];ref=payload['ref']
    if not numeric_id(rid) or not isinstance(commit,str) or not SHA.fullmatch(commit):
        raise ValueError('Invalid commit or repository')
    if payload.get('deleted') is True or commit=='0'*40:
        return {'action':'ignore'}
    if not isinstance(ref,str) or not ref.startswith('refs/heads/') or len(ref)>250 or len(ref)<=11 or any(ord(c)<32 or ord(c)==127 for c in ref):
        return {'action':'ignore'}
    return {'action':'push','installation':iid,'repository':rid,'commit':commit,'branch':ref}


async def body_limited(request):
    data=bytearray()
    async for chunk in request.stream():
        if len(data)+len(chunk)>MAX_BODY:
            raise HTTPException(413,'Webhook body exceeds limit')
        data.extend(chunk)
    return bytes(data)


def create_app(store=None,credential=None,host=None):
    store=store or IngressStore(private_file('CG_CLOUD_INGRESS_DSN_FILE'))
    credential=credential or private_file('CG_CLOUD_WEBHOOK_SECRET_FILE')
    if len(credential)<32:
        raise RuntimeError('Webhook signing credential must have at least 32 characters')
    host=host or urlsplit(os.environ['CG_CLOUD_ORIGIN']).hostname
    if not host:
        raise RuntimeError('Ingress host configuration required')
    app=FastAPI(title='ChainGuard webhook ingress',docs_url=None,redoc_url=None,openapi_url=None)
    app.add_middleware(TrustedHostMiddleware,allowed_hosts=[host])

    @app.get('/healthz')
    def health():
        return {'status':'ok','plane':'cloud-ingress'}

    @app.get('/readyz')
    def readiness():
        if not store.ready():raise HTTPException(503,'Database unavailable')
        return {'status':'ready'}


    @app.post('/api/webhooks/github',status_code=202)
    async def receive(request:Request,x_hub_signature_256:str=Header(default=''),
                      x_github_delivery:str=Header(default=''),x_github_event:str=Header(default='')):
        body=await body_limited(request)
        if not re.fullmatch(r'sha256=[a-f0-9]{64}',x_hub_signature_256) or not verify(body,x_hub_signature_256,credential):
            raise HTTPException(401,'Invalid webhook signature')
        if not DELIVERY.fullmatch(x_github_delivery):
            raise HTTPException(400,'Invalid delivery identifier')
        try:
            event=event_data(x_github_event,body)
        except (ValueError,KeyError,TypeError):
            raise HTTPException(400,'Invalid webhook event')
        try:
            # Synchronous PostgreSQL access must not block the ASGI event loop.
            from starlette.concurrency import run_in_threadpool
            result=await run_in_threadpool(store.accept,x_github_delivery,hashlib.sha256(body).hexdigest(),event)
        except DeliveryConflict:
            raise HTTPException(409,'Conflicting delivery identifier')
        except QueueUnavailable:
            raise HTTPException(503,'Scan queue at capacity; retry delivery')
        return {'status':result}
    return app
