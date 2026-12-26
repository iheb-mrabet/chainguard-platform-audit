"""Google signature/nonce and account-link flow with mocked provider transport."""
import json
import time
import unittest
from urllib.parse import parse_qs,urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from chainguard.cloud.google import GoogleConfig,GoogleProvider,nonce_for
from chainguard.cloud.provider import ProviderUnavailable
from chainguard.cloud.api import create_app
from tests.test_cloud import config,MemoryStore
from uuid import uuid4


class GoogleOIDCTests(unittest.TestCase):
    def setUp(self):
        self.config=GoogleConfig('12345678-example.apps.googleusercontent.com','example-google-credential','http://127.0.0.1:8002')
        self.key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        self.verifier='fixture-verifier'
        self.claims={'iss':'https://accounts.google.com','aud':self.config.client_id,'sub':'google-unique-subject',
            'iat':int(time.time()),'exp':int(time.time())+600,'nonce':nonce_for(self.verifier),
            'email':'owner@example.org','email_verified':True}
        self.pub=json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key()));self.pub['kid']='fixture-key'
        def handler(req):
            if req.url.host=='oauth2.googleapis.com':
                self.assertIn(b'code_verifier=fixture-verifier',req.content)
                token=jwt.encode(self.claims,self.key,algorithm='RS256',headers={'kid':'fixture-key'})
                return httpx.Response(200,json={'id_token':token,'access_token':'discarded'})
            self.assertEqual(req.url.host,'www.googleapis.com')
            return httpx.Response(200,json={'keys':[self.pub]})
        self.provider=GoogleProvider(self.config,httpx.MockTransport(handler))

    def test_verified_google_subject(self):
        self.assertEqual(self.provider.exchange('code',self.verifier),('google-unique-subject','owner@example.org'))
        params=parse_qs(urlsplit(self.provider.authorization_url('state',self.verifier)).query)
        self.assertEqual(params['scope'],['openid email'])
        self.assertEqual(params['nonce'],[nonce_for(self.verifier)])

    def test_bad_nonce_audience_expiry_and_unverified_email_denied(self):
        original=dict(self.claims)
        for key,value in [('nonce','wrong'),('aud','other-client'),('exp',int(time.time())-100),('email_verified',False),
                          ('iss','https://attacker.invalid'),('azp','wrong-client')]:
            self.claims={**original,key:value}
            with self.subTest(key=key),self.assertRaises(ProviderUnavailable):
                self.provider.exchange('code',self.verifier)

    def test_google_sign_in_and_explicit_github_link(self):
        cfg=config()
        class Store(MemoryStore):
            def google_session(self,subject,email,session,expires_at,previous=None):
                self.sessions.pop(previous,None)
                self.sessions[session]={'workspace_id':uuid4(),'google_email':email,'github_login':None,'github_credential':None}
            def link_identity(self,previous,provider,identity,login,session,credential,expiry):
                principal=self.sessions.pop(previous)
                self.sessions[session]={**principal,'github_login':login,'github_credential':credential}
        class Google:
            def authorization_url(self,state,verifier):return 'https://accounts.google.com/?state='+state
            def exchange(self,code,verifier):return 'google-subject','owner@example.org'
        class GitHub:
            def exchange(self,code,verifier):return 42,'github-owner','example-user-token',3600
            def repositories(self,token):return []
        store=Store()
        client=TestClient(create_app(cfg,store,GitHub(),Google()),base_url=cfg.origin,follow_redirects=False)
        self.assertTrue(client.get('/api/auth/providers').json()['google'])
        response=client.get('/auth/google')
        state=parse_qs(urlsplit(response.headers['location']).query)['state'][0]
        self.assertEqual(client.get('/auth/google/callback',params={'state':state,'code':'4/example'}).status_code,303)
        me=client.get('/api/me').json()
        self.assertFalse(me['github_authorized'])
        self.assertEqual(me['google_email'],'owner@example.org')
        self.assertEqual(client.post('/api/auth/github/link').status_code,403)
        response=client.post('/api/auth/github/link',headers={'Origin':cfg.origin})
        state=parse_qs(urlsplit(response.json()['url']).query)['state'][0]
        self.assertEqual(client.get('/auth/github/callback',params={'state':state,'code':'code'}).status_code,303)
        linked=client.get('/api/me').json()
        self.assertEqual(linked['workspace_id'],me['workspace_id'])
        self.assertTrue(linked['github_authorized'])
