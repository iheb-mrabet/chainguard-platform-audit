"""Google OpenID Connect authorization-code login with pinned issuer and JWKS."""
from dataclasses import dataclass
import hashlib
import re
from urllib.parse import urlencode

import httpx
import jwt

from .provider import challenge,ProviderUnavailable


@dataclass(frozen=True)
class GoogleConfig:
    client_id:str
    client_credential:str
    origin:str

    def __post_init__(self):
        if not re.fullmatch(r'[A-Za-z0-9._-]{8,200}\.apps\.googleusercontent\.com',self.client_id):
            raise ValueError('Invalid Google OAuth client ID')
        if not 16<=len(self.client_credential)<=256:
            raise ValueError('Invalid Google OAuth client credential')

    @property
    def callback(self):return self.origin+'/auth/google/callback'


def nonce_for(verifier):
    return hashlib.sha256(('google-oidc-nonce:'+verifier).encode()).hexdigest()


class GoogleProvider:
    def __init__(self,config,transport=None):
        self.config,self.transport=config,transport

    def authorization_url(self,state,verifier):
        return 'https://accounts.google.com/o/oauth2/v2/auth?'+urlencode({
            'client_id':self.config.client_id,'redirect_uri':self.config.callback,
            'response_type':'code','scope':'openid email','state':state,
            'code_challenge':challenge(verifier),'code_challenge_method':'S256',
            'nonce':nonce_for(verifier),'access_type':'online','prompt':'select_account'})

    def exchange(self,code,verifier):
        try:
            with httpx.Client(timeout=12,follow_redirects=False,trust_env=False,transport=self.transport) as client:
                response=client.post('https://oauth2.googleapis.com/token',data={
                    'client_id':self.config.client_id,'client_secret':self.config.client_credential,
                    'redirect_uri':self.config.callback,'code':code,'code_verifier':verifier,'grant_type':'authorization_code'})
                if response.status_code!=200:raise ProviderUnavailable('Google token exchange failed')
                token=response.json().get('id_token')
                if not isinstance(token,str) or not 1<=len(token)<=16384:
                    raise ProviderUnavailable('Google ID token missing')
                header=jwt.get_unverified_header(token)
                if header.get('alg')!='RS256' or not isinstance(header.get('kid'),str):
                    raise ProviderUnavailable('Invalid Google signing metadata')
                certs=client.get('https://www.googleapis.com/oauth2/v3/certs')
                if certs.status_code!=200:raise ProviderUnavailable('Google signing keys unavailable')
                keys=certs.json().get('keys')
                if not isinstance(keys,list) or len(keys)>30:raise ProviderUnavailable('Invalid Google signing keys')
                matches=[k for k in keys if isinstance(k,dict) and k.get('kid')==header['kid'] and k.get('kty')=='RSA']
                if len(matches)!=1:raise ProviderUnavailable('Google signing key not found')
                public=jwt.PyJWK.from_dict(matches[0],algorithm='RS256').key
                claims=jwt.decode(token,public,algorithms=['RS256'],audience=self.config.client_id,
                    issuer=['https://accounts.google.com','accounts.google.com'],
                    options={'require':['iss','aud','exp','iat','sub','nonce','email','email_verified']},leeway=15)
                sub,email=claims['sub'],claims['email']
                if claims['nonce']!=nonce_for(verifier) or claims['email_verified'] is not True:
                    raise ProviderUnavailable('Google identity verification failed')
                if claims.get('azp',self.config.client_id)!=self.config.client_id or (
                   isinstance(claims['aud'],list) and len(claims['aud'])>1 and claims.get('azp')!=self.config.client_id):
                    raise ProviderUnavailable('Invalid authorized presenter')
                if not isinstance(sub,str) or not 1<=len(sub)<=255 or not isinstance(email,str) or not 3<=len(email)<=254 or '@' not in email:
                    raise ProviderUnavailable('Invalid Google identity')
                return sub,email
        except (httpx.HTTPError,jwt.PyJWTError,ValueError,TypeError,KeyError,AttributeError) as exc:
            raise ProviderUnavailable('Google identity verification failed') from exc
