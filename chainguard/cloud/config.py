"""Operator-owned configuration; no customer credentials or PEM uploads."""
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit
import os
import re
from cryptography.fernet import Fernet


def private_file(name):
    path = Path(os.environ[name])
    if not path.is_file() or path.stat().st_mode & 0o077:
        raise RuntimeError(f'{name} must point to a private regular file (mode 0600)')
    content=path.read_text().strip()
    if not content:
        raise RuntimeError(f'{name} is empty')
    return content


@dataclass(frozen=True)
class Config:
    origin: str
    client_id: str
    client_credential: str
    app_slug: str
    cipher: Fernet
    development: bool = False

    def __post_init__(self):
        url=urlsplit(self.origin)
        if not url.hostname or url.username or url.password or url.path or url.query or url.fragment:
            raise ValueError('CG_CLOUD_ORIGIN must be an exact origin without a trailing slash')
        if self.development:
            if url.scheme!='http' or url.hostname not in ('127.0.0.1','localhost') or not url.port:
                raise ValueError('Development mode requires an explicit HTTP loopback origin')
        elif url.scheme!='https':
            raise ValueError('Hosted mode requires HTTPS')
        if not re.fullmatch(r'[A-Za-z0-9_]{5,100}',self.client_id):
            raise ValueError('Invalid GitHub App client ID')
        if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,98}',self.app_slug):
            raise ValueError('Invalid GitHub App slug')
        if not 16<=len(self.client_credential)<=256:
            raise ValueError('Invalid GitHub App client credential')

    @property
    def callback(self):
        return self.origin+'/auth/github/callback'

    @property
    def session_cookie(self):
        return 'cg_session_dev' if self.development else '__Host-cg_session'

    @property
    def oauth_cookie(self):
        return 'cg_oauth_dev' if self.development else '__Host-cg_oauth'

    @classmethod
    def from_env(cls):
        return cls(os.environ['CG_CLOUD_ORIGIN'],os.environ['CG_CLOUD_GITHUB_CLIENT_ID'],
                   private_file('CG_CLOUD_GITHUB_CLIENT_SECRET_FILE'),os.environ['CG_CLOUD_GITHUB_APP_SLUG'],
                   Fernet(private_file('CG_CLOUD_ENCRYPTION_KEY_FILE').encode()),
                   os.environ.get('CG_CLOUD_DEV')=='1')
