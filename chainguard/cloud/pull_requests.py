"""Shared immutable pull-request head validation for webhooks and discovery."""
from ..github import SHA
from .provider import numeric_id,ProviderUnavailable


def target(value,repository_id):
    """Bind a fork to the base PR number, never to an untrusted branch name."""
    if not isinstance(value,dict):raise ProviderUnavailable('Invalid pull request data')
    number=value.get('number')
    base,head=value.get('base'),value.get('head')
    if not numeric_id(number) or not isinstance(base,dict) or not isinstance(head,dict):
        raise ProviderUnavailable('Invalid pull request identity')
    if not isinstance(base.get('repo'),dict) or base['repo'].get('id')!=repository_id:
        raise ProviderUnavailable('Pull request base repository mismatch')
    fork=not isinstance(head.get('repo'),dict) or head['repo'].get('id')!=repository_id
    sha,ref=head.get('sha'),head.get('ref')
    if (not isinstance(sha,str) or not SHA.fullmatch(sha) or sha=='0'*40
        or not isinstance(ref,str) or not 1<=len(ref)<=250 or any(ord(c)<32 or ord(c)==127 for c in ref)):
        raise ProviderUnavailable('Invalid pull request head')
    if value.get('state')!='open':return None
    return {'number':number,'commit':sha,'branch':f'refs/pull/{number}/head' if fork else 'refs/heads/'+ref,'fork':fork,'draft':value.get('draft') is True,
            'title':value['title'][:200] if isinstance(value.get('title'),str) else ''}


def listing(client,url,headers,repository_id):
    """Bound discovery, with no silent truncation or arbitrary pagination URLs."""
    rows=[]
    for page in range(1,4):
        response=client.get(url,headers=headers,params={'state':'open','per_page':100,'page':page})
        if response.status_code!=200:raise ProviderUnavailable('Pull requests unavailable; check App permissions')
        body=response.json()
        if not isinstance(body,list) or len(body)>100:raise ProviderUnavailable('Invalid pull request list')
        for value in body:
            pr=target(value,repository_id)
            if pr:rows.append(pr)
        if 'next' not in response.links:return rows
    raise ProviderUnavailable('Open pull request discovery exceeds supported limit')
