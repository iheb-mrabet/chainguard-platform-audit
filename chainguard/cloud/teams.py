"""Workspace role capabilities. GitHub access is independently checked by the API."""
ROLES=frozenset(('owner','admin','analyst','viewer'))
CAPABILITIES={
    'owner':frozenset(('read','scan','manage','owner')),
    'admin':frozenset(('read','scan','manage')),
    'analyst':frozenset(('read','scan')),
    'viewer':frozenset(('read',)),
}


def permitted(role,capability):
    return capability in CAPABILITIES.get(role,())
