import unittest
from agentsentinel.engine import replay


def event(kind='document_access', **overrides):
    e = dict(event_id='1', ts='2026-01-01T12:00:00Z', tenant='a', actor='u', session='s', kind=kind)
    if kind == 'document_access':
        e.update(resource_tenant='a', authorized=True, outcome='allowed')
    elif kind == 'tool_call':
        e.update(authorized=False, outcome='denied')
    elif kind == 'content_signal':
        e.update(source='document', suspected_injection=True)
    elif kind == 'identity_signal':
        e.update(unfamiliar_signin=True)
    e.update(overrides)
    return e
