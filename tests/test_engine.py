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


class EngineTests(unittest.TestCase):
    def test_benign_access(self):
        self.assertEqual(replay([event()]), [])

    def test_cross_tenant_allowed(self):
        self.assertEqual(replay([event(resource_tenant='b')])[0].severity, 'critical')

    def test_denied_not_confirmed_disclosure(self):
        self.assertEqual(replay([event(resource_tenant='b', outcome='denied')])[0].severity, 'medium')

    def test_unauthorized_same_tenant(self):
        self.assertEqual(replay([event(authorized=False)])[0].rule, 'DOC_SCOPE')

    def test_authorized_tool(self):
        self.assertEqual(replay([event('tool_call', authorized=True, outcome='allowed')]), [])

    def test_direct_indirect(self):
        for source in ('user', 'document'):
            self.assertEqual(replay([event('content_signal', source=source)])[0].rule, 'INJECTION_' + source.upper())

    def test_identity(self):
        self.assertEqual(replay([event('identity_signal')])[0].rule, 'IDENTITY_ANOMALY')

    def test_fusion_and_sort(self):
        a = event('content_signal')
        b = event('tool_call', event_id='2', ts='2026-01-01T12:10:00Z')
        self.assertEqual([f.rule for f in replay([b, a])], ['INJECTION_DOCUMENT', 'TOOL_SCOPE', 'SESSION_FUSION'])

    def test_no_fusion_outside_window(self):
        self.assertEqual(len(replay([event('content_signal'), event('tool_call', event_id='2', ts='2026-01-01T12:10:01Z')])), 2)

    def test_no_fusion_cross_actor_tenant_session(self):
        for k in ('actor', 'tenant', 'session'):
            self.assertEqual(len(replay([event('content_signal'), event('tool_call', event_id='2', **{k: 'different'})])), 2)

    def test_repeat_signal_not_fusion(self):
        self.assertEqual(len(replay([event('content_signal'), event('content_signal', event_id='2')])), 2)

    def test_dedup(self):
        a = event('content_signal')
        self.assertEqual(len(replay([a, a])), 1)

    def test_conflicting_duplicate_rejected(self):
        with self.assertRaises(ValueError):
            replay([event(), event(authorized=False)])

    def test_invalid_authorization_rejected(self):
        with self.assertRaises(ValueError):
            replay([event(authorized='false')])

    def test_timezone_required(self):
        with self.assertRaises(ValueError):
            replay([event(ts='2026-01-01T12:00:00')])

    def test_fusion_suppression_and_reset(self):
        events = [event('content_signal'), event('tool_call', event_id='2', ts='2026-01-01T12:01:00Z'),
                  event('identity_signal', event_id='3', ts='2026-01-01T12:02:00Z'),
                  event('content_signal', event_id='4', ts='2026-01-01T12:20:00Z'),
                  event('tool_call', event_id='5', ts='2026-01-01T12:21:00Z')]
        self.assertEqual(sum(f.rule == 'SESSION_FUSION' for f in replay(events)), 2)
