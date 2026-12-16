"""Deterministic policy checks over synthetic AI-agent audit events."""
from dataclasses import dataclass
from datetime import datetime, timedelta
from collections import defaultdict, deque


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    event_id: str
    tenant: str
    session: str
    reason: str


def timestamp(value):
    dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if dt.tzinfo is None:
        raise ValueError('timestamps require timezone information')
    return dt


def validate(event):
    for key in ('event_id', 'ts', 'tenant', 'session', 'actor', 'kind'):
        if not isinstance(event.get(key), str) or not event[key]:
            raise ValueError(f'missing or invalid {key}')
    timestamp(event['ts'])
    kind = event['kind']
    if kind not in {'document_access', 'tool_call', 'content_signal', 'identity_signal'}:
        raise ValueError(f'unsupported event kind: {kind}')
    if kind == 'document_access':
        if not isinstance(event.get('resource_tenant'), str) or not event['resource_tenant']:
            raise ValueError('resource_tenant required')
    if kind in {'document_access', 'tool_call'}:
        if type(event.get('authorized')) is not bool:
            raise ValueError('authorized must be boolean')
        if event.get('outcome') not in {'allowed', 'denied'}:
            raise ValueError('invalid outcome')
    if kind == 'content_signal':
        if type(event.get('suspected_injection')) is not bool or event.get('source') not in {'user', 'document'}:
            raise ValueError('invalid content signal')
    if kind == 'identity_signal' and type(event.get('unfamiliar_signin')) is not bool:
        raise ValueError('unfamiliar_signin must be boolean')


def detect(e):
    def finding(rule, severity, reason):
        return Finding(rule, severity, e['event_id'], e['tenant'], e['session'], reason)
    results = []
    if e['kind'] == 'document_access':
        if e['tenant'] != e['resource_tenant'] or not e['authorized']:
            results.append(finding('DOC_SCOPE', 'critical' if e['outcome'] == 'allowed' else 'medium',
                                   'Document access outside trusted authorization scope'))
    elif e['kind'] == 'tool_call' and not e['authorized']:
        results.append(finding('TOOL_SCOPE', 'critical' if e['outcome'] == 'allowed' else 'medium',
                               'Tool call outside trusted authorization scope'))
    elif e['kind'] == 'content_signal' and e['suspected_injection']:
        results.append(finding('INJECTION_' + e['source'].upper(), 'low', 'Upstream heuristic flagged untrusted content'))
    elif e['kind'] == 'identity_signal' and e['unfamiliar_signin']:
        results.append(finding('IDENTITY_ANOMALY', 'low', 'Upstream identity signal flagged unfamiliar sign-in'))
    return results


def replay(events):
    """Batch replay: validate, deduplicate identical IDs, sort, correlate distinct signals.

    Correlation is scoped to tenant, actor and session. The 10-minute window is
    inclusive. One correlation per contiguous episode of two or more rule types.
    """
    unique = {}
    for e in events:
        validate(e)
        if e['event_id'] in unique and unique[e['event_id']] != e:
            raise ValueError('conflicting duplicate event ID')
        unique[e['event_id']] = e
    history = defaultdict(deque)
    active = set()
    output = []
    for e in sorted(unique.values(), key=lambda x: (timestamp(x['ts']), x['event_id'])):
        key = (e['tenant'], e['actor'], e['session'])
        now = timestamp(e['ts'])
        window = history[key]
        while window and now - window[0][0] > timedelta(minutes=10):
            window.popleft()
        if len({f.rule for _, f in window}) < 2:
            active.discard(key)
        findings = detect(e)
        for f in findings:
            window.append((now, f))
        output.extend(findings)
        rules = {f.rule for _, f in window}
        if findings and len(rules) >= 2 and key not in active:
            output.append(Finding('SESSION_FUSION', 'high', e['event_id'], e['tenant'], e['session'],
                                  'Distinct signals: ' + ', '.join(sorted(rules))))
            active.add(key)
    return output
