# AgentSentinel

**Detection engineering for multi-tenant AI agents.**

[![CI](https://github.com/Ghosthost117/AgentSentinel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Ghosthost117/AgentSentinel/actions/workflows/ci.yml) ![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white) ![Status](https://img.shields.io/badge/status-prototype-blue)

AgentSentinel is a dependency-free Python detection engineering lab that turns structured AI-agent audit telemetry into actionable security findings. It identifies authorization violations, consumes upstream content and identity signals, and correlates related findings within a session.

> **Scope:** v0.1 is an offline proof of concept using synthetic telemetry. It is not an LLM prompt classifier, an authorization gateway, or a production security control.

## Why AgentSentinel?

Enterprise AI assistants can retrieve sensitive documents and invoke tools on behalf of users. Security teams need visibility into whether those actions exceed a user's authorized scope, and whether apparently independent security signals belong to the same suspicious session.

AgentSentinel explores how deterministic detection rules and event-time correlation can help prioritize those investigations.

## Architecture

```mermaid
flowchart LR
    A[Synthetic audit events] --> B[Validate and deduplicate]
    B --> C[Sort by event time]
    C --> D[Detection rules]
    D --> E[Session correlation]
    E --> F[Structured JSON findings]
    F -. Future .-> G[Analyst-approved response]
```

The engine correlates events by tenant, actor and session, with an inclusive ten-minute window. It produces one fusion alert per contiguous episode of two or more distinct rule types.

## Quick start

Requires Python 3.11 or later. No dependencies, cloud account or API keys required.

```bash
git clone https://github.com/Ghosthost117/AgentSentinel.git
cd AgentSentinel
python -m unittest -v tests.test_engine.EngineTests
python -m agentsentinel fixtures/demo.jsonl
```

The explicit test command matches the updated GitHub Actions workflow and runs the 16 existing regression tests.

## Example investigation

The bundled fixture contains four synthetic audit events. The first is benign and produces no finding. The remaining events produce the following results:

| UTC time | Rule | Severity | Interpretation |
|---|---|---|---|
| 12:01 | `INJECTION_DOCUMENT` | Low | Upstream heuristic flagged document content |
| 12:02 | `TOOL_SCOPE` | Medium | Unauthorized tool invocation was denied |
| 12:02 | `SESSION_FUSION` | High | Two distinct signal types in the same session |
| 12:03 | `DOC_SCOPE` | Critical | Unauthorized cross-tenant document access was allowed |

Example JSON finding from the demo:

```json
{
  "event_id": "e3",
  "reason": "Distinct signals: INJECTION_DOCUMENT, TOOL_SCOPE",
  "rule": "SESSION_FUSION",
  "session": "s1",
  "severity": "high",
  "tenant": "org-a"
}
```

## Detection coverage

| Rule | Evidence | Severity | Analyst next step |
|---|---|---|---|
| `DOC_SCOPE` | Tenant mismatch or unauthorized document access | Medium if denied; critical if allowed | Verify authorization and scope affected resources |
| `TOOL_SCOPE` | Unauthorized tool invocation | Medium if denied; critical if allowed | Verify execution and downstream effects |
| `INJECTION_USER` / `INJECTION_DOCUMENT` | Upstream suspected-injection flag | Low | Review sanitized context and related actions |
| `IDENTITY_ANOMALY` | Upstream unfamiliar sign-in flag | Low | Review identity provider and session history |
| `SESSION_FUSION` | Two or more distinct rules within ten minutes, scoped to tenant, actor and session | High | Investigate the related evidence together |

## Engineering and validation

The regression suite covers benign access, authorization violations, direct and indirect injection flags, unfamiliar sign-in flags, correlation at the time-window boundary, tenant/actor/session isolation, repeat signals, event deduplication, conflicting duplicate IDs, invalid authorization values, timezone validation and fusion suppression/reset.

GitHub Actions runs the regression suite across Python 3.11, 3.12 and 3.13 and executes the demonstration. See the live CI badge for current workflow status.

## Security design and limitations

- The engine assumes authorization and audit fields originate at trusted application enforcement points. User or model output must not be trusted to assert permissions.
- Content and identity flags are simulated upstream signals. The engine does not analyze raw prompts or measure prompt injection classifier accuracy.
- Strict tenant equality is assumed; intentionally shared resources require additional policy context.
- An allowed audit event is not proof of data disclosure. Investigate delivery and downstream effects.
- Fixed-window correlation is a heuristic, not a calibrated risk model. Two weak signals can generate noise.
- Batch replay sorts and retains events and session state in memory. There is no production streaming, durable storage, authentication, live integration or automated containment.
- Findings omit raw prompts, document content and credentials. Real identifiers still require appropriate data handling.

See the [threat model](docs/threat-model.md) for assets, trust boundaries, validation and proposed response design.

## Roadmap

- [x] Offline audit-event replay, validation and deterministic rules
- [x] Session correlation and duplicate handling
- [x] Regression tests and CI workflow configuration
- [ ] Fictional multi-tenant API with independent authorization at resource boundaries
- [ ] Trusted application-generated audit telemetry and integration tests
- [ ] Detection metadata and labeled benign/malicious test datasets
- [ ] Bounded streaming correlation and late-event handling
- [ ] Simulated analyst-approved response with idempotency and auditing
- [ ] Review and pin CI action revisions before production use

## References

- [OWASP AI Agent Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html)

All demonstration telemetry is synthetic. No employer or customer data is included.
