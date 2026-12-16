# Threat model (starter)

## System and assets
A fictional multi-tenant assistant retrieves documents and invokes scoped tools on behalf of authenticated users. Protect tenant documents, user identities, tool permissions, audit integrity and availability. No real customer or employer data is used.

## Trust boundaries
1. User prompts and retrieved document text are untrusted, including model output.
2. The application must authorize each document retrieval and tool invocation against verified user and tenant context, independent of model behavior.
3. Audit events must originate at trusted enforcement points; the detection engine is not the authorization boundary.
4. Response requires separately authorized actions, scoped to the affected actor/session.

## Priorities
- P0: Cross-tenant access and unauthorized tool execution. Prevent at the resource boundary; detect inconsistent or failed authorization decisions. Investigate actual downstream effects before declaring disclosure.
- P1: Suspicious content or identity signals plus corroborating activity. Treat each signal as probabilistic; distinguish denied attempts from allowed actions.
- P2: Audit completeness, event integrity, duplicate delivery, out-of-order events and alert fatigue.

## Validation plan
Synthetic fixtures cover normal access, denied and allowed violations, independent signal types and window boundaries. Future API integration tests must verify that the protected resources are not returned and unauthorized tools do not execute. Measure false positives on labeled benign scenarios and document limitations. No results from a synthetic dataset imply real-world efficacy.

## Response design (not implemented)
Collect scoped audit evidence, identify affected actor and tenant, confirm impact, obtain approval for containment, revoke only affected sessions through a trusted service, record the outcome and verify recovery. Avoid automated destructive actions based on low-confidence signals.
