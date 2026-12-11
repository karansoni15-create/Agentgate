# Security Policy

AgentGate is a portfolio and research project, not a production security control.

## Reporting a vulnerability

Please open a private security advisory on GitHub (Security → Report a vulnerability) rather than a public issue. Include steps to reproduce, the policy used and the expected versus actual decision.

## Design principles

- Authenticate first: a caller presents a signed, expiring token, and the role
  and tenant used for the decision come only from it. A role a caller merely
  claims is not a credential.
- Default-deny: unknown roles, unlisted tools and missing arguments are refused.
- Tenant isolation: argument scopes are bound to the verified tenant, and
  ownership of an opaque resource id is resolved at the data layer.
- Fail closed: with no approver available, high-risk calls are refused.
- Every decision, allowed or denied, is logged in a hash-chained audit log.

Known limitations are listed in the README, and the full STRIDE model, with
the test that demonstrates each control, is in `docs/threat-model.md`. Threats
with no control carry a strict `xfail` test, so they are visible on every run
rather than only in prose.
