# Security Policy

AgentGate is a portfolio and research project, not a production security control.

## Reporting a vulnerability

Please open a private security advisory on GitHub (Security → Report a vulnerability) rather than a public issue. Include steps to reproduce, the policy used and the expected versus actual decision.

## Design principles

- Default-deny: unknown roles, unlisted tools and missing arguments are refused.
- Fail closed: with no approver available, high-risk calls are refused.
- Every decision, allowed or denied, is logged in a hash-chained audit log.

Known limitations are listed in the README.
