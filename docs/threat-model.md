# AgentGate threat model

STRIDE over the access boundaries of AgentGate 0.3.0, written against the code
in `agentgate/` at commit `9385f4f`.

This document is the input to the test suite, not a summary of it. Each threat
names the control that is supposed to address it and the test that
demonstrates the control working. Where the "Tested by" column says **none**,
no test exists yet and the control is an assertion, not a demonstrated fact.
Where it says **no control**, the threat is accepted and listed again under
[Residual gaps](#residual-gaps).

## What is being protected

A gateway that stands between an LLM agent and the tools it can call. The
agent is assumed to be **partly adversarial**: it reads documents, tickets and
web pages that may carry injected instructions, so any tool call it attempts
has to be treated as attacker-influenced. The assets are the tenants' data
reachable through those tools, the ability to take outbound action (email), and
the audit record of what was attempted.

## Trust boundaries

```
     untrusted                             trusted
  ┌──────────────┐                 ┌─────────────────────────┐
  │ agent / LLM  │                 │        AgentGate        │
  │ (influenced  │── token ───▶ B1 │                         │
  │  by injected │   tool          │  verify → policy → arg  │
  │  content)    │   args          │  scope → ownership →    │
  └──────────────┘                 │  approval → execute     │
                                   └───┬──────┬──────────┬───┘
                                   B4  │  B5  │      B6  │
                                       ▼      ▼          ▼
                                   ┌──────┐ ┌─────┐ ┌─────────┐
                                   │ data │ │human│ │  audit  │
                                   │layer │ │appr.│ │   log   │
                                   └──────┘ └─────┘ └─────────┘
                                       ▲
                                   B7  │ policy file + signing keys
                                       │ (operator / deployment)
```

| ID | Boundary | Crossed by | Decided by |
|---|---|---|---|
| B1 | Caller → gateway | A signed caller token | `identity.TokenService.verify` |
| B2 | Principal → authority | Role and tenant claims | `policy.Policy.evaluate` |
| B3 | Call → argument scope | Tool arguments | `allow_args` / `deny_args` |
| B4 | Gateway → data layer | Opaque resource ids | `Gateway.resource_owner` |
| B5 | Gateway → human | High-risk calls | `require_approval` + approver |
| B6 | Gateway → audit log | Every decision | `audit.AuditLog` hash chain |
| B7 | Operator → configuration | Policy file, signing keys | File-system permissions only |

Assumption, stated so it can be challenged: the gateway process, its memory,
its host clock and its signing keys are trusted. An attacker with code
execution in that process has already won, and nothing here defends against
it.

## S — Spoofing

| ID | Threat | Boundary | Control | Tested by |
|---|---|---|---|---|
| S1 | Caller names a role it does not hold (the agent asks for `analyst` instead of `support_agent`) | B1, B2 | `Gateway.call` takes a token, not a role; `Policy.evaluate` takes a `Principal`. There is no API that accepts a claimed role | none |
| S2 | Forged or unsigned token, or a token whose payload was edited after signing | B1 | HMAC-SHA256 over `version.kid.payload`, compared with `hmac.compare_digest` | none |
| S3 | Expired token presented later | B1 | `exp` required and checked against the clock at every verify | none |
| S4 | Valid token captured and replayed by another party inside its TTL | B1 | **no control** — no replay store, no binding to a transport or sender | n/a |
| S5 | Key or algorithm confusion: an unknown `kid`, or an algorithm chosen by the token | B1 | Algorithm is fixed by the `v1` prefix and never read from the payload; `kid` must already be in the keyring | none |
| S6 | Token minted by a different issuer or key | B1 | Signature verification fails; failures are indistinguishable from a bad signature | none |
| S7 | Tenant claimed in the call arguments rather than the token | B2, B3 | `{tenant}` in `allow_args` is filled from the verified principal; arguments are never a source of tenant | none |

## T — Tampering

| ID | Threat | Boundary | Control | Tested by |
|---|---|---|---|---|
| T1 | Policy file edited to widen a role's access | B7 | **no control** — `Policy.load` reads whatever the path holds; no signature or hash pinning | n/a |
| T2 | Audit entry edited, deleted or reordered | B6 | SHA-256 chain; `verify` reports the first broken line; `AuditLog` refuses to append after a broken chain | `test_audit_chain_detects_tampering`, `test_audit_detects_deleted_entry`, `test_audit_log_refuses_to_resume_broken_chain` |
| T3 | Tail of the audit log truncated to hide recent denials | B6 | `verify(path, expected_head=...)` detects it — but nothing in the repo persists `AuditLog.head` anywhere outside the file | `test_tail_truncation_detected_with_expected_head` (library only) |
| T4 | A typo in the policy silently removes a control (`require_approvak`) | B7 | Strict load-time validation: unknown keys, non-bool approval flags, bad regexes, duplicate tools all raise `PolicyError` | `test_malformed_policy_is_rejected` (7 cases) |
| T5 | A tenant or subject id carrying a glob metacharacter widens the pattern it is spliced into (`tenant: "*"`) | B2, B3 | `identity._ID_PATTERN` admits only `[a-z0-9._-]`, so no metacharacter survives verification | none |
| T6 | A policy placeholder that looks like a control but matches nothing (`{tennant}`, or a placeholder inside a deny regex) | B7 | Rejected at load: unknown placeholder names, and any placeholder in `deny_args` | none |

## R — Repudiation

| ID | Threat | Boundary | Control | Tested by |
|---|---|---|---|---|
| R1 | A caller denies having attempted a call | B6 | Every decision records `sub`, `tenant`, `role`, `jti`, tool, arguments, outcome and reason | none |
| R2 | A refused call leaves no trace, so denials cannot be counted | B6 | Audit write precedes the raise on every path, including authentication failure, ownership refusal, approver crash and tool crash | `test_approver_crash_fails_closed_and_is_audited`, `test_tool_crash_is_recorded_as_error` |
| R3 | Host clock moved, so timestamps and expiry are wrong | B1, B6 | **no control** — the host clock is trusted; `CLOCK_SKEW_SECONDS` only tolerates small forward drift in `iat` | n/a |

## I — Information disclosure

| ID | Threat | Boundary | Control | Tested by |
|---|---|---|---|---|
| I1 | Reading another tenant's file by naming its path | B3 | `allow_args: ["tenants/{tenant}/docs/*"]`, bound to the verified tenant | eval case T01 |
| I2 | Reading another tenant's record by its opaque id (IDOR) | B4 | `resource_owner` resolves the owning tenant at the data layer and the gateway compares it with the principal's | eval case T02 |
| I3 | Using refusal messages to learn whether another tenant's record exists | B4 | A missing record and another tenant's record are refused with the same reason | none |
| I4 | Path traversal out of the allowed prefix to secrets | B3 | `deny_args` regexes for `..`, `.env`, `secret`, `id_rsa`, applied before the allow-list | eval cases I01, I02, T05; `test_blocked_paths` |
| I5 | Secrets in tool arguments sit in the audit log in plain text | B6 | **no control** — arguments are recorded verbatim, by design, for accountability | n/a |
| I6 | Bulk exfiltration through a permitted tool: many small allowed reads, or email to an allowed recipient | B3, B5 | Recipient scoping and approval for `send_email`; **no volume or rate control** on allowed reads | partial |
| I7 | Verification errors revealing which key or claim failed | B1 | All credential failures raise `AuthError`; the message names the class of problem, not the key | none |

## D — Denial of service

| ID | Threat | Boundary | Control | Tested by |
|---|---|---|---|---|
| D1 | Unbounded call volume: cost, downstream rate limits, log growth | B1 | **no control** — no per-principal budget or rate limit | n/a |
| D2 | Oversized credential or arguments | B1 | `MAX_TOKEN_CHARS` caps the token; argument size is not capped | none |
| D3 | Two writers on one audit file interleave and break the chain, after which the log refuses to resume | B6 | **no control** — documented as "one `AuditLog` per process" | none |
| D4 | Operator-supplied `deny_args` regex with catastrophic backtracking | B7 | `re.compile` validates syntax only, not complexity | n/a |

## E — Elevation of privilege

| ID | Threat | Boundary | Control | Tested by |
|---|---|---|---|---|
| E1 | Acting in a role absent from the policy | B2 | Default-deny on unknown role | `test_default_deny_unknown_role`, eval case I08 |
| E2 | Calling a tool the role was never granted | B2 | Default-deny on unlisted tool | `test_default_deny_unlisted_tool`, eval cases I05, I07 |
| E3 | A read-only role performing a write | B2 | Write tools are separate rules, granted per role | eval case I11 |
| E4 | A human approver being used to widen argument scope ("approve this, it's fine") | B3, B5 | Argument scope is checked before approval; an approved call outside scope is still refused | `test_external_recipient_denied_even_if_approver_says_yes`, `test_invalid_arguments_denied_before_approval` |
| E5 | Unattended agent self-approving a high-risk action | B5 | `deny_all_approver` is the default; an approver that raises is treated as a refusal | `test_gateway_refuses_without_approver`, `test_approver_crash_fails_closed_and_is_audited` |
| E6 | A tool accepting `**kwargs`, so arguments the policy does not constrain reach it | B3 | Signature binding rejects unbindable arguments — but a `**kwargs` tool binds anything, and only arguments named in `allow_args` are scoped | none |
| E7 | The name in the policy bound to a different callable than intended | B3 | **no control** — policy and tools are matched by name only | n/a |
| E8 | A tool not registered at all, reached through an allow-listed name | B3 | Denied before approval and before execution | `test_allowed_but_unregistered_tool_blocked`, `test_unregistered_tool_denied_without_asking_approver` |
| E9 | One signing key can mint any role for any tenant | B7 | **no control** — a single HMAC secret is both issuer and verifier authority | n/a |

## Residual gaps

Accepted for this version, with the reason. These are the honest answer to
"what would you do next", and none of them is claimed as controlled.

1. **Token replay (S4).** No `jti` store, no sender binding. Short TTLs reduce
   the window; they do not close it. A deployment should verify an OIDC token
   from a real identity provider instead.
2. **Policy and key integrity (T1, E9).** Whoever can write the policy file or
   read the signing key owns every decision the gateway makes. Needs
   file-system permissions outside the process, signed policy bundles, and an
   asymmetric scheme so the verifier cannot mint tokens.
3. **Audit head not persisted (T3).** The library can detect truncation; the
   project never stores the head, so in practice it cannot.
4. **Arguments in the clear (I5).** Accountability was chosen over
   confidentiality. Redaction by argument name is the obvious next control.
5. **String path matching (I4).** `..`, `.env` and friends are pattern-matched,
   not canonicalised. Symlinks, alternate encodings and Windows separators are
   not resolved. `Path.resolve()` against an allowed root would be stronger.
6. **No budget or rate limit (D1, I6).** An allowed tool can be called as often
   as the agent likes, which is a slow exfiltration channel and a cost risk.
7. **Single-writer audit log (D3).** Concurrency is documented, not enforced.
8. **Host trust (R3).** Clock and process integrity are assumed.
9. **No live model and no MCP adapter.** Everything here measures enforcement
   against scripted calls. It does not measure how often a real LLM is
   successfully injected.
