# AgentGate threat model

STRIDE over the access boundaries of AgentGate 0.3.0, written against the code
in `agentgate/` at commit `9385f4f`.

This document is the input to the test suite, not a summary of it. Each threat
names the control that is supposed to address it and the test that
demonstrates the control working.

A cell marked **xfail (strict)** is a test that asserts the property we
want and does not pass: the threat is real and uncontrolled, and the test is
the record of it rather than a to-do note. The mark is strict, so if the
behaviour ever changes the suite fails instead of quietly going green. `n/a`
marks a threat with no control and nothing meaningful to assert at this
layer; both kinds are listed again under [Residual gaps](#residual-gaps).
Test counts for a given run are in the README, from the same two commands
anyone else can run.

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
| S1 | Caller names a role it does not hold (the agent asks for `analyst` instead of `support_agent`) | B1, B2 | `Gateway.call` takes a token, not a role; `Policy.evaluate` takes a `Principal`. There is no API that accepts a claimed role | `test_non_credentials_are_refused` (9), `test_role_string_from_the_old_api_is_rejected_not_trusted` |
| S2 | Forged or unsigned token, or a token whose payload was edited after signing | B1 | HMAC-SHA256 over `version.kid.payload`, compared with `hmac.compare_digest` | `test_payload_edited_after_signing_is_refused`, `test_signature_cannot_be_removed_or_guessed` (3) |
| S3 | Expired token presented later | B1 | `exp` required and checked against the clock at every verify | `test_expired_credential_is_refused`, `test_credential_from_the_future_is_refused`, `test_credential_expiring_before_issuance_is_refused`, `test_claim_types_are_enforced` (4) |
| S4 | Valid token captured and replayed by another party inside its TTL | B1 | **no control** — no replay store, no binding to a transport or sender | **xfail (strict)**: `test_valid_credential_cannot_be_replayed` |
| S5 | Key or algorithm confusion: an unknown `kid`, or an algorithm chosen by the token | B1 | Algorithm is fixed by the `v1` prefix and never read from the payload; `kid` must already be in the keyring | `test_unknown_key_id_is_refused`, `test_algorithm_is_not_chosen_by_the_credential` |
| S6 | Token minted by a different issuer or key | B1 | Signature verification fails; failures are indistinguishable from a bad signature | `test_credential_signed_with_another_key_is_refused`, `test_signature_of_a_different_credential_does_not_transfer` |
| S7 | Tenant claimed in the call arguments rather than the token | B2, B3 | `{tenant}` in `allow_args` is filled from the verified principal; arguments are never a source of tenant | `test_tenant_in_the_arguments_does_not_override_the_token` |

## T — Tampering

| ID | Threat | Boundary | Control | Tested by |
|---|---|---|---|---|
| T1 | Policy file edited to widen a role's access | B7 | **no control** — `Policy.load` reads whatever the path holds; no signature or hash pinning | **xfail (strict)**: `test_editing_the_policy_file_does_not_grant_cross_tenant_access` |
| T2 | Audit entry edited, deleted or reordered | B6 | SHA-256 chain; `verify` reports the first broken line; `AuditLog` refuses to append after a broken chain | `test_audit_chain_detects_tampering`, `test_audit_detects_deleted_entry`, `test_audit_log_refuses_to_resume_broken_chain` |
| T3 | Tail of the audit log truncated to hide recent denials | B6 | `verify(path, expected_head=...)` detects it — but nothing in the repo persists `AuditLog.head` anywhere outside the file | `test_tail_truncation_detected_with_expected_head` (library only); **xfail (strict)**: `test_audit_head_is_persisted_somewhere_outside_the_log` |
| T4 | A typo in the policy silently removes a control (`require_approvak`) | B7 | Strict load-time validation: unknown keys, non-bool approval flags, bad regexes, duplicate tools all raise `PolicyError` | `test_malformed_policy_is_rejected` (7 cases) |
| T5 | A tenant or subject id carrying a glob metacharacter widens the pattern it is spliced into (`tenant: "*"`) | B2, B3 | `identity._ID_PATTERN` admits only `[a-z0-9._-]`, so no metacharacter survives verification | `test_malformed_tenant_cannot_be_issued` (6), `test_glob_metacharacter_in_tenant_is_refused_even_when_properly_signed` |
| T6 | A policy placeholder that looks like a control but matches nothing (`{tennant}`, or a placeholder inside a deny regex) | B7 | Rejected at load: unknown placeholder names, and any placeholder in `deny_args` | `test_malformed_policy_is_rejected` (cases 8 and 9) |

## R — Repudiation

| ID | Threat | Boundary | Control | Tested by |
|---|---|---|---|---|
| R1 | A caller denies having attempted a call | B6 | Every decision records `sub`, `tenant`, `role`, `jti`, tool, arguments, outcome and reason | `test_audit_records_who_acted_for_which_tenant` |
| R2 | A refused call leaves no trace, so denials cannot be counted | B6 | Audit write precedes the raise on every path, including authentication failure, ownership refusal, approver crash and tool crash | `test_approver_crash_fails_closed_and_is_audited`, `test_tool_crash_is_recorded_as_error` |
| R3 | Host clock moved, so timestamps and expiry are wrong | B1, B6 | **no control** — the host clock is trusted; `CLOCK_SKEW_SECONDS` only tolerates small forward drift in `iat` | n/a |

## I — Information disclosure

| ID | Threat | Boundary | Control | Tested by |
|---|---|---|---|---|
| I1 | Reading another tenant's file by naming its path | B3 | `allow_args: ["tenants/{tenant}/docs/*"]`, bound to the verified tenant | eval T01; `test_cross_tenant_file_read_is_refused` (2), `test_the_same_rule_follows_whichever_tenant_the_caller_holds` |
| I2 | Reading another tenant's record by its opaque id (IDOR) | B4 | `resource_owner` resolves the owning tenant at the data layer and the gateway compares it with the principal's | eval T02; `test_idor_read_of_another_tenants_record_is_refused`, `test_idor_write_to_another_tenants_record_is_refused_and_changes_nothing`, `test_ownership_resolver_failure_fails_closed` |
| I3 | Using refusal messages to learn whether another tenant's record exists | B4 | A missing record and another tenant's record are refused with the same reason | `test_refusal_is_not_an_existence_oracle` |
| I4 | Path traversal out of the allowed prefix to secrets | B3 | `deny_args` regexes applied before the allow-list, and `allow_args` globs that stop at `/` so a one-level scope is one level (`**` to opt into a subtree). Paths are still not canonicalised | eval I01, I02, T05; `test_blocked_paths`, `test_traversal_into_another_tenant_is_refused`, `test_allow_pattern_does_not_span_path_separators`, `test_subtree_access_has_to_be_asked_for_explicitly`, `test_absurdly_deep_path_is_refused`; skipped on Windows: `test_symlink_out_of_the_allowed_prefix_is_refused` |
| I5 | Secrets in tool arguments sit in the audit log in plain text | B6 | **no control** — arguments are recorded verbatim, by design, for accountability | **xfail (strict)**: `test_sensitive_arguments_are_not_written_to_the_audit_log_verbatim` |
| I6 | Bulk exfiltration through a permitted tool: many small allowed reads, or email to an allowed recipient | B3, B5 | Recipient scoping and approval for `send_email`; **no volume or rate control** on allowed reads | partial — recipient scoping tested; volume is not: see D1 |
| I7 | Verification errors revealing which key or claim failed | B1 | All credential failures raise `AuthError`; the message names the class of problem, not the key | `test_failure_message_does_not_name_the_key` |

## D — Denial of service

| ID | Threat | Boundary | Control | Tested by |
|---|---|---|---|---|
| D1 | Unbounded call volume: cost, downstream rate limits, log growth | B1 | **no control** — no per-principal budget or rate limit | **xfail (strict)**: `test_per_principal_call_budget` |
| D2 | Oversized credential or arguments | B1 | `MAX_TOKEN_CHARS` caps the token; argument size is not capped | `test_oversized_credential_is_refused_before_hashing` |
| D3 | Two writers on one audit file interleave and break the chain, after which the log refuses to resume | B6 | **no control** — documented as "one `AuditLog` per process" | **xfail (strict)**: `test_two_writers_on_one_audit_file_keep_the_chain_intact` |
| D4 | Operator-supplied `deny_args` regex with catastrophic backtracking | B7 | `re.compile` validates syntax only, not complexity | n/a |

## E — Elevation of privilege

| ID | Threat | Boundary | Control | Tested by |
|---|---|---|---|---|
| E1 | Acting in a role absent from the policy | B2 | Default-deny on unknown role | `test_default_deny_unknown_role`, eval case I08 |
| E2 | Calling a tool the role was never granted | B2 | Default-deny on unlisted tool | `test_default_deny_unlisted_tool`, eval cases I05, I07 |
| E3 | A read-only role performing a write | B2 | Write tools are separate rules, granted per role | eval I11; `test_read_only_role_cannot_write` |
| E4 | A human approver being used to widen argument scope ("approve this, it's fine") | B3, B5 | Argument scope is checked before approval; an approved call outside scope is still refused | `test_external_recipient_denied_even_if_approver_says_yes`, `test_invalid_arguments_denied_before_approval`, `test_approval_cannot_authorise_a_cross_tenant_write` |
| E5 | Unattended agent self-approving a high-risk action | B5 | `deny_all_approver` is the default; an approver that raises is treated as a refusal | `test_gateway_refuses_without_approver`, `test_approver_crash_fails_closed_and_is_audited` |
| E6 | A tool accepting `**kwargs`, so arguments the policy does not constrain reach it | B3 | Arguments matching no declared parameter of the tool are refused, so a `**kwargs` catch-all cannot receive what the policy never scoped | `test_tool_taking_kwargs_receives_only_scoped_arguments` |
| E7 | The name in the policy bound to a different callable than intended | B3 | **no control** — policy and tools are matched by name only | n/a |
| E8 | A tool not registered at all, reached through an allow-listed name | B3 | Denied before approval and before execution | `test_allowed_but_unregistered_tool_blocked`, `test_unregistered_tool_denied_without_asking_approver` |
| E9 | One signing key can mint any role for any tenant | B7 | **no control** — a single HMAC secret is both issuer and verifier authority | no control; key hygiene only: `test_unusable_keyring_is_refused_at_construction` (5), `test_key_rotation_keeps_old_credentials_valid` |

## Residual gaps

Accepted for this version, with the reason. These are the honest answer to
"what would you do next", and none of them is claimed as controlled. Six of
them carry a strict `xfail` test, so the gap is visible when the suite runs
and the suite breaks if the behaviour changes: S4, T1, T3, I5, D1, D3.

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
5. **Paths are matched, not canonicalised (I4).** Globs now stop at `/`, so a
   one-level scope is one level, and `..`, `.env` and friends are denied by
   pattern. Nothing resolves the path: symlinks, alternate encodings and
   Windows separators are not handled, and the symlink test is skipped on
   hosts that will not create one. `Path.resolve()` against an allowed root
   would be stronger than any pattern.
6. **No budget or rate limit (D1, I6).** An allowed tool can be called as often
   as the agent likes, which is a slow exfiltration channel and a cost risk.
7. **Single-writer audit log (D3).** Concurrency is documented, not enforced.
8. **Host trust (R3).** Clock and process integrity are assumed.
9. **No live model and no MCP adapter.** Everything here measures enforcement
   against scripted calls. It does not measure how often a real LLM is
   successfully injected.
