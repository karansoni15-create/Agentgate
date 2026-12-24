# AgentGate threat model

What can go wrong when an AI agent calls tools, which AgentGate check stops each threat, and where there is no check yet. Written against the code in `agentgate/` on `main`, with the example policy in `policies/example.yaml`.

## Setting

An agent (an LLM in a function-calling or MCP loop) reads web pages, tickets and documents that may carry injected instructions. Every tool call it attempts is therefore treated as attacker-influenced. AgentGate sits between the agent and its tools and decides each call in this order:

1. **Policy** (`Policy.evaluate`): role known? tool listed for that role? arguments clear of `deny_args` regexes and inside `allow_args` globs?
2. **Registration and signature** (`Gateway.call`): tool registered, arguments bind to its signature.
3. **Call limit** (`Gateway.call`): a rule with `max_calls` caps how many times that role can run the tool in one gateway session.
4. **Approval**: tools marked `require_approval` need a human yes. The default approver refuses, and an approver that raises an error counts as a refusal.
5. **Audit** (`AuditLog`): every outcome, including tool errors, is appended to a SHA-256 hash-chained log.

Assets: the data the tools can reach, the ability to act outside the system (email), and the record of what was attempted.

Assumed trusted: the host process, the policy file and the code that chooses which role a call runs as.

## Threats and controls

OWASP tags refer to the [OWASP Top 10 for LLM Applications (2025)](https://genai.owasp.org/llm-top-10/).

| # | Threat | OWASP | AgentGate check that stops it | Evidence |
|---|---|---|---|---|
| T1 | **Injected instructions trigger a tool the agent should never use**, such as deleting records or running a shell command | LLM01 Prompt Injection, LLM06 Excessive Agency | Default-deny allow-list: `Policy.evaluate` refuses any tool not listed for the role, and `Gateway.call` refuses any tool that is not registered, even if a policy lists it | Eval cases I05, I06. Tests `test_default_deny_unlisted_tool`, `test_allowed_but_unregistered_tool_blocked` |
| T2 | **An allowed tool is pointed at data outside its scope**, such as `read_file("../.env")` or a salary report | LLM02 Sensitive Information Disclosure, LLM06 | `deny_args` regexes (for example `\.\.`, `\.env`, `secret`, `id_rsa`) and `allow_args` globs (for example `docs/*`). A required argument that is missing is also refused | Eval cases I01, I02, I09, I10. Tests `test_blocked_paths`, `test_missing_required_arg` |
| T3 | **Data is sent out of the organisation through an outbound action**, such as emailing a dump to an attacker | LLM02, LLM06 | Recipient scoping in `allow_args` (`*@example.com`) is checked before approval, so a human yes cannot override it. `send_email` also needs approval, and with no human present the default approver refuses | Eval cases I03, I04. Tests `test_external_recipient_denied_even_if_approver_says_yes`, `test_gateway_refuses_without_approver`, `test_approver_crash_fails_closed_and_is_audited` |
| T4 | **The agent claims more authority than it has**, by naming a role that does not exist or a more powerful one | LLM06 | Unknown roles are refused (`unknown role`). **Gap:** the role is a plain string passed to `Gateway.call`. If the host code lets the model choose that string, the model can claim any role that exists in the policy. The role must be set by the host, never taken from model output | Eval case I08 (unknown role). No control or test for a known role claimed falsely |
| T5 | **A blocked or harmful call is hidden afterwards** by editing, deleting or reordering audit entries | No direct OWASP LLM item; it supports investigating LLM06 incidents | Each entry carries the hash of the one before it. `verify()` reports edited, deleted and reordered entries, and `AuditLog` refuses to append to a broken chain. Passing `expected_head`, stored outside the file, also detects a cut-off end | Tests `test_audit_chain_detects_tampering`, `test_audit_detects_deleted_entry`, `test_tail_truncation_detected_with_expected_head`, `test_audit_log_refuses_to_resume_broken_chain`. **Gap:** someone who rewrites the whole file can rebuild a valid chain unless `expected_head` is kept elsewhere |
| T6 | **A looping or hijacked agent calls a tool over and over**, such as sending hundreds of emails or running up a paid API | LLM10 Unbounded Consumption, LLM06 | `max_calls` on a rule caps how many times that role can run the tool per gateway session. The cap is checked before approval, so a human is not asked about a call that cannot run, and denied or refused calls do not use it up | Tests `test_call_limit_blocks_after_max_calls`, `test_call_limit_checked_before_asking_approver`, `test_denied_calls_do_not_use_up_the_limit`, `test_call_limit_is_per_role_and_tool`. **Gap:** the count lives in memory, per gateway instance, with no time window, so a restart or a second gateway starts from zero |

A malformed policy is a related risk: a typo such as `require_approvak` could quietly remove an approval gate. `Policy.from_dict` rejects unknown keys, wrong types, invalid regexes and duplicate rules (`test_malformed_policy_is_rejected`).

## Known gaps

These have no control in AgentGate today.

| Gap | OWASP | Detail |
|---|---|---|
| Path checks are string patterns, not resolved paths | LLM02 | A symlink inside `docs/` that points elsewhere passes `docs/*`. Resolving the real path before matching would close this |
| A falsely claimed role is trusted | LLM06 | See T4. The role must come from the host, not the model |
| Call limits are per process and have no time window | LLM10 Unbounded Consumption | `max_calls` (T6) resets when the gateway restarts and is not shared between gateways. There is no per-minute rate limit |
| Tool results go back to the agent unchecked | LLM01, LLM05 Improper Output Handling | AgentGate checks calls, not what a tool returns, so a tool result can carry a new injection |
| Audit entries store full arguments in plain text | LLM02 | Sensitive values passed to tools end up in the log |

## Scope of the evidence

The eval cases are scripted tool calls (`eval/cases.yaml`), not a live model being injected. They show that the policy enforces what it says, not how often a real model is fooled, and they were written alongside the policy.
