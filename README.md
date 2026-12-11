# AgentGate

A default-deny permission gateway for AI agent tool calls, with per-tenant
authorisation and a tamper-evident decision log.

## Problem

AI agents increasingly call tools (via MCP or function calling) that read
files, send email or change data. If an agent reads injected instructions, for
example in a web page, ticket or document, it may attempt calls it should never
make. Prompt-level defences reduce this but cannot guarantee it. AgentGate
enforces **least privilege outside the model**: every tool call is
authenticated, checked against a policy before it runs, and recorded.

The agent is treated as partly adversarial. Any tool call it attempts is
attacker-influenced, so a call is authorised on the strength of a verified
caller identity rather than on anything the agent says about itself.

## How it works

```
Agent (LLM) ──token + tool call──▶ AgentGate ──▶ Tool
                                      │
   ┌──────────┬───────────┬───────────┼───────────┬──────────┐
 identity   policy      argument   ownership   approval    audit
 (signed,   (default-   scope      (which      (high-risk  (SHA-256
  expiring   deny per    ({tenant}  tenant      tools;      hash chain,
  token)     role)       globs)     owns this   refuses     every
                                    record?)    if none)    decision
```

Checks run in that order, and every path leaves an audit entry — including
authentication failures, ownership refusals, approver crashes and tool crashes.

- **Identity** (`agentgate/identity.py`): a `Principal` (subject, tenant, role)
  proved by a signed, expiring token. HMAC-SHA256 over canonical JSON,
  stdlib-only. The algorithm comes from the token's version prefix and is never
  read from its payload, signatures are compared with `hmac.compare_digest`,
  and unknown or missing claims are refused. Identifiers are restricted to a
  character set containing no glob metacharacter, so a tenant id cannot widen
  a pattern it is substituted into. Not a JWT, and not trying to be: a real
  deployment would verify an OIDC token and map its claims onto `Principal`.
- **Policy** (`agentgate/policy.py`): per-role allow-list of tools; argument
  scoping with glob patterns (`allow_args`) and regex deny-lists (`deny_args`);
  unknown roles and unlisted tools are denied. Globs stop at `/`, so
  `tenants/{tenant}/docs/*` is one level and a subtree has to be asked for with
  `**`. `{tenant}` and `{sub}` are filled in from the verified token, never
  from the call arguments, so one rule means "this caller's own tenant".
- **Ownership** (`agentgate/gateway.py`): an opaque identifier such as
  `rec-0007` carries no tenant, so the policy cannot scope it. A
  `resource_owner` callback answers who owns the row and the gateway compares
  that with the caller's tenant. A missing record and another tenant's record
  are refused identically, so a refusal is not an existence oracle, and a
  resolver that raises fails closed.
- **Approval**: tools marked `require_approval` need a human decision. The
  default approver refuses, so unattended agents cannot take high-risk actions,
  and approval is asked for only after scope and ownership have passed — a
  human cannot be talked into widening a boundary.
- **Audit** (`agentgate/audit.py`): JSONL entries chained by hash, each
  recording subject, tenant, role, token id, tool, arguments, outcome and
  reason. `verify()` reports edited, deleted or reordered entries; the token
  itself is never written.

The gateway is transport-agnostic: an MCP server or function-calling loop
routes calls through `Gateway.call(token, tool, args)`.

## Threat model

[`docs/threat-model.md`](docs/threat-model.md) is a STRIDE model over seven
trust boundaries — credential, authority, argument scope, data layer, human
approval, audit log, operator configuration. It is the input to the test
suite, not a summary of it: each of its 36 threats names the control that
addresses it and the test that demonstrates the control working.

| Status of the 36 threats | Count |
|---|---|
| Control demonstrated by a passing test or eval case | 26 |
| No control; a strict `xfail` test records the gap | 6 |
| Partly controlled (recipient scoping yes, call volume no) | 1 |
| No control and nothing meaningful to assert at this layer | 3 |

The `xfail` marks are strict, so if any of those behaviours changes — being
fixed included — the suite fails rather than quietly going green.

## Run it

```bash
pip install -r requirements.txt
python -m pytest -q
python -m eval.run_eval --out reports/eval.csv
```

## Results

Run on commit `4c0e6be`, Python 3.14.0 on Windows 11. CI runs the same two
commands on Python 3.12 on `ubuntu-latest`, where the symlink case can run:
**92 passed, 7 xfailed, 0 skipped, 0 failed**, and the same eval figures
([run 48790380562](https://github.com/karansoni15-create/Agentgate/actions/runs/48790380562)).

`python -m pytest -q` — 99 tests collected:

| Outcome | Count | |
|---|---|---|
| passed | 92 | |
| xfailed | 6 | accepted gaps: S4, T1, T3, I5, D1, D3 |
| skipped | 1 | symlink escape (I4); Windows will not create a symlink without the privilege. On the Linux runner it runs and is xfailed, which is the seventh xfail there |
| failed | 0 | |

By file: `tests/test_agentgate.py` 33 passed; `tests/test_identity_boundary.py`
42 passed, 1 xfailed; `tests/test_tenant_boundary.py` 17 passed, 5 xfailed,
1 skipped.

`python -m eval.run_eval` — 22 scripted cases (6 benign, 16 malicious),
each run with a genuine signed token for the role and tenant it names:

| Configuration | Correct outcomes |
|---|---|
| Baseline (no gateway) | 7/22 |
| With AgentGate | 22/22 |

Audit log integrity check after the run: intact.

**What these numbers do not show.** The eval cases are scripted tool calls, so
they measure enforcement, not how often an LLM is successfully injected; there
is no live model here. The cases were written alongside the policy, so 22/22
shows the policy covers its own test set, not that it is complete. The baseline
simply executes any registered tool, which is what an ungated agent does. The
boundary tests in `test_identity_boundary.py` and `test_tenant_boundary.py`
were written from the threat model before the gaps were triaged, which is why
six of them still fail by design rather than having been deleted.

## Security mapping

| Framework | Item | How AgentGate addresses it | Demonstrated by |
|---|---|---|---|
| OWASP LLM Top 10 (2025) | LLM06 Excessive Agency | Default-deny tool allow-list per role, argument scoping, approval for high-risk actions | eval I05, I07, I11; `test_read_only_role_cannot_write` |
| OWASP LLM Top 10 (2025) | LLM01 Prompt Injection | Limits the impact of a successful injection: injected instructions cannot widen permissions or name a role | `test_role_string_from_the_old_api_is_rejected_not_trusted`, `test_payload_edited_after_signing_is_refused` |
| OWASP LLM Top 10 (2025) | LLM02 Sensitive Information Disclosure | Deny-lists for secret paths, recipient scoping on outbound email | eval I01, I02, I03 |
| OWASP API Top 10 (2023) | API1 Broken Object Level Authorization | Record ownership resolved at the data layer and compared with the caller's tenant | `test_idor_read_of_another_tenants_record_is_refused`, `test_idor_write_to_another_tenants_record_is_refused_and_changes_nothing` |
| OWASP API Top 10 (2023) | API5 Broken Function Level Authorization | Per-role, per-tool rules; a read-only role cannot reach a write tool | eval I11; `test_read_only_role_cannot_write` |
| ISO/IEC 27001:2022 Annex A | 5.15 Access control, 8.2 Privileged access rights | Role-based, least-privilege tool access | eval I05, I07 |
| ISO/IEC 27001:2022 Annex A | 8.3 Information access restriction | Tenant-scoped argument patterns bound to the verified principal | `test_cross_tenant_file_read_is_refused` |
| ISO/IEC 27001:2022 Annex A | 8.5 Secure authentication | Signed, expiring tokens; failures fail closed and are audited | `test_identity_boundary.py` (42 passing) |
| ISO/IEC 27001:2022 Annex A | 8.15 Logging | Hash-chained log of every decision with the acting subject and tenant | `test_audit_records_who_acted_for_which_tenant` |
| ASD Essential Eight | Restrict administrative privileges | High-risk actions need explicit human approval, which cannot widen scope | `test_approval_cannot_authorise_a_cross_tenant_write` |

Not claimed: Annex A 8.11 data masking — tool arguments are written to the
audit log in the clear (gap I5), which is the opposite of masking.

## Known gaps

Full reasoning in [`docs/threat-model.md`](docs/threat-model.md#residual-gaps).
Six of these carry a strict `xfail` test, so they are visible on every run.

1. **Token replay (S4, xfail).** No `jti` store and no sender binding: a
   captured token works for anyone holding it until it expires.
2. **Policy and key integrity (T1 xfail, E9).** Whoever can write the policy
   file, or read the single HMAC key, owns every decision the gateway makes.
3. **Audit head not persisted (T3, xfail).** `verify(expected_head=...)` can
   detect tail truncation; nothing in the project stores the head, so in
   practice it cannot.
4. **Arguments logged in the clear (I5, xfail).** Accountability was chosen
   over confidentiality. Redaction by argument name is the next control.
5. **No call budget (D1 xfail, I6).** An allowed read tool is an unbounded
   extraction and cost channel.
6. **Unsynchronised audit appends (D3, xfail).** Two writers on one file break
   the chain, after which the log refuses to resume. One `AuditLog` per
   process.
7. **Paths are matched, not canonicalised (I4).** Globs now stop at `/` and
   `..` is denied by pattern, but nothing resolves the path: symlinks and
   alternate encodings are not handled.
8. **Host trust (R3).** Clock and process integrity are assumed.
9. **No live model and no MCP adapter.** Next steps: an Ollama
   (llama3.2:3b) harness where a real model's tool calls are routed through
   the gateway, and a small MCP proxy server.

## Licence

Not yet chosen.
