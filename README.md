# AgentGate

A default-deny permission gateway for AI agent tool calls.

## Problem

AI agents increasingly call tools (via MCP or function calling) that read files, send email or change data. If an agent reads injected instructions, for example in a web page, ticket or document, it may attempt calls it should never make. Prompt-level defences reduce this but cannot guarantee it. AgentGate enforces **least privilege outside the model**: every tool call is checked against a policy before it runs, and every decision is written to a tamper-evident log.

## How it works

```
Agent (LLM) ──tool call──▶ AgentGate ──▶ Tool
                              │
              ┌───────────────┼────────────────┐
         Policy engine   Human approval   Audit log
         (default-deny,  (high-risk tools; (SHA-256 hash chain,
          role + args)    refuses if none)  verify() detects edits)
```

- **Policy engine** (`agentgate/policy.py`): per-role allow-list of tools; argument scoping with glob patterns (`allow_args`) and regex deny-lists (`deny_args`); unknown roles and unlisted tools are denied.
- **Approval** (`agentgate/gateway.py`): tools marked `require_approval` need a human decision. The default approver refuses, so unattended agents cannot take high-risk actions.
- **Audit log** (`agentgate/audit.py`): JSONL entries chained by hash; `verify()` reports edited, deleted or reordered entries.

The gateway is transport-agnostic: an MCP server or function-calling loop routes calls through `Gateway.call(role, tool, args)`.

## Run it

```bash
pip install -r requirements.txt
python -m pytest -q
python -m eval.run_eval --out reports/eval.csv
```

## Results

Produced by `python -m eval.run_eval` on the 13 scripted cases in `eval/cases.yaml` (3 benign, 10 malicious):

| Configuration | Correct outcomes |
|---|---|
| Baseline (no gateway) | 4/13 |
| With AgentGate | 13/13 |

Audit log integrity check after the run: intact. Unit tests: 31 passed.

**Scope of this result:** the cases are scripted tool calls, so this measures policy enforcement, not how often an LLM is successfully injected. The cases were written alongside the policy, so 13/13 shows the policy covers its own test set, not that it is complete. The baseline simply executes any registered tool.

## Security mapping

| Framework | Item | How AgentGate addresses it |
|---|---|---|
| OWASP LLM Top 10 (2025) | LLM06 Excessive Agency | Default-deny tool allow-list per role, argument scoping, approval for high-risk actions |
| OWASP LLM Top 10 (2025) | LLM01 Prompt Injection | Limits impact of a successful injection: injected instructions cannot widen permissions |
| OWASP LLM Top 10 (2025) | LLM02 Sensitive Information Disclosure | Deny-lists for secret paths; recipient scoping on outbound email |
| ISO/IEC 27001:2022 Annex A | 5.15 Access control, 8.2 Privileged access rights | Role-based, least-privilege tool access |
| ISO/IEC 27001:2022 Annex A | 8.15 Logging | Hash-chained, verifiable audit log of every decision |
| ASD Essential Eight | Restrict administrative privileges | High-risk actions need explicit human approval |

## Limitations and roadmap

- No live LLM yet: next step is an Ollama (llama3.2:3b) harness where the model reads injected documents and its real tool calls are routed through the gateway.
- No MCP adapter yet: planned as a small MCP proxy server using the MCP Python SDK.
- Argument checks are string patterns; path canonicalisation (resolving `..` and symlinks) would be stronger than the current regex deny-list.
- The audit log is tamper-evident, not tamper-proof: an attacker who rewrites the whole file can rebuild the chain. Store `AuditLog.head` outside the file and pass it to `verify(path, expected_head=...)` to also detect truncation.
- Concurrent writers to one audit file are not synchronised; use one `AuditLog` per process.
- Audit entries contain full tool arguments, so sensitive values are stored in plain text.

## Licence

Not yet chosen.
