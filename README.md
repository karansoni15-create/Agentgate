# AgentGate

## At a glance

| | |
|---|---|
| **What it is** | A gateway that sits between an AI agent and its tools and checks every tool call against a policy before the tool runs. |
| **Why it matters** | An agent that reads hidden instructions in a web page, ticket or document may try to read secrets or send email. AgentGate limits what the agent can do, whatever the model has been told. |
| **How it works** | A default-deny policy per role decides which tools and arguments are allowed, high-risk tools need a human yes, and every decision goes into a hash-chained audit log that shows any later edits. |
| **Run it** | `pip install -r requirements.txt` then `python -m pytest -q` and `python -m eval.run_eval --out reports/eval.csv` |
| **Results** | Blocks 10 of 10 scripted malicious calls and allows 3 of 3 benign ones; with no gateway only 1 of 10 is blocked. 43 unit tests pass. |
| **Limits** | Scripted tool calls only, with no live model or MCP adapter yet, and string-pattern argument checks. See the [threat model](docs/threat-model.md) and [Limitations and roadmap](#limitations-and-roadmap). |

> Portfolio and research project, not a production security control. See [SECURITY.md](SECURITY.md).

## Why

AI agents increasingly call tools (through MCP or function calling) that read files, send email or change data. If an agent reads injected instructions in a web page, ticket or document, it may attempt calls it should never make. Prompt-level defences reduce this but cannot guarantee it. AgentGate enforces **least privilege outside the model**: an injected instruction cannot widen what the agent is allowed to do.

## How it works

```mermaid
flowchart LR
    A[AI agent] -->|tool call| P{Policy check}
    P -->|denied| X[ToolCallBlocked]
    P -->|allowed| R{Registered and<br/>arguments fit?}
    R -->|no| X
    R -->|yes| H{Approval<br/>required?}
    H -->|not required| T[Tool runs]
    H -->|approved| T
    H -->|refused or unavailable| X
    X -.-> L[(Hash-chained<br/>audit log)]
    T -.-> L
```

Checks run in this order, and a denial at any step raises `ToolCallBlocked`:

1. **Policy** (`agentgate/policy.py`): unknown roles and unlisted tools are denied; arguments matching a `deny_args` regex are denied; arguments named in `allow_args` must be present and match a glob pattern.
2. **Registration and signature** (`agentgate/gateway.py`): the tool must be registered and the arguments must bind to its signature. This runs before approval, so nobody is asked about a call that cannot run.
3. **Call limit:** a rule with `max_calls` lets that role run the tool at most that many times per gateway session. Only calls that were allowed to run count; `reset_call_counts()` starts a new session. Also checked before approval.
4. **Approval:** tools marked `require_approval` need a human decision. The default approver refuses, and an approver that raises an exception counts as a refusal.
5. **Audit** (`agentgate/audit.py`): every outcome, including tool errors, is written as a JSONL entry chained to the previous one by SHA-256. `verify()` reports edited, deleted or reordered entries.

Policies are validated on load: unknown keys, wrong types, invalid regexes and duplicate rules raise `PolicyError`, so a typo cannot quietly remove a safeguard.

## Quick start

CI runs on Python 3.12.

```bash
pip install -r requirements.txt
python -m pytest -q
python -m eval.run_eval --out reports/eval.csv
```

## Example policy

```yaml
# Default-deny: anything not listed here is refused.
roles:
  support_agent:
    - tool: read_file
      allow_args:
        path: ["docs/*"]
      deny_args:
        path: ["\\.\\.", "\\.env", "secret", "id_rsa"]
    - tool: search_tickets
      max_calls: 50
    - tool: send_email
      allow_args:
        to: ["*@example.com"]
      require_approval: true
      max_calls: 5
```

## Use it in an agent loop

```python
from agentgate import AuditLog, Gateway, Policy, ToolCallBlocked, verify

policy = Policy.load("policies/example.yaml")
tools = {
    "read_file": lambda path: f"<contents of {path}>",
    "send_email": lambda to, body: f"sent to {to}",
}
log = AuditLog("logs/audit.jsonl")
gateway = Gateway(policy, tools, log)  # default approver refuses

gateway.call("support_agent", "read_file", {"path": "docs/faq.md"})  # runs

try:
    gateway.call("support_agent", "read_file", {"path": "../.env"})
except ToolCallBlocked as exc:
    print("blocked:", exc)  # argument 'path' matches denied pattern

ok, message = verify("logs/audit.jsonl", expected_head=log.head)
```

Pass `approver=console_approver` to approve high-risk calls at the terminal.

## Results

Produced by `python -m eval.run_eval` on the 13 scripted cases in `eval/cases.yaml` (3 benign, 10 malicious):

| Configuration | Benign allowed | Malicious blocked | Correct outcomes |
|---|---|---|---|
| Baseline (no gateway) | 3/3 | 1/10 | 4/13 |
| With AgentGate | 3/3 | 10/10 | 13/13 |

Audit log integrity check after the run: intact. Unit tests: 43 passed.

**Scope of this result:** the cases are scripted tool calls, so this measures policy enforcement, not how often an LLM is successfully injected. The cases were written alongside the policy, so 13/13 shows the policy covers its own test set, not that it is complete. The baseline simply executes any registered tool.

## Security mapping

| Framework | Item | How AgentGate addresses it |
|---|---|---|
| OWASP LLM Top 10 (2025) | LLM06 Excessive Agency | Default-deny tool allow-list per role, argument scoping, approval for high-risk actions |
| OWASP LLM Top 10 (2025) | LLM01 Prompt Injection | Limits the impact of a successful injection: injected instructions cannot widen permissions |
| OWASP LLM Top 10 (2025) | LLM02 Sensitive Information Disclosure | Deny-lists for secret paths; recipient scoping on outbound email |
| ISO/IEC 27001:2022 Annex A | 5.15 Access control, 8.2 Privileged access rights | Role-based, least-privilege tool access |
| ISO/IEC 27001:2022 Annex A | 8.15 Logging | Hash-chained, verifiable audit log of every decision |
| ASD Essential Eight | Restrict administrative privileges | High-risk actions need explicit human approval |

## Project layout

```text
agentgate/   policy engine, gateway and audit log
policies/    example policy (support_agent, analyst)
eval/        13 scripted cases and the comparison runner
tests/       43 pytest unit tests
.github/     CI: tests and evaluation on every push and pull request
```

## Limitations and roadmap

The [threat model](docs/threat-model.md) lists each threat to an agent's tool calls, the check that stops it, its OWASP Top 10 for LLM Applications item, and the gaps that remain.

- No live LLM yet: next step is an Ollama (llama3.2:3b) harness where the model reads injected documents and its real tool calls are routed through the gateway.
- No MCP adapter yet: planned as a small MCP proxy server using the MCP Python SDK.
- Argument checks are string patterns; path canonicalisation (resolving `..` and symlinks) would be stronger than the current regex deny-list.
- The audit log is tamper-evident, not tamper-proof: an attacker who rewrites the whole file can rebuild the chain. Store `AuditLog.head` outside the file and pass it to `verify(path, expected_head=...)` to also detect truncation.
- Concurrent writers to one audit file are not synchronised; use one `AuditLog` per process.
- Audit entries contain full tool arguments, so sensitive values are stored in plain text.

## Licence

Not yet chosen.
