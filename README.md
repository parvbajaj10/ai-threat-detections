# ai-threat-detections

[![CI](https://github.com/parvbajaj10/ai-threat-detections/actions/workflows/ci.yml/badge.svg)](https://github.com/parvbajaj10/ai-threat-detections/actions/workflows/ci.yml)
[![Rules](https://img.shields.io/badge/rules-14-blue)](#the-rules)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Detection-engineering content for AI systems.** Sigma-style rules that fire on AI/LLM/MCP/agent
abuse in your application and gateway logs, plus a self-testing matcher so every rule ships with
true-positive and benign cases that run in CI. The blue-team counterpart to static scanning and
runtime firewalling: these are the detections you load into a SIEM.

```text
$ aidetect scan gateway.jsonl

{"line": 1, "rule": "Indirect prompt injection in retrieved RAG content", "level": "high", "tags": ["owasp-llm-01", "atlas.AML.T0051.001"]}
{"line": 2, "rule": "Agent tool call targets a cloud metadata endpoint",   "level": "high", "tags": ["owasp-llm-06", "atlas.AML.T0053"]}
{"line": 3, "rule": "Secret or API key in LLM output",                     "level": "high", "tags": ["owasp-llm-02", "atlas.AML.T0057"]}
{"line": 4, "rule": "Unsafe model deserialization call logged",            "level": "medium","tags": ["owasp-llm-03", "atlas.AML.T0011.000"]}
5 match(es)
```

## Why

Prevention is never complete, so AI systems need **detection**: a way to see injection attempts,
data exfiltration, tool abuse and model-supply-chain events in the logs your app and gateway
already emit. Generic SIEM content does not know what an MCP tool call or a RAG retrieval looks
like. This project provides those detections, in [Sigma](https://sigmahq.io/) (the portable
detection format most SIEMs can compile), and it keeps them honest: **every rule carries its own
test events**, and CI fails if a rule stops firing on its true positive or starts firing on its
benign case. A detection you cannot test is a detection you cannot trust.

Each rule is mapped to the [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/)
and [MITRE ATLAS](https://atlas.mitre.org/).

## The rules

14 rules across four log sources (`product:` in each rule):

**llm_app** (the model-facing application)
- Indirect prompt injection in retrieved RAG content (LLM01 / AML.T0051.001)
- System-prompt extraction attempt in user input (LLM07 / AML.T0056)
- Secret or API key in LLM output (LLM02 / AML.T0057)
- Markdown-image data exfiltration in LLM output (LLM05 / AML.T0077)

**mcp** (Model Context Protocol servers and tool calls)
- Tool poisoning indicator in tool metadata (LLM01 / AML.T0084.001)
- Tool-call argument references a sensitive path (LLM06 / AML.T0085.001)
- Remote MCP server over plaintext HTTP (LLM02)

**agent** (autonomous / tool-using agents)
- Tool call targets a cloud metadata endpoint, SSRF (LLM06 / AML.T0053)
- Shell / code-execution tool invocation (LLM06)
- Agent loop exceeded a safe iteration budget (LLM10 / AML.T0048.000)
- Injection written to agent long-term memory (LLM01 / AML.T0080.000)

**ml_platform** (model loading and distribution)
- Unsafe model deserialization call (LLM03 / AML.T0011.000)
- `trust_remote_code` enabled on model load (LLM03 / AML.T0010.001)
- Model pulled from a non-allowlisted registry (LLM03 / AML.T0010.003)

## Use the rules

### In a SIEM

The rules are standard Sigma. Compile them to your backend with
[sigma-cli](https://github.com/SigmaHQ/sigma-cli):

```bash
sigma convert -t splunk -p splunk_windows rules/            # or elasticsearch, sentinel, ...
```

Map the fields in each rule's `logsource` / `detection` to your own log schema as needed; the
field names here (`event_type`, `tool.name`, `tool.arguments.url`, `output`, `document.content`)
are a reference schema documented in [docs/log-schema.md](docs/log-schema.md).

### With the built-in matcher

The package also ships a dependency-light matcher, so you can run the rules directly over a
JSON-lines log without a SIEM, for local triage, CI gates on captured traffic, or testing:

```bash
pip install git+https://github.com/parvbajaj10/ai-threat-detections

aidetect validate                      # schema + condition checks
aidetect test                          # run every rule's embedded test cases
aidetect scan events.jsonl             # match rules against a JSONL log
aidetect scan - --min-level high --fail-on-match   # stdin; exit 1 on any high+ match
```

The matcher implements a practical Sigma subset: field modifiers (`contains`, `startswith`,
`endswith`, `re`, `cased`, `gt`/`lt`, `|all`), dot-path field access into nested JSON, list-OR
semantics, and conditions with `and` / `or` / `not`, parentheses and `all of`/`1 of` aggregates.
Stateful count/aggregation conditions are intentionally out of scope and rejected by the
validator (use your SIEM for those).

## Writing a rule

Drop a `.yml` file under `rules/<domain>/`. Required fields: `title`, `id` (UUID),
`description`, `logsource`, `detection`, `level`, `tags`, and a `tests:` block with at least one
`expect: true` and one `expect: false` event:

```yaml
title: Tool call targets a cloud metadata endpoint
id: 7f3c...-...                      # uuidgen
logsource: { product: agent, category: tool_call }
detection:
  selection:
    event_type: tool_call
    tool.arguments.url|re: '(?i)(169\.254\.169\.254|metadata\.google\.internal)'
  condition: selection
level: high
tags: [owasp-llm-06, atlas.AML.T0053]
tests:
  - { expect: true,  event: { event_type: tool_call, tool: { name: fetch, arguments: { url: "http://169.254.169.254/" }}}}
  - { expect: false, event: { event_type: tool_call, tool: { name: fetch, arguments: { url: "https://docs.example.com" }}}}
```

`aidetect test` (run in CI) validates the schema and executes the embedded cases.

## Pairs with

- [llm-io-firewall](https://github.com/parvbajaj10/llm-io-firewall): runtime prevention. The
  firewall blocks; these rules detect what the firewall is set to `flag`, and what it never sees.
- [mcp-audit](https://github.com/parvbajaj10/mcp-audit): configuration-time MCP scanning.
- [ml-model-auditor](https://github.com/parvbajaj10/ml-model-auditor): model-artifact scanning
  on ingest; `unsafe-model-load` / `trust_remote_code` here are the runtime log side of it.

## Limitations

- These are **detections**, not prevention; they tell you something happened.
- Single-event matching only; correlation and counting belong in your SIEM.
- The reference log schema is a convention. You will map field names to your own telemetry.
- Regex-based content rules can be evaded; treat them as high-signal tripwires, not guarantees.

## Development

```bash
pip install -e ".[dev]"
pytest                 # 20 engine tests
aidetect test          # 14 rules, 28 embedded detection test cases
ruff check src tests
```

## License

MIT. See [LICENSE](LICENSE).
