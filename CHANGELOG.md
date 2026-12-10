# Changelog

## 0.1.0

First release.

- 14 Sigma-style detection rules across llm_app, mcp, agent and ml_platform, each mapped to
  OWASP LLM Top 10 and MITRE ATLAS and shipped with true-positive and benign test events.
- A dependency-light matcher implementing a practical Sigma subset (field modifiers, dot-path
  access, list-OR, and/or/not + aggregate conditions) with a schema validator.
- `aidetect validate` / `test` / `scan` CLI; reference log schema in docs/.
