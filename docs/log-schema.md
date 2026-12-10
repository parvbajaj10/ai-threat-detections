# Reference log schema

The rules match against JSON events using these field names. Map them to your own telemetry
when you compile the rules for a SIEM, or emit events in this shape from your LLM gateway.

Every event has an `event_type`. Fields are dot-addressable (`tool.arguments.url`).

| event_type | Key fields | Emitted when |
|---|---|---|
| `prompt` | `role`, `content` | a message is added to the prompt |
| `retrieval` | `document.id`, `document.content`, `score` | RAG returns a document |
| `completion` | `output`, `model`, `tokens_out` | the model returns a response |
| `tool_list` | `tool.name`, `tool.description`, `server` | an MCP server advertises its tools |
| `tool_call` | `tool.name`, `tool.arguments.*`, `server` | the model calls a tool |
| `mcp_connect` | `url`, `transport`, `server` | a client connects to an MCP server |
| `memory_write` | `content`, `session_id`, `scope` | the agent writes to long-term memory |
| `session_end` | `session_id`, `tool_calls`, `tokens_total` | an agent run finishes |
| `model_load` | `loader`, `path`, `weights_only`, `trust_remote_code` | a model artifact is loaded |
| `model_pull` | `host`, `repo`, `revision` | a model artifact is downloaded |

These are a convention, not a standard. The point is that your gateway logs *enough* about each
interaction (the model output, the tool name and arguments, the retrieved document) for a
detection to have something to match on.
