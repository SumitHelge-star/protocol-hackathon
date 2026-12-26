# TriageIQ MCP Server (`mcp-server`)

Official Python Model Context Protocol (`mcp==1.30.0`, `FastMCP`) bridge allowing external MCP clients (such as Claude Desktop or SOC copilots) to inspect TriageIQ telemetry safely over `stdio` or Bearer-authenticated `streamable-http`.

## Security Model

- **Zero Database Credentials:** Talks exclusively to Next.js API routes (`/api/incidents`, `/api/actions`, `/api/ai/investigate`, `/api/audit`, `/api/incidents/[id]/propose`) and optional `agent-service` KB search. Never holds `SUPABASE_SERVICE_ROLE_KEY`.
- **Single-Proposal Boundary:** Exposes `8` read-only tools plus **one** state-changing tool (`propose_response`) which strictly queues a `Pending` proposal for human review. There is **no** tool to `approve`, `reject`, `execute`, `verify`, `resolve`, `disable`, `reset`, `delete`, or `block`.
- **Session Isolation & Privacy:** Every call validates `demo_session` (`^demo-[a-zA-Z0-9_-]{3,59}$`), masks usernames by default (`MCP_MASK_USERNAMES=true`), excludes Live mode unless `LIVE_MODE_ENABLED=true`, rate-limits callers, wraps payloads in `<UNTRUSTED_DATA>` with injection flags, and records audit entries as `actor="mcp-client"`.

## Local Setup & Run

```bash
cd mcp-server
uv venv --python 3.12
uv pip install --python .venv/Scripts/python.exe -e ".[dev]"

# stdio transport (for Claude Desktop / local IDE MCP clients)
.venv/Scripts/python.exe -m app.server --transport stdio

# streamable-http transport (requires MCP_SERVER_TOKEN Bearer auth)
export MCP_SERVER_TOKEN="replace-with-strong-bearer-token"
.venv/Scripts/python.exe -m app.server --transport streamable-http --host 127.0.0.1 --port 8002
```

## Claude Desktop `stdio` Configuration Snippet

```json
{
  "mcpServers": {
    "triageiq": {
      "command": "/path/to/repo/mcp-server/.venv/bin/python",
      "args": ["-m", "app.server", "--transport", "stdio"],
      "env": {
        "TRIAGEIQ_WEB_URL": "http://127.0.0.1:3000",
        "TRIAGEIQ_DEFAULT_SESSION": "demo-claude-desktop",
        "LIVE_MODE_ENABLED": "false",
        "MCP_MASK_USERNAMES": "true"
      }
    }
  }
}
```

## Example Client Prompts

- *"List my active High/Critical incidents in TriageIQ (`list_incidents`) and pull timeline + evidence for the top one."*
- *"Use `triage_incident` on `INC-0034`, inspect `playbook://PB-001`, summarize findings with `EVT-*` citations, and queue a pending proposal via `propose_response` if justified."*
