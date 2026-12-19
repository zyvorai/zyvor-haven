# MCP client configuration examples

Copy one of these into your client and replace the throwaway values. See [docs/mcp.md](../../docs/mcp.md).

| File | Client |
|---|---|
| `claude-code.mcp.json` | Claude Code (`.mcp.json` in a project, or `claude mcp add-json`) |
| `claude-desktop.json` | Claude Desktop (`claude_desktop_config.json`; use the absolute path of `haven`) |
| `cursor.mcp.json` | Cursor (`.cursor/mcp.json`) |
| `remote-http.mcp.json` | a remote `haven mcp serve --transport http` with a Haven-issued token |

The agent credential lives in a file (mode 0600), never in this JSON. The servers start read-only; add
`"--allow-write"` to `args` only when you want an agent to change Haven.
