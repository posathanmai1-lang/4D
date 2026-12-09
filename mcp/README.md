# 4D MCP Server

Connects Claude (or any MCP-compatible client) to the 4D orchestrator running at `http://localhost:8000`.

## Setup

```bash
cd /home/Thanmai/projects/4d/mcp
python3.13 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run

```bash
source .venv/bin/activate
python server.py
```

The server speaks **MCP over stdio**. Point your Claude Desktop or Cursor config at it.

## Claude Desktop Config (`~/.config/claude/claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "4d-pentest": {
      "command": "/home/Thanmai/projects/4d/mcp/.venv/bin/python",
      "args": ["/home/Thanmai/projects/4d/mcp/server.py"]
    }
  }
}
```

> **Prerequisites**: The 4D orchestrator must be running on `localhost:8000`.  
> Start it: `cd /home/Thanmai/projects/4d/orchestrator && source .venv/bin/activate && uvicorn main:app --host 0.0.0.0 --port 8000`

## Tools

| Tool | Description |
|------|-------------|
| `list_targets` | All targets in the ledger with scope status |
| `get_coverage` | Coverage summary — per-route scores, avg, fully/zero covered counts |
| `get_gaps` | Top untested combos sorted by risk score |
| `get_findings` | All findings grouped by severity |
| `get_latest_report` | Raw Markdown assessment report |
| `explain_route` | Drill into a single route — all method × auth × param combos |
| `get_remediation_brief` | Blue-Team brief of replay-verified findings grouped by class + zero-coverage routes |

## Resources

| URI | Description |
|-----|-------------|
| `ledger://{target}` | Full Contract-1 ledger JSON |
| `report://{target}/latest` | Latest Markdown report |

## Example Claude Prompts

```
"What routes have zero coverage on https://demo.testfire.net?"
"Explain why /bank/login has low coverage."
"What high-severity findings have been verified?"
"Generate a summary of the latest report."
```

## Security Notes

- The MCP server only makes GET/POST calls to `localhost:8000`.
- It never touches the target directly — all data flows through the orchestrator.
- Cookie values are never exposed through MCP tools or resources.
