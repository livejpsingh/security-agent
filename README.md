# SentinelTrace

**SentinelTrace** is an open-source, zero-dependency **Autonomous Defensive Artifact & Binary Triage Co-Worker** for Node.js (v22.18+ / v24+).

It combines two complementary ideas into a clean, auditable defensive toolkit:
1. **Local Multi-Target Static Triage + MCP Server**: Inspects binaries (PE, ELF, Mach-O), archives, scripts, and dependency manifests locally, producing structured, evidence-backed findings with explicit analysis limitations.
2. **Persistent Investigation Memory**: Maintains a dedicated `.sentinel-trace/` case workspace with target baselines, version-over-version capability/IOC diffing, analyst notes, and an append-only audit log.

> **Defensive Scope**: SentinelTrace performs **read-only static inspection** on local files you own or are authorized to analyze. It never executes untrusted payloads or performs network scanning.

## Architecture

```text
  AI Coding Agent (MCP Client) ──stdio JSON-RPC──▶ src/mcp/server.ts
  CLI User (Terminal)          ──────────────────▶ src/cli.ts
                                                        │
                                                        ▼
                                            src/agent/triageRunner.ts
                                       ┌────────────────┼────────────────┐
                                       ▼                ▼                ▼
                              analyzers/binary   analyzers/strings  analyzers/manifest
                                       └────────────────┼────────────────┘
                                                        ▼
                                            analyzers/capabilities
                                                        │
                                                        ▼
                                           src/memory/caseStore.ts (.sentinel-trace/)
```

## Autonomous Co-Worker Mode (`/chat`, Daemon & Docker)

Run SentinelTrace as a persistent background co-worker with its own `/chat` web UI, Slack Events endpoint, learning memory, and scheduled watchlists:

```bash
# Start locally (http://127.0.0.1:8787/chat)
node src/cli.ts serve --port 8787

# Or run in its own isolated container ("own computer")
docker compose up -d
```

### Co-Worker Capabilities
- **Web UI (`/chat`) & Slack (`/api/slack/events`)**: Persistent chat history across restarts with `/scan`, `/diff`, `/remember`, `/recall`, `/rule add`, `/suppress`, `/watch`, `/cases`, and `/status`.
- **Self-Evolving Memory (`.sentinel-trace/memory/knowledge.json`)**: Remembers operational facts, synthesizes custom regex detection rules, and learns false-positive suppressions.
- **Autonomous Watchlists & Outbox**: Periodically scans watched paths for hash/capability drift and dispatches alerts to `.sentinel-trace/outbox.jsonl`, Slack webhooks (`SENTINEL_SLACK_WEBHOOK_URL`), generic webhooks (`SENTINEL_WEBHOOK_URL`), or SMTP email (`SENTINEL_SMTP_HOST`, `SENTINEL_EMAIL_FROM`, `SENTINEL_EMAIL_TO`).
- **Optional LLM Synthesis**: Set `SENTINEL_LLM_API_KEY` (or `OPENAI_API_KEY`) to enable natural-language co-worker reasoning grounded in your persisted memory.

## Quick Start (CLI)

Requires **Node.js >= 22.18** (uses native TypeScript type-stripping with zero external `npm` dependencies).

```bash
# Scan a local script, binary, or package.json
node src/cli.ts scan ./path/to/artifact --case inc-001

# Recursively scan a repository and emit SARIF 2.1.0 for CI/CD (exit 2 on high/critical)
node src/cli.ts scan . --format sarif --fail-on high

# Output structured JSON
node src/cli.ts scan ./path/to/artifact --json

# Compare two versions of an artifact for capability/URL/entropy drift
node src/cli.ts diff ./v1/app.js ./v2/app.js

# Manage persistent investigation cases
node src/cli.ts cases list
node src/cli.ts cases show inc-001
node src/cli.ts cases note inc-001 "Verified build hash against CI artifact."
```

## MCP Server Integration

Start the stdio MCP server:

```bash
node src/cli.ts mcp
```

Example MCP client configuration:

```json
{
  "mcpServers": {
    "sentinel-trace": {
      "command": "node",
      "args": ["src/cli.ts", "mcp"]
    }
  }
}
```

### Exposed MCP Tools
- `inspect_artifact` — Run defensive static triage and optionally save to a case.
- `scan_workspace` — Recursively scan a directory with ignore/size guardrails (`md` or `sarif`).
- `diff_artifacts` — Compare two local files for hash, entropy, URL, and capability drift.
- `create_case` — Create or open a persistent investigation case.
- `list_cases` — List all persisted cases in `.sentinel-trace/`.
- `add_case_note` — Append an analyst note to a case.
- `get_case_report` — Retrieve full case history, reports, and notes.

### Policy Configuration (`.sentinel-trace.json`)
Optional workspace configuration file supporting `maxFileSizeBytes`, `maxDirectoryFiles`, `ignoreDirs`, `failOnSeverity`, and `allowlistedUrls`.

## Running Tests

```bash
npm test
```

## License

MIT — see [LICENSE](./LICENSE).
