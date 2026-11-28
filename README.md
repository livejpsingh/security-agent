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

## Quick Start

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
