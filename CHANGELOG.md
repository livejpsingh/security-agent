# Changelog

All notable changes to SentinelTrace follow [Semantic Versioning](https://semver.org).

---

## [0.3.0] - 2026-11-28

### Added — Autonomous Co-Worker Pillars

#### 🧠 Self-Evolving Learning Memory (`src/memory/learningMemory.ts`)
- `rememberFact` / `recallFacts` — persistent long-term operational facts stored in `.sentinel-trace/memory/knowledge.json`.
- `addCustomRule` — synthesize and register custom regex detection rules; validated eagerly with `new RegExp()` to prevent corrupt entries.
- `suppressRule` — teach SentinelTrace learned false-positive suppressions per rule ID and optional target path pattern.
- Custom rules and suppressions automatically applied in every `runArtifactTriage` call.

#### 🤖 Autonomous Co-Worker Brain (`src/agent/coworker.ts`)
- `CoworkerAgent` class with persistent `chat-history.json` across restarts.
- Intent router for `/scan`, `/diff`, `/remember`, `/recall`, `/rule add`, `/suppress`, `/watch`, `/cases`, `/status`, `/help`.
- Continuous background watchlists (`addWatch` / `tickWatches`) with hash and capability drift detection.
- Optional live LLM synthesis: set `SENTINEL_LLM_API_KEY` (or `OPENAI_API_KEY`) plus `SENTINEL_LLM_BASE_URL` / `SENTINEL_LLM_MODEL`.

#### 📢 Multi-Channel Alert Dispatch (`src/channels/notifier.ts`)
- Always-on local `outbox.jsonl` append-only alert log.
- Slack webhook (`SENTINEL_SLACK_WEBHOOK_URL`).
- Generic webhook (`SENTINEL_WEBHOOK_URL`).
- SMTP email via plain-socket implementation (`SENTINEL_SMTP_HOST`, `SENTINEL_SMTP_PORT`, `SENTINEL_EMAIL_FROM`, `SENTINEL_EMAIL_TO`).
- Timing-safe HMAC signature verification for Slack Events (`SENTINEL_SLACK_SIGNING_SECRET`).

#### 🌐 HTTP Daemon & `/chat` Web UI (`src/server/webServer.ts`)
- `sentinel-trace serve [--port 8787] [--host 127.0.0.1]` starts an always-on background daemon.
- Dark-mode `/chat` co-worker web interface with live sidebar: case list, memory/rule summary, watch count, quick-command pills.
- REST API: `/api/health`, `/api/chat`, `/api/cases[/:id]`, `/api/memory/*`, `/api/watches`, `/api/outbox`.
- Slack Events endpoint: `POST /api/slack/events` with `url_verification` and message routing.

#### 🐳 Containerised "Own Computer" (`Dockerfile`, `docker-compose.yml`)
- Non-root Node 24 Alpine container with `HEALTHCHECK` on `/api/health`.
- Persistent `sentinel_data` volume at `/workspace/.sentinel-trace` for cases, memory, watches, and outbox.
- Full env-var surface for all integrations in `docker-compose.yml`.

#### CLI
- `sentinel-trace serve` — start daemon.
- `sentinel-trace watch <path> [--interval <sec>] [--case <id>]` — register background watch.
- `npm run serve` shortcut.

#### MCP Tools Added
- `remember_fact`, `recall_memory`, `add_custom_rule`, `suppress_finding`.

---

## [0.2.0] - 2026-11-28

### Added
- PE `DllCharacteristics` exploit-mitigation checks (ASLR, DEP, CFG) → `CAP-PE-HARDENING`.
- Zero-extraction ZIP Central Directory (`PK\x01\x02`) inspector: ZipSlip path traversal + embedded executable detection → `CAP-ARCHIVE-ZIPSLIP` / `CAP-ARCHIVE-EXEC`.
- Recursive directory scanner (`src/analyzers/directoryScanner.ts`) with `ignoreDirs` / size guardrails.
- SARIF 2.1.0 reporter (`src/reporting/sarif.ts`), `--format sarif` CLI flag.
- `scan_workspace` MCP tool.
- Security guardrails (`src/security/guardrails.ts`): symlink rejection, workspace boundary enforcement, case ID validation, severity threshold gating.
- Policy config loader (`src/config/policy.ts`) reading `.sentinel-trace.json`.
- `--fail-on <severity>` CLI flag (exit code 2) for CI/CD pipelines.
- GitHub Actions CI workflow (Node 22 & 24, self-SARIF-scan).

---

## [0.1.0] - 2026-11-28

### Added
- Initial SentinelTrace release: PE/ELF/Mach-O binary fingerprinting, Shannon entropy, string extraction, secret redaction, capability heuristics, manifest inspection, persistent `CaseStore`, baseline diffing, Markdown/JSON reporting, and stdio MCP server.
