#!/usr/bin/env node
import { statSync } from "node:fs";
import { CoworkerAgent } from "./agent/coworker.ts";
import { computeBaselineDiff, formatReportMarkdown, runArtifactTriage } from "./agent/triageRunner.ts";
import { formatWorkspaceMarkdown, scanDirectory } from "./analyzers/directoryScanner.ts";
import { loadPolicy } from "./config/policy.ts";
import { startMcpServer } from "./mcp/server.ts";
import { CaseStore } from "./memory/caseStore.ts";
import { toSarifReport } from "./reporting/sarif.ts";
import { meetsSeverityThreshold } from "./security/guardrails.ts";
import { createCoworkerHttpServer } from "./server/webServer.ts";
import type { OutputFormat, Severity } from "./types.ts";

const VERSION = "0.3.0";

function printHelp(): void {
  console.log(`SentinelTrace v${VERSION} - Autonomous Defensive Artifact & Binary Triage Co-Worker

Usage:
  sentinel-trace serve [--port 8787] [--host 127.0.0.1] Start daemon, /chat UI, Slack webhook & watch loop
  sentinel-trace watch <file|dir> [--interval 300]      Register a background watch target
  sentinel-trace scan <file|dir> [options]              Run static triage on a file or directory
  sentinel-trace diff <oldFile> <newFile>               Compare two artifacts for capability/IOC drift
  sentinel-trace cases list|show|note                   Manage persisted investigation cases
  sentinel-trace mcp                                    Start JSON-RPC 2.0 MCP server on stdio
  sentinel-trace --version | --help                     Show version or help

Scan Options:
  --case <id>                  Persist report(s) into a case and compute baseline diff
  --format <md|json|sarif>     Output format (default: md; --json is an alias for --format json)
  --fail-on <severity>         Exit with code 2 if findings meet/exceed low|medium|high|critical
  --max-bytes <bytes>          Override max file size guardrail
`);
}

function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  return idx !== -1 && idx + 1 < args.length ? args[idx + 1] : undefined;
}

function main(): void {
  const args = process.argv.slice(2);
  if (args.includes("--version") || args.includes("-v")) {
    console.log(VERSION);
    return;
  }
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    printHelp();
    return;
  }

  const command = args[0];
  const store = new CaseStore(process.cwd());

  if (command === "mcp") {
    startMcpServer(process.cwd());
    return;
  }

  if (command === "serve") {
    const port = Number(getFlagValue(args, "--port") ?? process.env.PORT ?? "8787");
    const host = getFlagValue(args, "--host") ?? process.env.HOST ?? "127.0.0.1";
    const { server } = createCoworkerHttpServer(process.cwd());
    server.listen(port, host, () => {
      console.log(`SentinelTrace Co-Worker daemon listening on http://${host}:${port}/chat`);
    });
    return;
  }

  if (command === "watch") {
    const target = args[1];
    if (!target) {
      console.error("Error: missing <file|dir> argument.");
      process.exit(1);
    }
    const interval = Number(getFlagValue(args, "--interval") ?? "300");
    const caseId = getFlagValue(args, "--case") ?? "autonomous-watch";
    const agent = new CoworkerAgent(process.cwd());
    const watch = agent.addWatch(target, { intervalSeconds: interval, caseId });
    console.log(JSON.stringify(watch, null, 2));
    return;
  }

  if (command === "scan") {
    const target = args[1];
    if (!target) {
      console.error("Error: missing <file|dir> argument.");
      process.exit(1);
    }

    const policy = loadPolicy(process.cwd());
    const maxBytesRaw = getFlagValue(args, "--max-bytes");
    if (maxBytesRaw) {
      const parsed = Number(maxBytesRaw);
      if (!Number.isFinite(parsed) || parsed <= 0) {
        console.error("Error: --max-bytes must be a positive number.");
        process.exit(1);
      }
      policy.maxFileSizeBytes = parsed;
    }

    const caseId = getFlagValue(args, "--case");
    const formatFlag = (getFlagValue(args, "--format") ?? (args.includes("--json") ? "json" : "md")) as OutputFormat;
    const failOn = (getFlagValue(args, "--fail-on") as Severity | undefined) ?? policy.failOnSeverity;

    const stat = statSync(target);
    if (stat.isDirectory()) {
      const scan = scanDirectory(target, { caseId, store, policy });
      if (formatFlag === "sarif") {
        console.log(JSON.stringify(toSarifReport(scan, process.cwd()), null, 2));
      } else if (formatFlag === "json") {
        console.log(JSON.stringify(scan, null, 2));
      } else {
        console.log(formatWorkspaceMarkdown(scan));
      }
      if (meetsSeverityThreshold(scan.highestRiskLevel, failOn)) {
        process.exit(2);
      }
      return;
    }

    const report = runArtifactTriage(target, { caseId, store, policy });
    if (formatFlag === "sarif") {
      console.log(JSON.stringify(toSarifReport(report, process.cwd()), null, 2));
    } else if (formatFlag === "json") {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatReportMarkdown(report));
    }
    if (meetsSeverityThreshold(report.riskLevel, failOn)) {
      process.exit(2);
    }
    return;
  }

  if (command === "diff") {
    const oldFile = args[1];
    const newFile = args[2];
    if (!oldFile || !newFile) {
      console.error("Error: usage: sentinel-trace diff <oldFile> <newFile>");
      process.exit(1);
    }
    const prev = runArtifactTriage(oldFile);
    const curr = runArtifactTriage(newFile);
    console.log(JSON.stringify(computeBaselineDiff(prev, curr), null, 2));
    return;
  }

  if (command === "cases") {
    const sub = args[1] ?? "list";
    if (sub === "list") {
      const cases = store.listCases();
      if (cases.length === 0) {
        console.log("No persisted cases found in .sentinel-trace/cases.");
        return;
      }
      for (const c of cases) {
        console.log(`${c.caseId} | ${c.title} | reports=${c.reports.length} | updated=${c.updatedAt}`);
      }
      return;
    }
    if (sub === "show") {
      const id = args[2];
      if (!id) {
        console.error("Error: missing case <id>.");
        process.exit(1);
      }
      const c = store.getCase(id);
      if (!c) {
        console.error(`Case '${id}' not found.`);
        process.exit(1);
      }
      console.log(JSON.stringify(c, null, 2));
      return;
    }
    if (sub === "note") {
      const id = args[2];
      const text = args.slice(3).join(" ");
      if (!id || !text) {
        console.error("Error: usage: sentinel-trace cases note <id> <text>");
        process.exit(1);
      }
      const updated = store.addNote(id, text, "cli-user");
      console.log(`Added note #${updated.notes.length} to case '${id}'.`);
      return;
    }
  }

  console.error(`Unknown command: ${command}`);
  printHelp();
  process.exit(1);
}

main();
