import { createInterface } from "node:readline";
import { computeBaselineDiff, formatReportMarkdown, runArtifactTriage } from "../agent/triageRunner.ts";
import { formatWorkspaceMarkdown, scanDirectory } from "../analyzers/directoryScanner.ts";
import { CaseStore } from "../memory/caseStore.ts";
import { LearningMemory } from "../memory/learningMemory.ts";
import { toSarifReport } from "../reporting/sarif.ts";
import type { Severity } from "../types.ts";

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

const TOOLS = [
  {
    name: "inspect_artifact",
    description:
      "Perform defensive static triage on a local binary, script, archive, or manifest file. Returns structured fingerprint, IOCs, redacted secret candidates, capability findings, and explicit limitations.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Path to the local artifact file to inspect." },
        caseId: { type: "string", description: "Optional case ID to persist the report and diff against prior baselines." },
      },
      required: ["path"],
    },
  },
  {
    name: "scan_workspace",
    description:
      "Recursively scan a local directory with ignore/size guardrails. Supports Markdown summary or SARIF 2.1.0 output.",
    inputSchema: {
      type: "object",
      properties: {
        dir: { type: "string", description: "Directory path to scan." },
        caseId: { type: "string", description: "Optional case ID to persist scan reports." },
        format: { type: "string", enum: ["md", "sarif"], description: "Output format (default: md)." },
      },
      required: ["dir"],
    },
  },
  {
    name: "diff_artifacts",
    description: "Compare two local artifact files (old vs new) for hash, entropy, URL, and capability drift.",
    inputSchema: {
      type: "object",
      properties: {
        oldPath: { type: "string", description: "Path to the baseline/older artifact." },
        newPath: { type: "string", description: "Path to the newer artifact." },
      },
      required: ["oldPath", "newPath"],
    },
  },
  {
    name: "create_case",
    description: "Create or open a persistent investigation case in .sentinel-trace/ memory.",
    inputSchema: {
      type: "object",
      properties: {
        caseId: { type: "string", description: "Short case identifier (e.g., inc-2026-01)." },
        title: { type: "string", description: "Human-readable case title." },
      },
      required: ["caseId", "title"],
    },
  },
  {
    name: "list_cases",
    description: "List all persisted investigation cases in .sentinel-trace/ memory.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "add_case_note",
    description: "Append an analyst note to a persisted investigation case.",
    inputSchema: {
      type: "object",
      properties: {
        caseId: { type: "string" },
        text: { type: "string" },
        author: { type: "string" },
      },
      required: ["caseId", "text"],
    },
  },
  {
    name: "get_case_report",
    description: "Retrieve full case details, stored triage reports, and analyst notes for a caseId.",
    inputSchema: {
      type: "object",
      properties: {
        caseId: { type: "string" },
      },
      required: ["caseId"],
    },
  },
  {
    name: "remember_fact",
    description: "Store a persistent operational or environment fact in SentinelTrace long-term memory.",
    inputSchema: {
      type: "object",
      properties: {
        fact: { type: "string" },
        tags: { type: "array", items: { type: "string" } },
      },
      required: ["fact"],
    },
  },
  {
    name: "recall_memory",
    description: "Search persistent long-term memory facts.",
    inputSchema: {
      type: "object",
      properties: { query: { type: "string" } },
    },
  },
  {
    name: "add_custom_rule",
    description: "Synthesize and register a custom regex detection rule for future triage runs.",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string" },
        title: { type: "string" },
        severity: { type: "string", enum: ["low", "medium", "high", "critical"] },
        pattern: { type: "string" },
        rationale: { type: "string" },
      },
      required: ["id", "title", "severity", "pattern"],
    },
  },
  {
    name: "suppress_finding",
    description: "Teach SentinelTrace to suppress a false-positive ruleId in future scans.",
    inputSchema: {
      type: "object",
      properties: {
        ruleId: { type: "string" },
        reason: { type: "string" },
        targetPattern: { type: "string" },
      },
      required: ["ruleId", "reason"],
    },
  },
];

function sendResponse(id: string | number | null | undefined, result: unknown): void {
  if (id === undefined) return;
  process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id, result })}\n`);
}

function sendError(id: string | number | null | undefined, code: number, message: string): void {
  if (id === undefined) return;
  process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } })}\n`);
}

export function startMcpServer(workspaceRoot = process.cwd()): void {
  const store = new CaseStore(workspaceRoot);
  const memory = new LearningMemory(workspaceRoot);
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    let req: JsonRpcRequest;
    try {
      req = JSON.parse(trimmed) as JsonRpcRequest;
    } catch {
      sendError(null, -32700, "Parse error");
      return;
    }

    if (req.method === "initialize") {
      sendResponse(req.id, {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "sentinel-trace", version: "0.1.0" },
      });
      return;
    }

    if (req.method === "notifications/initialized") {
      return;
    }

    if (req.method === "tools/list") {
      sendResponse(req.id, { tools: TOOLS });
      return;
    }

    if (req.method === "tools/call") {
      const name = String(req.params?.name ?? "");
      const args = (req.params?.arguments ?? {}) as Record<string, unknown>;

      try {
        if (name === "inspect_artifact") {
          const report = runArtifactTriage(String(args.path), {
            caseId: args.caseId ? String(args.caseId) : undefined,
            store,
          });
          sendResponse(req.id, {
            content: [{ type: "text", text: formatReportMarkdown(report) }],
            structuredContent: report,
          });
          return;
        }

        if (name === "scan_workspace") {
          const scan = scanDirectory(String(args.dir), {
            caseId: args.caseId ? String(args.caseId) : undefined,
            store,
          });
          const text =
            args.format === "sarif"
              ? JSON.stringify(toSarifReport(scan, workspaceRoot), null, 2)
              : formatWorkspaceMarkdown(scan);
          sendResponse(req.id, {
            content: [{ type: "text", text }],
            structuredContent: scan,
          });
          return;
        }

        if (name === "diff_artifacts") {
          const prev = runArtifactTriage(String(args.oldPath));
          const curr = runArtifactTriage(String(args.newPath));
          const diff = computeBaselineDiff(prev, curr);
          sendResponse(req.id, {
            content: [{ type: "text", text: JSON.stringify(diff, null, 2) }],
            structuredContent: diff,
          });
          return;
        }

        if (name === "create_case") {
          const rec = store.createCase(String(args.caseId), String(args.title));
          sendResponse(req.id, { content: [{ type: "text", text: JSON.stringify(rec, null, 2) }] });
          return;
        }

        if (name === "list_cases") {
          const cases = store.listCases().map((c) => ({
            caseId: c.caseId,
            title: c.title,
            updatedAt: c.updatedAt,
            reportCount: c.reports.length,
            noteCount: c.notes.length,
          }));
          sendResponse(req.id, { content: [{ type: "text", text: JSON.stringify(cases, null, 2) }] });
          return;
        }

        if (name === "add_case_note") {
          const rec = store.addNote(
            String(args.caseId),
            String(args.text),
            args.author ? String(args.author) : "agent",
          );
          sendResponse(req.id, { content: [{ type: "text", text: JSON.stringify(rec.notes, null, 2) }] });
          return;
        }

        if (name === "get_case_report") {
          const rec = store.getCase(String(args.caseId));
          if (!rec) throw new Error(`Case '${String(args.caseId)}' not found.`);
          sendResponse(req.id, { content: [{ type: "text", text: JSON.stringify(rec, null, 2) }] });
          return;
        }

        if (name === "remember_fact") {
          const saved = memory.rememberFact(
            String(args.fact),
            Array.isArray(args.tags) ? args.tags.map(String) : [],
            "mcp",
          );
          sendResponse(req.id, { content: [{ type: "text", text: JSON.stringify(saved, null, 2) }] });
          return;
        }

        if (name === "recall_memory") {
          const facts = memory.recallFacts(String(args.query ?? ""));
          sendResponse(req.id, { content: [{ type: "text", text: JSON.stringify(facts, null, 2) }] });
          return;
        }

        if (name === "add_custom_rule") {
          const rule = memory.addCustomRule({
            id: String(args.id),
            title: String(args.title),
            severity: String(args.severity) as Severity,
            pattern: String(args.pattern),
            rationale: String(args.rationale ?? "MCP-registered custom rule"),
            createdBy: "mcp",
          });
          sendResponse(req.id, { content: [{ type: "text", text: JSON.stringify(rule, null, 2) }] });
          return;
        }

        if (name === "suppress_finding") {
          const sup = memory.suppressRule(
            String(args.ruleId),
            String(args.reason),
            args.targetPattern ? String(args.targetPattern) : undefined,
            "mcp",
          );
          sendResponse(req.id, { content: [{ type: "text", text: JSON.stringify(sup, null, 2) }] });
          return;
        }

        sendError(req.id, -32601, `Unknown tool: ${name}`);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        sendResponse(req.id, { isError: true, content: [{ type: "text", text: msg }] });
      }
      return;
    }

    sendError(req.id, -32601, `Method not found: ${req.method}`);
  });
}
