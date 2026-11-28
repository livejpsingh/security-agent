import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { scanDirectory } from "../analyzers/directoryScanner.ts";
import { ChannelNotifier } from "../channels/notifier.ts";
import { loadPolicy } from "../config/policy.ts";
import { CaseStore } from "../memory/caseStore.ts";
import { LearningMemory } from "../memory/learningMemory.ts";
import { meetsSeverityThreshold } from "../security/guardrails.ts";
import type { Severity } from "../types.ts";
import { computeBaselineDiff, formatReportMarkdown, runArtifactTriage } from "./triageRunner.ts";

export interface ChatMessage {
  id: string;
  role: "user" | "assistant" | "system";
  content: string;
  timestamp: string;
  channel: "web" | "slack" | "cli";
  metadata?: Record<string, unknown>;
}

export interface WatchTarget {
  id: string;
  targetPath: string;
  caseId: string;
  intervalSeconds: number;
  notifyOnSeverity: Severity;
  lastRunAt?: string;
  lastRiskLevel?: Severity;
  lastSha256?: string;
}

export class CoworkerAgent {
  readonly workspaceRoot: string;
  readonly store: CaseStore;
  readonly memory: LearningMemory;
  readonly notifier: ChannelNotifier;
  readonly chatPath: string;
  readonly watchesPath: string;

  constructor(workspaceRoot = process.cwd()) {
    this.workspaceRoot = resolve(workspaceRoot);
    this.store = new CaseStore(this.workspaceRoot);
    this.memory = new LearningMemory(this.workspaceRoot);
    this.notifier = new ChannelNotifier(this.workspaceRoot);
    const memDir = join(this.workspaceRoot, ".sentinel-trace", "memory");
    mkdirSync(memDir, { recursive: true });
    this.chatPath = join(memDir, "chat-history.json");
    this.watchesPath = join(memDir, "watches.json");
  }

  getChatHistory(limit = 50): ChatMessage[] {
    if (!existsSync(this.chatPath)) return [];
    try {
      const all = JSON.parse(readFileSync(this.chatPath, "utf8")) as ChatMessage[];
      return all.slice(-limit);
    } catch {
      return [];
    }
  }

  private appendChat(role: ChatMessage["role"], content: string, channel: ChatMessage["channel"], metadata?: Record<string, unknown>): ChatMessage {
    const history = this.getChatHistory(500);
    const msg: ChatMessage = {
      id: `msg-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
      role,
      content,
      timestamp: new Date().toISOString(),
      channel,
      metadata,
    };
    history.push(msg);
    writeFileSync(this.chatPath, JSON.stringify(history, null, 2), "utf8");
    return msg;
  }

  listWatches(): WatchTarget[] {
    if (!existsSync(this.watchesPath)) return [];
    try {
      return JSON.parse(readFileSync(this.watchesPath, "utf8")) as WatchTarget[];
    } catch {
      return [];
    }
  }

  private saveWatches(watches: WatchTarget[]): void {
    writeFileSync(this.watchesPath, JSON.stringify(watches, null, 2), "utf8");
  }

  addWatch(targetPath: string, options?: { caseId?: string; intervalSeconds?: number; notifyOnSeverity?: Severity }): WatchTarget {
    const watches = this.listWatches();
    const absTarget = resolve(this.workspaceRoot, targetPath);
    const watch: WatchTarget = {
      id: `watch-${Date.now().toString(36)}`,
      targetPath: absTarget,
      caseId: options?.caseId ?? "autonomous-watch",
      intervalSeconds: Math.max(10, options?.intervalSeconds ?? 300),
      notifyOnSeverity: options?.notifyOnSeverity ?? "medium",
    };
    watches.push(watch);
    this.saveWatches(watches);
    return watch;
  }

  async tickWatches(force = false): Promise<Array<{ watchId: string; status: string; riskLevel?: Severity }>> {
    const watches = this.listWatches();
    const nowMs = Date.now();
    const policy = loadPolicy(this.workspaceRoot);
    const results: Array<{ watchId: string; status: string; riskLevel?: Severity }> = [];

    for (const w of watches) {
      const lastMs = w.lastRunAt ? Date.parse(w.lastRunAt) : 0;
      if (!force && nowMs - lastMs < w.intervalSeconds * 1000) {
        continue;
      }
      if (!existsSync(w.targetPath)) {
        results.push({ watchId: w.id, status: "missing-target" });
        continue;
      }

      const stat = statSync(w.targetPath);
      if (stat.isDirectory()) {
        const scan = scanDirectory(w.targetPath, { caseId: w.caseId, store: this.store, policy });
        w.lastRunAt = new Date().toISOString();
        w.lastRiskLevel = scan.highestRiskLevel;
        if (meetsSeverityThreshold(scan.highestRiskLevel, w.notifyOnSeverity)) {
          await this.notifier.dispatch({
            title: `Watch Alert: Directory ${w.targetPath}`,
            severity: scan.highestRiskLevel,
            summary: `Scanned ${scan.filesScanned} files; highest risk is ${scan.highestRiskLevel.toUpperCase()}.`,
            target: w.targetPath,
            caseId: w.caseId,
            timestamp: w.lastRunAt,
          });
        }
        results.push({ watchId: w.id, status: "scanned-dir", riskLevel: scan.highestRiskLevel });
      } else {
        const report = runArtifactTriage(w.targetPath, {
          caseId: w.caseId,
          store: this.store,
          policy,
          memory: this.memory,
        });
        const hashChanged = Boolean(w.lastSha256 && w.lastSha256 !== report.fingerprint.sha256);
        w.lastRunAt = new Date().toISOString();
        w.lastRiskLevel = report.riskLevel;
        w.lastSha256 = report.fingerprint.sha256;

        if (hashChanged || meetsSeverityThreshold(report.riskLevel, w.notifyOnSeverity)) {
          await this.notifier.dispatch({
            title: hashChanged ? `Artifact Drift Detected: ${report.fingerprint.fileName}` : `Watch Alert: ${report.fingerprint.fileName}`,
            severity: report.riskLevel,
            summary: `Risk ${report.riskLevel.toUpperCase()} (${report.riskScore}/100), capabilities=${report.capabilities.length}${hashChanged ? " [HASH CHANGED]" : ""}.`,
            target: w.targetPath,
            caseId: w.caseId,
            timestamp: w.lastRunAt,
          });
        }
        results.push({ watchId: w.id, status: hashChanged ? "drift-detected" : "scanned-file", riskLevel: report.riskLevel });
      }
    }

    this.saveWatches(watches);
    return results;
  }

  async handleMessage(input: string, channel: ChatMessage["channel"] = "web"): Promise<ChatMessage> {
    const text = input.trim();
    this.appendChat("user", text, channel);

    let reply: string;
    try {
      reply = await this.routeIntent(text);
    } catch (err) {
      reply = `Error executing request: ${err instanceof Error ? err.message : String(err)}`;
    }

    return this.appendChat("assistant", reply, channel);
  }

  private async routeIntent(text: string): Promise<string> {
    const lower = text.toLowerCase();

    if (lower === "/help" || lower === "help") {
      return [
        "**SentinelTrace Co-Worker Commands:**",
        "- `/scan <file|dir> [caseId]` — Run static triage and persist to case memory",
        "- `/diff <oldFile> <newFile>` — Compare two artifacts for drift",
        "- `/remember <fact>` — Save a persistent fact to long-term memory",
        "- `/recall <query>` — Search long-term memory",
        "- `/rule add <id> <low|medium|high|critical> <regex> <title>` — Synthesize a custom detection rule",
        "- `/suppress <ruleId> <reason>` — Teach SentinelTrace to suppress a false positive",
        "- `/watch <path> [intervalSec]` — Add a continuous background watch target",
        "- `/cases` — List persisted investigation cases",
        "- `/status` — Show co-worker memory, watches, and outbox summary",
      ].join("\n");
    }

    if (lower.startsWith("/scan ") || lower.startsWith("scan ")) {
      const parts = text.split(/\s+/);
      const target = parts[1];
      const caseId = parts[2] ?? "coworker-default";
      if (!target) return "Usage: `/scan <file|dir> [caseId]`";
      const absTarget = resolve(this.workspaceRoot, target);
      if (!existsSync(absTarget)) return `Target not found: \`${absTarget}\``;
      if (statSync(absTarget).isDirectory()) {
        const scan = scanDirectory(absTarget, { caseId, store: this.store });
        return `Scanned **${scan.filesScanned}** files in \`${absTarget}\` (highest risk: **${scan.highestRiskLevel.toUpperCase()}**). Saved to case \`${caseId}\`.`;
      }
      const report = runArtifactTriage(absTarget, { caseId, store: this.store, memory: this.memory });
      return formatReportMarkdown(report);
    }

    if (lower.startsWith("/diff ")) {
      const parts = text.split(/\s+/);
      if (parts.length < 3) return "Usage: `/diff <oldFile> <newFile>`";
      const prev = runArtifactTriage(resolve(this.workspaceRoot, parts[1]), { memory: this.memory });
      const curr = runArtifactTriage(resolve(this.workspaceRoot, parts[2]), { memory: this.memory });
      return `\`\`\`json\n${JSON.stringify(computeBaselineDiff(prev, curr), null, 2)}\n\`\`\``;
    }

    if (lower.startsWith("/remember ") || lower.startsWith("remember ")) {
      const fact = text.replace(/^\/?remember\s+/i, "").trim();
      const saved = this.memory.rememberFact(fact, [], "chat");
      return `Remembered fact \`${saved.id}\`: "${saved.fact}"`;
    }

    if (lower.startsWith("/recall") || lower.startsWith("recall")) {
      const query = text.replace(/^\/?recall\s*/i, "").trim();
      const matches = this.memory.recallFacts(query);
      if (matches.length === 0) return `No remembered facts matched "${query}".`;
      return matches.map((m) => `- \`${m.id}\` (${m.createdAt.slice(0, 10)}): ${m.fact}`).join("\n");
    }

    if (lower.startsWith("/rule add ")) {
      const parts = text.slice("/rule add ".length).trim().split(/\s+/);
      if (parts.length < 4) return "Usage: `/rule add <id> <low|medium|high|critical> <regex> <title>`";
      const [id, severity, pattern, ...titleParts] = parts;
      const rule = this.memory.addCustomRule({
        id,
        severity: severity as Severity,
        pattern,
        title: titleParts.join(" "),
        rationale: "Co-worker synthesized custom detection rule.",
      });
      return `Registered custom rule \`${rule.id}\` (${rule.severity}): \`/${rule.pattern}/\` — ${rule.title}`;
    }

    if (lower.startsWith("/suppress ")) {
      const parts = text.slice("/suppress ".length).trim().split(/\s+/);
      if (parts.length < 2) return "Usage: `/suppress <ruleId> <reason>`";
      const [ruleId, ...reasonParts] = parts;
      const sup = this.memory.suppressRule(ruleId, reasonParts.join(" "));
      return `Added suppression \`${sup.id}\` for rule \`${sup.ruleId}\` (${sup.reason}).`;
    }

    if (lower.startsWith("/watch ")) {
      const parts = text.slice("/watch ".length).trim().split(/\s+/);
      const target = parts[0];
      const interval = parts[1] ? Number(parts[1]) : 300;
      if (!target) return "Usage: `/watch <path> [intervalSec]`";
      const w = this.addWatch(target, { intervalSeconds: Number.isFinite(interval) ? interval : 300 });
      return `Added watch \`${w.id}\` on \`${w.targetPath}\` every ${w.intervalSeconds}s (alert >= ${w.notifyOnSeverity}).`;
    }

    if (lower === "/cases" || lower.includes("list cases")) {
      const cases = this.store.listCases();
      if (cases.length === 0) return "No persisted cases yet.";
      return cases.map((c) => `- \`${c.caseId}\`: ${c.title} (${c.reports.length} reports, ${c.notes.length} notes)`).join("\n");
    }

    if (lower === "/status" || lower.includes("status")) {
      const knowledge = this.memory.load();
      const watches = this.listWatches();
      const cases = this.store.listCases();
      const outbox = this.notifier.readOutbox(5);
      return [
        "**SentinelTrace Co-Worker Status**",
        `- Cases: ${cases.length}`,
        `- Learned Facts: ${knowledge.facts.length} | Custom Rules: ${knowledge.customRules.length} | Suppressions: ${knowledge.suppressions.length}`,
        `- Active Watches: ${watches.length}`,
        `- Recent Alerts in Outbox: ${outbox.length}`,
      ].join("\n");
    }

    // Optional live LLM synthesis if user configured an API key
    const apiKey = process.env.SENTINEL_LLM_API_KEY ?? process.env.OPENAI_API_KEY;
    if (apiKey) {
      const baseUrl = (process.env.SENTINEL_LLM_BASE_URL ?? "https://api.openai.com/v1").replace(/\/$/, "");
      const model = process.env.SENTINEL_LLM_MODEL ?? "gpt-4o-mini";
      const knowledge = this.memory.load();
      const contextSummary = `Known facts: ${knowledge.facts.map((f) => f.fact).join("; ") || "none"}. Cases: ${this.store.listCases().length}.`;

      const res = await fetch(`${baseUrl}/chat/completions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          model,
          messages: [
            {
              role: "system",
              content: `You are SentinelTrace, a defensive security co-worker. Be concise and actionable. ${contextSummary}`,
            },
            { role: "user", content: text },
          ],
        }),
      });
      if (res.ok) {
        const data = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
        const content = data.choices?.[0]?.message?.content;
        if (content) return content;
      }
    }

    return `I'm SentinelTrace, your persistent defensive security co-worker. Type \`/help\` for commands, \`/status\` for workspace state, or \`/scan <path>\` to inspect an artifact.`;
  }
}
