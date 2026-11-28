import { lstatSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { runArtifactTriage } from "../agent/triageRunner.ts";
import { loadPolicy } from "../config/policy.ts";
import type { CaseStore } from "../memory/caseStore.ts";
import { SEVERITY_RANK } from "../security/guardrails.ts";
import type { SentinelPolicy, Severity, TriageReport, WorkspaceScanReport } from "../types.ts";

export function scanDirectory(
  rootDir: string,
  options?: { caseId?: string; store?: CaseStore; policy?: SentinelPolicy },
): WorkspaceScanReport {
  const absRoot = resolve(rootDir);
  const policy = options?.policy ?? loadPolicy(absRoot);
  const ignoreSet = new Set(policy.ignoreDirs);

  const reports: TriageReport[] = [];
  const skippedReasons: Array<{ path: string; reason: string }> = [];
  const queue: string[] = [absRoot];

  while (queue.length > 0 && reports.length < policy.maxDirectoryFiles) {
    const current = queue.shift()!;
    let entries;
    try {
      entries = readdirSync(current, { withFileTypes: true });
    } catch (err) {
      skippedReasons.push({ path: current, reason: err instanceof Error ? err.message : String(err) });
      continue;
    }

    for (const entry of entries) {
      if (reports.length >= policy.maxDirectoryFiles) {
        skippedReasons.push({
          path: join(current, entry.name),
          reason: `Reached maxDirectoryFiles limit (${policy.maxDirectoryFiles})`,
        });
        break;
      }

      const fullPath = join(current, entry.name);
      if (entry.isSymbolicLink()) {
        skippedReasons.push({ path: fullPath, reason: "Skipped symbolic link" });
        continue;
      }
      if (entry.isDirectory()) {
        if (!ignoreSet.has(entry.name)) {
          queue.push(fullPath);
        }
        continue;
      }
      if (!entry.isFile()) continue;

      try {
        const stat = lstatSync(fullPath);
        if (stat.size > policy.maxFileSizeBytes) {
          skippedReasons.push({
            path: fullPath,
            reason: `Exceeds maxFileSizeBytes (${stat.size} > ${policy.maxFileSizeBytes})`,
          });
          continue;
        }
        const report = runArtifactTriage(fullPath, {
          caseId: options?.caseId,
          store: options?.store,
          policy,
          allowedRoot: absRoot,
        });
        reports.push(report);
      } catch (err) {
        skippedReasons.push({ path: fullPath, reason: err instanceof Error ? err.message : String(err) });
      }
    }
  }

  let highestRiskLevel: Severity = "info";
  for (const r of reports) {
    if (SEVERITY_RANK[r.riskLevel] > SEVERITY_RANK[highestRiskLevel]) {
      highestRiskLevel = r.riskLevel;
    }
  }

  return {
    schemaVersion: "1.1.0",
    generatedAt: new Date().toISOString(),
    rootPath: absRoot,
    filesScanned: reports.length,
    filesSkipped: skippedReasons.length,
    skippedReasons,
    highestRiskLevel,
    reports,
  };
}

export function formatWorkspaceMarkdown(scan: WorkspaceScanReport): string {
  const lines: string[] = [];
  lines.push(`# SentinelTrace Workspace Scan: \`${scan.rootPath}\``);
  lines.push("");
  lines.push(`- **Generated**: ${scan.generatedAt}`);
  lines.push(`- **Files Scanned**: ${scan.filesScanned} | **Skipped**: ${scan.filesSkipped}`);
  lines.push(`- **Highest Risk**: **${scan.highestRiskLevel.toUpperCase()}**`);
  lines.push("");

  const notable = scan.reports.filter((r) => r.capabilities.length > 0 || r.strings.secrets.length > 0);
  if (notable.length === 0) {
    lines.push("No notable capability or secret findings detected.");
    return lines.join("\n");
  }

  lines.push("## Files with Findings");
  for (const r of notable) {
    lines.push(
      `- \`${r.fingerprint.fileName}\` — **${r.riskLevel.toUpperCase()}** (${r.riskScore}/100, ${r.capabilities.length} capabilities, ${r.strings.secrets.length} secret candidates)`,
    );
  }
  return lines.join("\n");
}
