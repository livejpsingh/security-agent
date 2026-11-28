import { readFileSync } from "node:fs";
import { fingerprintArtifact } from "../analyzers/binary.ts";
import { evaluateCapabilities } from "../analyzers/capabilities.ts";
import { inspectManifest } from "../analyzers/manifest.ts";
import { analyzeStrings } from "../analyzers/strings.ts";
import { loadPolicy } from "../config/policy.ts";
import type { CaseStore } from "../memory/caseStore.ts";
import { LearningMemory } from "../memory/learningMemory.ts";
import { assertSafeReadableFile } from "../security/guardrails.ts";
import type { BaselineDiff, CapabilityFinding, SentinelPolicy, Severity, TriageReport } from "../types.ts";

const SEVERITY_WEIGHT: Record<Severity, number> = {
  info: 0,
  low: 10,
  medium: 25,
  high: 45,
  critical: 75,
};

function computeRiskScore(capabilities: CapabilityFinding[], secretCount: number): { score: number; level: Severity } {
  let score = capabilities.reduce((acc, c) => acc + SEVERITY_WEIGHT[c.severity], 0);
  score += Math.min(secretCount * 15, 45);
  score = Math.min(100, score);

  let level: Severity = "info";
  if (score >= 80) level = "critical";
  else if (score >= 55) level = "high";
  else if (score >= 30) level = "medium";
  else if (score >= 10) level = "low";

  return { score, level };
}

export function computeBaselineDiff(previous: TriageReport, current: TriageReport): BaselineDiff {
  const prevUrls = new Set(previous.strings.urls);
  const currUrls = new Set(current.strings.urls);
  const prevCaps = new Set(previous.capabilities.map((c) => c.id));
  const currCaps = new Set(current.capabilities.map((c) => c.id));

  return {
    previousSha256: previous.fingerprint.sha256,
    previousScannedAt: previous.generatedAt,
    hashChanged: previous.fingerprint.sha256 !== current.fingerprint.sha256,
    entropyDelta: Number((current.fingerprint.overallEntropy - previous.fingerprint.overallEntropy).toFixed(4)),
    addedUrls: current.strings.urls.filter((u) => !prevUrls.has(u)),
    removedUrls: previous.strings.urls.filter((u) => !currUrls.has(u)),
    addedCapabilities: current.capabilities.map((c) => c.id).filter((id) => !prevCaps.has(id)),
    removedCapabilities: previous.capabilities.map((c) => c.id).filter((id) => !currCaps.has(id)),
  };
}

export function runArtifactTriage(
  targetPath: string,
  options?: { caseId?: string; store?: CaseStore; policy?: SentinelPolicy; allowedRoot?: string; memory?: LearningMemory },
): TriageReport {
  const policy = options?.policy ?? loadPolicy();
  const absPath = assertSafeReadableFile(targetPath, policy.maxFileSizeBytes, options?.allowedRoot);
  const buf = readFileSync(absPath);
  const fingerprint = fingerprintArtifact(absPath);
  const strings = analyzeStrings(buf);
  if (policy.allowlistedUrls.length > 0) {
    const allowSet = new Set(policy.allowlistedUrls);
    strings.urls = strings.urls.filter((u) => !allowSet.has(u));
  }

  const isText = fingerprint.header.format === "TextOrScript";
  const rawTextSample = isText ? buf.toString("utf8", 0, Math.min(buf.length, 256 * 1024)) : "";
  const manifest = inspectManifest(absPath, rawTextSample);
  let capabilities = evaluateCapabilities(fingerprint, strings, rawTextSample, manifest);

  const memory = options?.memory ?? new LearningMemory();
  const corpus = `${strings.sampleStrings.join("\n")}\n${rawTextSample}`;
  const customFindings = memory.evaluateCustomRules(corpus);
  if (customFindings.length > 0) {
    capabilities = [...capabilities, ...customFindings];
  }
  const filtered = memory.filterSuppressed(absPath, capabilities);
  capabilities = filtered.kept;

  const { score, level } = computeRiskScore(capabilities, strings.secrets.length);

  const limitations: string[] = [
    "Static triage only: no code is executed and no dynamic behavioral tracing is performed.",
  ];
  if (filtered.suppressedCount > 0) {
    limitations.push(`${filtered.suppressedCount} finding(s) suppressed by learned false-positive rules.`);
  }
  if (fingerprint.packedLikely) {
    limitations.push("High entropy detected; packed or encrypted payloads may conceal strings and imports.");
  }
  if (fingerprint.header.format === "Archive") {
    limitations.push("Archive container: central directory inspected without extracting inner file contents.");
  }

  const report: TriageReport = {
    schemaVersion: "1.1.0",
    generatedAt: new Date().toISOString(),
    targetPath: absPath,
    fingerprint,
    strings,
    capabilities,
    manifest,
    riskScore: score,
    riskLevel: level,
    limitations,
  };

  if (options?.store && options?.caseId) {
    const previous = options.store.findLatestReportForTarget(options.caseId, absPath);
    if (previous) {
      report.baselineDiff = computeBaselineDiff(previous, report);
    }
    options.store.saveReport(options.caseId, report);
  }

  return report;
}

export function formatReportMarkdown(report: TriageReport): string {
  const lines: string[] = [];
  const fp = report.fingerprint;

  lines.push(`# SentinelTrace Triage Report: \`${fp.fileName}\``);
  lines.push("");
  lines.push(`- **Target**: \`${report.targetPath}\``);
  lines.push(`- **Generated**: ${report.generatedAt}`);
  lines.push(`- **Risk**: **${report.riskLevel.toUpperCase()}** (score: ${report.riskScore}/100)`);
  lines.push(`- **Format**: ${fp.header.format}${fp.header.architecture ? ` (${fp.header.architecture})` : ""}`);
  lines.push(`- **Size**: ${fp.sizeBytes} bytes | **Entropy**: ${fp.overallEntropy} bits/byte`);
  lines.push(`- **SHA-256**: \`${fp.sha256}\``);
  lines.push("");

  if (report.capabilities.length > 0) {
    lines.push("## Capability & Risk Findings");
    for (const cap of report.capabilities) {
      lines.push(`- **[${cap.severity.toUpperCase()}] ${cap.title}** (\`${cap.id}\`, confidence: ${cap.confidence})`);
      lines.push(`  - Rationale: ${cap.rationale}`);
      for (const ev of cap.evidence.slice(0, 4)) {
        lines.push(`  - Evidence: \`${ev}\``);
      }
    }
    lines.push("");
  }

  if (report.strings.urls.length > 0 || report.strings.ipv4s.length > 0 || report.strings.secrets.length > 0) {
    lines.push("## Extracted Indicators");
    if (report.strings.urls.length > 0) {
      lines.push(`- **URLs (${report.strings.urls.length})**: ${report.strings.urls.slice(0, 8).map((u) => `\`${u}\``).join(", ")}`);
    }
    if (report.strings.ipv4s.length > 0) {
      lines.push(`- **IPv4s (${report.strings.ipv4s.length})**: ${report.strings.ipv4s.slice(0, 8).join(", ")}`);
    }
    if (report.strings.secrets.length > 0) {
      lines.push(`- **Redacted Secret Candidates (${report.strings.secrets.length})**:`);
      for (const s of report.strings.secrets.slice(0, 5)) {
        lines.push(`  - ${s.kind}: \`${s.redactedPreview}\` (${s.offsetOrLine})`);
      }
    }
    lines.push("");
  }

  if (report.baselineDiff) {
    const d = report.baselineDiff;
    lines.push("## Baseline Diff (vs Prior Case Scan)");
    lines.push(`- Hash Changed: **${d.hashChanged ? "YES" : "NO"}** (prev: \`${d.previousSha256.slice(0, 12)}...\`)`);
    lines.push(`- Entropy Delta: ${d.entropyDelta >= 0 ? "+" : ""}${d.entropyDelta}`);
    if (d.addedCapabilities.length > 0) lines.push(`- Added Capabilities: ${d.addedCapabilities.join(", ")}`);
    if (d.addedUrls.length > 0) lines.push(`- Added URLs: ${d.addedUrls.join(", ")}`);
    lines.push("");
  }

  lines.push("## Analysis Limitations");
  for (const lim of report.limitations) {
    lines.push(`- ${lim}`);
  }

  return lines.join("\n");
}
