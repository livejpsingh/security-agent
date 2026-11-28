import { relative } from "node:path";
import type { Severity, TriageReport, WorkspaceScanReport } from "../types.ts";

function toSarifLevel(severity: Severity): "note" | "warning" | "error" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

export function toSarifReport(input: TriageReport | WorkspaceScanReport, baseDir = process.cwd()): Record<string, unknown> {
  const reports: TriageReport[] = "reports" in input ? input.reports : [input];
  const rulesMap = new Map<string, { id: string; name: string; shortDescription: { text: string } }>();
  const results: Array<Record<string, unknown>> = [];

  for (const report of reports) {
    const uri = relative(baseDir, report.targetPath).replace(/\\/g, "/") || report.fingerprint.fileName;

    for (const cap of report.capabilities) {
      if (!rulesMap.has(cap.id)) {
        rulesMap.set(cap.id, {
          id: cap.id,
          name: cap.title,
          shortDescription: { text: cap.rationale },
        });
      }
      results.push({
        ruleId: cap.id,
        level: toSarifLevel(cap.severity),
        message: {
          text: `${cap.title}: ${cap.rationale} (Evidence: ${cap.evidence.slice(0, 3).join("; ")})`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri },
            },
          },
        ],
      });
    }
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "SentinelTrace",
            version: "0.2.0",
            informationUri: "https://github.com/sentinel-trace/sentinel-trace",
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}
