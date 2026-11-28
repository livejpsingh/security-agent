import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync, appendFileSync } from "node:fs";
import { join } from "node:path";
import { validateCaseId } from "../security/guardrails.ts";
import type { AuditEntry, CaseRecord, TriageReport } from "../types.ts";

export class CaseStore {
  readonly rootDir: string;
  readonly casesDir: string;
  readonly auditLogPath: string;

  constructor(workspaceRoot = process.cwd()) {
    this.rootDir = join(workspaceRoot, ".sentinel-trace");
    this.casesDir = join(this.rootDir, "cases");
    this.auditLogPath = join(this.rootDir, "audit.jsonl");
    mkdirSync(this.casesDir, { recursive: true });
  }

  private casePath(caseId: string): string {
    const safeId = validateCaseId(caseId);
    return join(this.casesDir, `${safeId}.json`);
  }

  createCase(caseId: string, title: string): CaseRecord {
    const path = this.casePath(caseId);
    if (existsSync(path)) {
      return this.getCase(caseId)!;
    }
    const now = new Date().toISOString();
    const record: CaseRecord = {
      caseId,
      title,
      createdAt: now,
      updatedAt: now,
      targets: [],
      reports: [],
      notes: [],
    };
    writeFileSync(path, JSON.stringify(record, null, 2), "utf8");
    this.logAudit({ timestamp: now, action: "create_case", caseId, outcome: "ok" });
    return record;
  }

  getCase(caseId: string): CaseRecord | null {
    const path = this.casePath(caseId);
    if (!existsSync(path)) return null;
    return JSON.parse(readFileSync(path, "utf8")) as CaseRecord;
  }

  listCases(): CaseRecord[] {
    if (!existsSync(this.casesDir)) return [];
    return readdirSync(this.casesDir)
      .filter((f) => f.endsWith(".json"))
      .map((f) => JSON.parse(readFileSync(join(this.casesDir, f), "utf8")) as CaseRecord)
      .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  }

  saveReport(caseId: string, report: TriageReport): CaseRecord {
    const record = this.getCase(caseId) ?? this.createCase(caseId, `Case ${caseId}`);
    if (!record.targets.includes(report.targetPath)) {
      record.targets.push(report.targetPath);
    }
    record.reports.push(report);
    record.updatedAt = new Date().toISOString();
    writeFileSync(this.casePath(caseId), JSON.stringify(record, null, 2), "utf8");
    this.logAudit({
      timestamp: record.updatedAt,
      action: "save_report",
      caseId,
      target: report.targetPath,
      outcome: "ok",
      detail: `risk=${report.riskLevel} (${report.riskScore})`,
    });
    return record;
  }

  addNote(caseId: string, text: string, author = "analyst"): CaseRecord {
    const record = this.getCase(caseId);
    if (!record) {
      throw new Error(`Case '${caseId}' not found.`);
    }
    const now = new Date().toISOString();
    record.notes.push({ timestamp: now, author, text });
    record.updatedAt = now;
    writeFileSync(this.casePath(caseId), JSON.stringify(record, null, 2), "utf8");
    this.logAudit({ timestamp: now, action: "add_note", caseId, outcome: "ok" });
    return record;
  }

  findLatestReportForTarget(caseId: string, targetPath: string): TriageReport | null {
    const record = this.getCase(caseId);
    if (!record) return null;
    for (let i = record.reports.length - 1; i >= 0; i--) {
      if (record.reports[i].targetPath === targetPath) {
        return record.reports[i];
      }
    }
    return null;
  }

  logAudit(entry: AuditEntry): void {
    appendFileSync(this.auditLogPath, `${JSON.stringify(entry)}\n`, "utf8");
  }
}
