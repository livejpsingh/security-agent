import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { CapabilityFinding, Severity } from "../types.ts";

export interface MemoryFact {
  id: string;
  fact: string;
  tags: string[];
  createdAt: string;
  source: string;
}

export interface CustomDetectionRule {
  id: string;
  title: string;
  severity: Severity;
  pattern: string;
  flags?: string;
  rationale: string;
  createdAt: string;
  createdBy: string;
  enabled: boolean;
}

export interface SuppressionRule {
  id: string;
  ruleId: string;
  targetPattern?: string;
  reason: string;
  createdAt: string;
  createdBy: string;
}

export interface KnowledgeState {
  schemaVersion: "1.0.0";
  facts: MemoryFact[];
  customRules: CustomDetectionRule[];
  suppressions: SuppressionRule[];
}

export class LearningMemory {
  readonly memoryDir: string;
  readonly knowledgePath: string;

  constructor(workspaceRoot = process.cwd()) {
    this.memoryDir = join(workspaceRoot, ".sentinel-trace", "memory");
    this.knowledgePath = join(this.memoryDir, "knowledge.json");
    mkdirSync(this.memoryDir, { recursive: true });
  }

  load(): KnowledgeState {
    if (!existsSync(this.knowledgePath)) {
      return { schemaVersion: "1.0.0", facts: [], customRules: [], suppressions: [] };
    }
    try {
      return JSON.parse(readFileSync(this.knowledgePath, "utf8")) as KnowledgeState;
    } catch {
      return { schemaVersion: "1.0.0", facts: [], customRules: [], suppressions: [] };
    }
  }

  private save(state: KnowledgeState): void {
    writeFileSync(this.knowledgePath, JSON.stringify(state, null, 2), "utf8");
  }

  rememberFact(fact: string, tags: string[] = [], source = "coworker"): MemoryFact {
    const state = this.load();
    const entry: MemoryFact = {
      id: `fact-${Date.now().toString(36)}`,
      fact: fact.trim(),
      tags: tags.map((t) => t.trim().toLowerCase()).filter(Boolean),
      createdAt: new Date().toISOString(),
      source,
    };
    state.facts.push(entry);
    this.save(state);
    return entry;
  }

  recallFacts(query: string): MemoryFact[] {
    const q = query.trim().toLowerCase();
    const state = this.load();
    if (!q) return state.facts.slice(-20);
    return state.facts.filter(
      (f) => f.fact.toLowerCase().includes(q) || f.tags.some((t) => t.includes(q)),
    );
  }

  addCustomRule(input: {
    id: string;
    title: string;
    severity: Severity;
    pattern: string;
    flags?: string;
    rationale: string;
    createdBy?: string;
  }): CustomDetectionRule {
    // Validate regex eagerly so broken rules cannot be saved
    new RegExp(input.pattern, input.flags ?? "i");

    const state = this.load();
    const rule: CustomDetectionRule = {
      id: input.id.trim().toUpperCase(),
      title: input.title.trim(),
      severity: input.severity,
      pattern: input.pattern,
      flags: input.flags ?? "i",
      rationale: input.rationale.trim(),
      createdAt: new Date().toISOString(),
      createdBy: input.createdBy ?? "coworker",
      enabled: true,
    };
    const existingIdx = state.customRules.findIndex((r) => r.id === rule.id);
    if (existingIdx >= 0) {
      state.customRules[existingIdx] = rule;
    } else {
      state.customRules.push(rule);
    }
    this.save(state);
    return rule;
  }

  suppressRule(ruleId: string, reason: string, targetPattern?: string, createdBy = "analyst"): SuppressionRule {
    const state = this.load();
    const sup: SuppressionRule = {
      id: `sup-${Date.now().toString(36)}`,
      ruleId: ruleId.trim().toUpperCase(),
      targetPattern: targetPattern?.trim() || undefined,
      reason: reason.trim(),
      createdAt: new Date().toISOString(),
      createdBy,
    };
    state.suppressions.push(sup);
    this.save(state);
    return sup;
  }

  evaluateCustomRules(corpus: string): CapabilityFinding[] {
    const state = this.load();
    const findings: CapabilityFinding[] = [];
    for (const rule of state.customRules) {
      if (!rule.enabled) continue;
      try {
        const re = new RegExp(rule.pattern, rule.flags ?? "i");
        const m = corpus.match(re);
        if (m) {
          findings.push({
            id: rule.id,
            category: "dynamic-loading",
            title: `[Custom Rule] ${rule.title}`,
            severity: rule.severity,
            confidence: "medium",
            evidence: [`Matched custom pattern: ${m[0].slice(0, 120)}`],
            rationale: rule.rationale,
          });
        }
      } catch {
        // Ignore malformed regex at runtime
      }
    }
    return findings;
  }

  filterSuppressed(
    targetPath: string,
    findings: CapabilityFinding[],
  ): { kept: CapabilityFinding[]; suppressedCount: number } {
    const state = this.load();
    if (state.suppressions.length === 0) {
      return { kept: findings, suppressedCount: 0 };
    }
    const kept: CapabilityFinding[] = [];
    let suppressedCount = 0;
    for (const f of findings) {
      const isSuppressed = state.suppressions.some((s) => {
        if (s.ruleId !== f.id.toUpperCase()) return false;
        if (!s.targetPattern) return true;
        return targetPath.toLowerCase().includes(s.targetPattern.toLowerCase());
      });
      if (isSuppressed) suppressedCount++;
      else kept.push(f);
    }
    return { kept, suppressedCount };
  }
}
