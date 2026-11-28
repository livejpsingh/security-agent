import { lstatSync, realpathSync } from "node:fs";
import { resolve, sep } from "node:path";
import type { Severity } from "../types.ts";

export const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export function meetsSeverityThreshold(actual: Severity, threshold?: Severity): boolean {
  if (!threshold) return false;
  return SEVERITY_RANK[actual] >= SEVERITY_RANK[threshold];
}

export function validateCaseId(caseId: string): string {
  const trimmed = caseId.trim();
  if (!trimmed || !/^[a-zA-Z0-9_-]{1,64}$/.test(trimmed)) {
    throw new Error("Invalid caseId: must be 1-64 alphanumeric, '-' or '_' characters.");
  }
  return trimmed;
}

export function assertSafeReadableFile(targetPath: string, maxFileSizeBytes: number, allowedRoot?: string): string {
  const resolved = resolve(targetPath);
  const stat = lstatSync(resolved);

  if (stat.isSymbolicLink()) {
    throw new Error(`Refusing to follow symbolic link: ${resolved}`);
  }
  if (!stat.isFile()) {
    throw new Error(`Target is not a regular file: ${resolved}`);
  }
  if (stat.size > maxFileSizeBytes) {
    throw new Error(`File exceeds maxFileSizeBytes (${stat.size} > ${maxFileSizeBytes}): ${resolved}`);
  }

  if (allowedRoot) {
    const realRoot = realpathSync(resolve(allowedRoot));
    const realTarget = realpathSync(resolved);
    if (realTarget !== realRoot && !realTarget.startsWith(realRoot + sep)) {
      throw new Error(`Path escapes workspace boundary (${realRoot}): ${realTarget}`);
    }
  }

  return resolved;
}
