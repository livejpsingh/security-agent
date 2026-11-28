import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { SentinelPolicy } from "../types.ts";

export const DEFAULT_POLICY: SentinelPolicy = {
  maxFileSizeBytes: 50 * 1024 * 1024, // 50 MB
  maxDirectoryFiles: 500,
  ignoreDirs: [".git", "node_modules", ".sentinel-trace", "dist", "build", "__pycache__", ".venv"],
  allowlistedUrls: [],
};

export function loadPolicy(workspaceRoot = process.cwd()): SentinelPolicy {
  const policyPath = join(workspaceRoot, ".sentinel-trace.json");
  if (!existsSync(policyPath)) {
    return { ...DEFAULT_POLICY };
  }
  try {
    const raw = JSON.parse(readFileSync(policyPath, "utf8")) as Partial<SentinelPolicy>;
    return {
      maxFileSizeBytes:
        typeof raw.maxFileSizeBytes === "number" && raw.maxFileSizeBytes > 0
          ? raw.maxFileSizeBytes
          : DEFAULT_POLICY.maxFileSizeBytes,
      maxDirectoryFiles:
        typeof raw.maxDirectoryFiles === "number" && raw.maxDirectoryFiles > 0
          ? raw.maxDirectoryFiles
          : DEFAULT_POLICY.maxDirectoryFiles,
      ignoreDirs: Array.isArray(raw.ignoreDirs) ? raw.ignoreDirs.map(String) : DEFAULT_POLICY.ignoreDirs,
      failOnSeverity: raw.failOnSeverity,
      allowlistedUrls: Array.isArray(raw.allowlistedUrls) ? raw.allowlistedUrls.map(String) : [],
    };
  } catch {
    return { ...DEFAULT_POLICY };
  }
}
