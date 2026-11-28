import { basename } from "node:path";
import type { ManifestFindings, Severity } from "../types.ts";

const RISKY_SCRIPT_NAMES = new Set(["preinstall", "install", "postinstall", "preuninstall", "prepare"]);
const SUSPICIOUS_CMD_REGEX = /\b(curl|wget|powershell|bash\s+-c|sh\s+-c|eval|node\s+-e|python\s+-c)\b/i;

export function inspectManifest(filePath: string, content: string): ManifestFindings {
  const name = basename(filePath).toLowerCase();

  if (name === "package.json") {
    try {
      const pkg = JSON.parse(content) as {
        scripts?: Record<string, string>;
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      const lifecycleScripts: ManifestFindings["lifecycleScripts"] = [];
      for (const [scriptName, cmd] of Object.entries(pkg.scripts ?? {})) {
        if (RISKY_SCRIPT_NAMES.has(scriptName)) {
          const risk: Severity = SUSPICIOUS_CMD_REGEX.test(cmd) ? "high" : "medium";
          lifecycleScripts.push({ name: scriptName, command: cmd, risk });
        }
      }

      const allDeps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
      const unpinnedDependencies = Object.entries(allDeps)
        .filter(([, ver]) => ver === "*" || ver === "latest" || ver.startsWith("http") || ver.startsWith("git+"))
        .map(([dep, ver]) => `${dep}@${ver}`);

      return {
        manifestType: "package.json",
        lifecycleScripts,
        dependencyCount: Object.keys(allDeps).length,
        unpinnedDependencies,
        warnings:
          unpinnedDependencies.length > 0
            ? [`Found ${unpinnedDependencies.length} unpinned or URL-based dependencies.`]
            : [],
      };
    } catch {
      return {
        manifestType: "package.json",
        lifecycleScripts: [],
        dependencyCount: 0,
        unpinnedDependencies: [],
        warnings: ["Failed to parse package.json as valid JSON."],
      };
    }
  }

  if (name === "requirements.txt") {
    const lines = content
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith("#"));
    const unpinned = lines.filter((l) => !l.includes("=="));
    return {
      manifestType: "requirements.txt",
      lifecycleScripts: [],
      dependencyCount: lines.length,
      unpinnedDependencies: unpinned.slice(0, 30),
      warnings: unpinned.length > 0 ? [`${unpinned.length} Python dependencies are not pinned with ==.`] : [],
    };
  }

  if (name === "pyproject.toml") {
    const hasDeps = /dependencies\s*=\s*\[/i.test(content);
    return {
      manifestType: "pyproject.toml",
      lifecycleScripts: [],
      dependencyCount: hasDeps ? (content.match(/"[^"]+"/g) ?? []).length : 0,
      unpinnedDependencies: [],
      warnings: [],
    };
  }

  if (name === ".env" || name.startsWith(".env.")) {
    const keyCount = content
      .split(/\r?\n/)
      .filter((l) => l.trim() && !l.trim().startsWith("#") && l.includes("=")).length;
    return {
      manifestType: "dotenv",
      lifecycleScripts: [],
      dependencyCount: 0,
      unpinnedDependencies: [],
      warnings: keyCount > 0 ? [`Environment file contains ${keyCount} key-value assignments; verify no production secrets are committed.`] : [],
    };
  }

  return {
    manifestType: "none",
    lifecycleScripts: [],
    dependencyCount: 0,
    unpinnedDependencies: [],
    warnings: [],
  };
}
