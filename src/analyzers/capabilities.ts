import type {
  ArtifactFingerprint,
  CapabilityFinding,
  ManifestFindings,
  Severity,
  StringFindings,
} from "../types.ts";

interface CapabilityRule {
  id: string;
  category: CapabilityFinding["category"];
  title: string;
  severity: Severity;
  confidence: CapabilityFinding["confidence"];
  patterns: RegExp[];
  rationale: string;
}

const CAPABILITY_RULES: CapabilityRule[] = [
  {
    id: "CAP-PROC-EXEC",
    category: "process-execution",
    title: "Subprocess or Shell Execution APIs",
    severity: "medium",
    confidence: "medium",
    patterns: [
      /\b(CreateProcess[AW]?|ShellExecute[AW]?|WinExec|system|popen|execve|posix_spawn)\b/,
      /\b(child_process|execSync|spawnSync|subprocess\.Popen|os\.system)\b/,
      /\b(powershell\.exe|cmd\.exe|\/bin\/sh|\/bin\/bash)\b/i,
    ],
    rationale: "References process-spawning APIs or command interpreters; review whether inputs are sanitized.",
  },
  {
    id: "CAP-NET-EGRESS",
    category: "network-egress",
    title: "Outbound Network & HTTP Client Indicators",
    severity: "low",
    confidence: "medium",
    patterns: [
      /\b(InternetOpen[AW]?|HttpSendRequest[AW]?|WinHttpOpen|WSAStartup|connect|getaddrinfo)\b/,
      /\b(fetch|axios|XMLHttpRequest|urllib|requests\.(?:get|post)|curl|wget)\b/,
    ],
    rationale: "Contains networking symbols or client libraries capable of external communication.",
  },
  {
    id: "CAP-DYN-LOAD",
    category: "dynamic-loading",
    title: "Dynamic Code Loading or Reflective Injection",
    severity: "high",
    confidence: "medium",
    patterns: [
      /\b(VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|LoadLibrary[AW]?|GetProcAddress)\b/,
      /\b(dlopen|dlsym|eval\(|new Function\(|importlib\.import_module)\b/,
    ],
    rationale: "Dynamic loading or memory allocation primitives can obscure static call graphs and require deeper review.",
  },
  {
    id: "CAP-CRED-ACCESS",
    category: "credential-access",
    title: "Credential Store or Token Access References",
    severity: "high",
    confidence: "low",
    patterns: [
      /\b(CredEnumerate|CryptUnprotectData|lsass\.exe|SAM|\/etc\/shadow)\b/i,
      /\b(\.aws\/credentials|\.ssh\/id_rsa|\.npmrc|\.pypirc)\b/i,
    ],
    rationale: "References sensitive credential paths or OS credential APIs.",
  },
  {
    id: "CAP-PERSIST",
    category: "persistence-hooks",
    title: "System Persistence Indicators",
    severity: "medium",
    confidence: "low",
    patterns: [
      /CurrentVersion\\Run/i,
      /\b(schtasks|LaunchAgents|LaunchDaemons|systemd\/system|crontab)\b/i,
    ],
    rationale: "Mentions startup/scheduled task locations commonly used for persistence.",
  },
];

export function evaluateCapabilities(
  fingerprint: ArtifactFingerprint,
  strings: StringFindings,
  rawTextSample: string,
  manifest: ManifestFindings,
): CapabilityFinding[] {
  const findings: CapabilityFinding[] = [];
  const corpus = `${strings.sampleStrings.join("\n")}\n${strings.interestingPaths.join("\n")}\n${rawTextSample}`;

  for (const rule of CAPABILITY_RULES) {
    const evidence: string[] = [];
    for (const pat of rule.patterns) {
      const m = corpus.match(pat);
      if (m) {
        evidence.push(`Matched pattern: ${m[0]}`);
      }
    }
    if (evidence.length > 0) {
      findings.push({
        id: rule.id,
        category: rule.category,
        title: rule.title,
        severity: rule.severity,
        confidence: rule.confidence,
        evidence,
        rationale: rule.rationale,
      });
    }
  }

  if (fingerprint.packedLikely) {
    findings.push({
      id: "CAP-OBF-ENTROPY",
      category: "crypto-obfuscation",
      title: "High-Entropy / Potentially Packed Artifact",
      severity: "medium",
      confidence: "high",
      evidence: [
        `Overall Shannon entropy: ${fingerprint.overallEntropy} bits/byte`,
        ...(fingerprint.header.sections ?? [])
          .filter((s) => s.highEntropy)
          .map((s) => `Section ${s.name} entropy=${s.entropy}`),
      ],
      rationale: "High entropy (>= 7.2) suggests compression, encryption, or packing, which limits static string visibility.",
    });
  }

  if (strings.secrets.length > 0) {
    findings.push({
      id: "CAP-SECRET-LEAK",
      category: "credential-access",
      title: "Embedded Secret or Token Candidates",
      severity: "high",
      confidence: "high",
      evidence: strings.secrets.slice(0, 5).map((s) => `${s.kind}: ${s.redactedPreview} @ ${s.offsetOrLine}`),
      rationale: "Hardcoded credentials or private keys were detected in static content.",
    });
  }

  for (const script of manifest.lifecycleScripts) {
    if (script.risk === "high" || script.risk === "critical") {
      findings.push({
        id: `CAP-MANIFEST-${script.name.toUpperCase()}`,
        category: "supply-chain-hook",
        title: `Risky Package Lifecycle Script (${script.name})`,
        severity: script.risk,
        confidence: "high",
        evidence: [`${script.name}: ${script.command.slice(0, 140)}`],
        rationale: "Install-time lifecycle scripts execute automatically during package installation.",
      });
    }
  }

  if (fingerprint.header.hardening && fingerprint.header.hardening.missingMitigations.length > 0) {
    const missing = fingerprint.header.hardening.missingMitigations;
    const lacksCore = missing.includes("DYNAMIC_BASE (ASLR)") || missing.includes("NX_COMPAT (DEP)");
    findings.push({
      id: "CAP-PE-HARDENING",
      category: "binary-hardening",
      title: "PE Binary Missing Exploit Mitigations",
      severity: lacksCore ? "medium" : "low",
      confidence: "high",
      evidence: missing.map((m) => `Missing flag: ${m}`),
      rationale: "Compiled PE binaries without ASLR/DEP/CFG increase exploitability if a memory corruption bug exists.",
    });
  }

  const suspiciousEntries = (fingerprint.header.archiveEntries ?? []).filter((e) => e.suspicious);
  if (suspiciousEntries.length > 0) {
    const hasZipSlip = suspiciousEntries.some((e) => e.reason?.includes("ZipSlip"));
    findings.push({
      id: hasZipSlip ? "CAP-ARCHIVE-ZIPSLIP" : "CAP-ARCHIVE-EXEC",
      category: "archive-anomaly",
      title: hasZipSlip ? "Potential ZipSlip Path Traversal in Archive" : "Executable Content Inside Archive",
      severity: hasZipSlip ? "high" : "medium",
      confidence: "high",
      evidence: suspiciousEntries.slice(0, 6).map((e) => `${e.name} (${e.reason ?? "suspicious"})`),
      rationale: "Archive central directory contains path traversal sequences or embedded executables.",
    });
  }

  return findings;
}
