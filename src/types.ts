export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type OutputFormat = "md" | "json" | "sarif";

export interface SectionInfo {
  name: string;
  virtualSize: number;
  rawSize: number;
  entropy: number;
  highEntropy: boolean;
}

export interface BinaryHardeningInfo {
  aslrEnabled?: boolean;
  depNxEnabled?: boolean;
  cfgEnabled?: boolean;
  missingMitigations: string[];
}

export interface ArchiveEntrySummary {
  name: string;
  compressedSize: number;
  uncompressedSize: number;
  suspicious: boolean;
  reason?: string;
}

export interface BinaryHeaderInfo {
  format: "PE" | "ELF" | "Mach-O" | "Archive" | "TextOrScript" | "Unknown";
  architecture?: string;
  subsystem?: string;
  is64Bit?: boolean;
  sections?: SectionInfo[];
  hardening?: BinaryHardeningInfo;
  archiveEntries?: ArchiveEntrySummary[];
  notes: string[];
}

export interface ArtifactFingerprint {
  path: string;
  fileName: string;
  sizeBytes: number;
  sha256: string;
  sha1: string;
  md5: string;
  overallEntropy: number;
  packedLikely: boolean;
  header: BinaryHeaderInfo;
}

export interface SecretMatch {
  kind: string;
  redactedPreview: string;
  offsetOrLine: string;
  severity: Severity;
}

export interface StringFindings {
  totalExtracted: number;
  urls: string[];
  ipv4s: string[];
  interestingPaths: string[];
  secrets: SecretMatch[];
  sampleStrings: string[];
}

export interface CapabilityFinding {
  id: string;
  category:
    | "network-egress"
    | "process-execution"
    | "credential-access"
    | "persistence-hooks"
    | "crypto-obfuscation"
    | "dynamic-loading"
    | "supply-chain-hook"
    | "binary-hardening"
    | "archive-anomaly";
  title: string;
  severity: Severity;
  confidence: "low" | "medium" | "high";
  evidence: string[];
  rationale: string;
}

export interface ManifestFindings {
  manifestType: "package.json" | "pyproject.toml" | "requirements.txt" | "dotenv" | "none";
  lifecycleScripts: Array<{ name: string; command: string; risk: Severity }>;
  dependencyCount: number;
  unpinnedDependencies: string[];
  warnings: string[];
}

export interface TriageReport {
  schemaVersion: "1.1.0";
  generatedAt: string;
  targetPath: string;
  fingerprint: ArtifactFingerprint;
  strings: StringFindings;
  capabilities: CapabilityFinding[];
  manifest: ManifestFindings;
  riskScore: number;
  riskLevel: Severity;
  limitations: string[];
  baselineDiff?: BaselineDiff;
}

export interface WorkspaceScanReport {
  schemaVersion: "1.1.0";
  generatedAt: string;
  rootPath: string;
  filesScanned: number;
  filesSkipped: number;
  skippedReasons: Array<{ path: string; reason: string }>;
  highestRiskLevel: Severity;
  reports: TriageReport[];
}

export interface BaselineDiff {
  previousSha256: string;
  previousScannedAt: string;
  hashChanged: boolean;
  entropyDelta: number;
  addedUrls: string[];
  removedUrls: string[];
  addedCapabilities: string[];
  removedCapabilities: string[];
}

export interface CaseNote {
  timestamp: string;
  author: string;
  text: string;
}

export interface CaseRecord {
  caseId: string;
  title: string;
  createdAt: string;
  updatedAt: string;
  targets: string[];
  reports: TriageReport[];
  notes: CaseNote[];
}

export interface AuditEntry {
  timestamp: string;
  action: string;
  target?: string;
  caseId?: string;
  outcome: "ok" | "error";
  detail?: string;
}

export interface SentinelPolicy {
  maxFileSizeBytes: number;
  maxDirectoryFiles: number;
  ignoreDirs: string[];
  failOnSeverity?: Severity;
  allowlistedUrls: string[];
}
