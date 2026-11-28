import type { SecretMatch, Severity, StringFindings } from "../types.ts";

const URL_REGEX = /https?:\/\/[a-zA-Z0-9._~:/?#[\]@!$&'()*+,;=%-]{4,}/g;
const IPV4_REGEX = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;
const PATH_REGEX = /(?:[A-Za-z]:\\[^\s"'<>|]{3,}|\/(?:etc|usr|var|tmp|home|opt|System|Library)\/[^\s"'<>|]{2,}|HKEY_(?:LOCAL_MACHINE|CURRENT_USER)\\[^\s"']+)/g;

interface SecretRule {
  kind: string;
  regex: RegExp;
  severity: Severity;
}

const SECRET_RULES: SecretRule[] = [
  { kind: "AWS Access Key ID", regex: /\bAKIA[0-9A-Z]{16}\b/g, severity: "critical" },
  { kind: "Private Key Block", regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g, severity: "critical" },
  { kind: "GitHub Token", regex: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, severity: "high" },
  { kind: "Slack Token", regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, severity: "high" },
  { kind: "JWT Token", regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, severity: "medium" },
  {
    kind: "Generic Secret Assignment",
    regex: /(?:api[_-]?key|secret[_-]?key|auth[_-]?token|password)\s*[:=]\s*["']([A-Za-z0-9_\-./+=]{12,})["']/gi,
    severity: "high",
  },
];

function redactSecret(raw: string): string {
  if (raw.length <= 10) return "***REDACTED***";
  return `${raw.slice(0, 4)}...${raw.slice(-4)} (len=${raw.length})`;
}

/**
 * Extract printable ASCII and UTF-16LE strings from a raw buffer.
 */
export function extractPrintableStrings(buf: Buffer, minLength = 5, maxStrings = 2000): string[] {
  const results: string[] = [];
  let current: number[] = [];

  for (let i = 0; i < buf.length && results.length < maxStrings; i++) {
    const b = buf[i];
    if (b >= 0x20 && b <= 0x7e) {
      current.push(b);
    } else {
      if (current.length >= minLength) {
        results.push(Buffer.from(current).toString("ascii"));
      }
      current = [];
    }
  }
  if (current.length >= minLength && results.length < maxStrings) {
    results.push(Buffer.from(current).toString("ascii"));
  }

  // Basic UTF-16LE pass for Windows PE binaries
  let utf16: number[] = [];
  for (let i = 0; i + 1 < buf.length && results.length < maxStrings; i += 2) {
    const lo = buf[i];
    const hi = buf[i + 1];
    if (hi === 0 && lo >= 0x20 && lo <= 0x7e) {
      utf16.push(lo);
    } else {
      if (utf16.length >= minLength) {
        results.push(Buffer.from(utf16).toString("ascii"));
      }
      utf16 = [];
    }
  }
  if (utf16.length >= minLength && results.length < maxStrings) {
    results.push(Buffer.from(utf16).toString("ascii"));
  }

  return Array.from(new Set(results));
}

export function analyzeStrings(buf: Buffer): StringFindings {
  const extracted = extractPrintableStrings(buf);
  const joined = extracted.join("\n");

  const urls = Array.from(new Set(joined.match(URL_REGEX) ?? [])).slice(0, 50);
  const ipv4s = Array.from(new Set(joined.match(IPV4_REGEX) ?? []))
    .filter((ip) => !ip.startsWith("0.") && ip !== "127.0.0.1")
    .slice(0, 50);
  const interestingPaths = Array.from(new Set(joined.match(PATH_REGEX) ?? [])).slice(0, 50);

  const secrets: SecretMatch[] = [];
  for (let idx = 0; idx < extracted.length; idx++) {
    const line = extracted[idx];
    for (const rule of SECRET_RULES) {
      rule.regex.lastIndex = 0;
      const match = rule.regex.exec(line);
      if (match) {
        const value = match[1] ?? match[0];
        secrets.push({
          kind: rule.kind,
          redactedPreview: redactSecret(value),
          offsetOrLine: `string#${idx + 1}`,
          severity: rule.severity,
        });
      }
    }
  }

  return {
    totalExtracted: extracted.length,
    urls,
    ipv4s,
    interestingPaths,
    secrets: secrets.slice(0, 30),
    sampleStrings: extracted.slice(0, 25),
  };
}
