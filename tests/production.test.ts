import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { inspectBinaryHeader } from "../src/analyzers/binary.ts";
import { scanDirectory } from "../src/analyzers/directoryScanner.ts";
import { toSarifReport } from "../src/reporting/sarif.ts";
import { meetsSeverityThreshold, validateCaseId } from "../src/security/guardrails.ts";

test("inspectBinaryHeader detects missing PE exploit mitigations", () => {
  const pe = Buffer.alloc(256, 0);
  pe[0] = 0x4d; // M
  pe[1] = 0x5a; // Z
  pe.writeUInt32LE(0x80, 0x3c); // e_lfanew
  pe.write("PE\0\0", 0x80, "ascii");
  pe.writeUInt16LE(0x8664, 0x80 + 4); // AMD64
  pe.writeUInt16LE(0, 0x80 + 6); // 0 sections
  pe.writeUInt16LE(72, 0x80 + 20); // SizeOfOptionalHeader
  const opt = 0x80 + 24;
  pe.writeUInt16LE(0x20b, opt); // PE32+
  pe.writeUInt16LE(0x0000, opt + 70); // DllCharacteristics = 0 (no ASLR/DEP/CFG)

  const header = inspectBinaryHeader(pe);
  assert.equal(header.format, "PE");
  assert.ok(header.hardening);
  assert.equal(header.hardening.aslrEnabled, false);
  assert.equal(header.hardening.depNxEnabled, false);
  assert.ok(header.hardening.missingMitigations.includes("DYNAMIC_BASE (ASLR)"));
});

test("inspectBinaryHeader flags ZipSlip entry in synthetic ZIP central directory", () => {
  const entryName = Buffer.from("../../evil.sh", "utf8");
  // Local file header (30 bytes) + Central Directory Header (46 + name) + EOCD (22 bytes)
  const cdOffset = 30;
  const eocdOffset = cdOffset + 46 + entryName.length;
  const zip = Buffer.alloc(eocdOffset + 22, 0);

  // Local file header magic PK\x03\x04
  zip[0] = 0x50;
  zip[1] = 0x4b;
  zip[2] = 0x03;
  zip[3] = 0x04;

  // Central directory header PK\x01\x02
  zip[cdOffset] = 0x50;
  zip[cdOffset + 1] = 0x4b;
  zip[cdOffset + 2] = 0x01;
  zip[cdOffset + 3] = 0x02;
  zip.writeUInt16LE(entryName.length, cdOffset + 28);
  entryName.copy(zip, cdOffset + 46);

  // EOCD PK\x05\x06
  zip[eocdOffset] = 0x50;
  zip[eocdOffset + 1] = 0x4b;
  zip[eocdOffset + 2] = 0x05;
  zip[eocdOffset + 3] = 0x06;
  zip.writeUInt16LE(1, eocdOffset + 10); // totalEntries
  zip.writeUInt32LE(cdOffset, eocdOffset + 16); // cdOffset

  const header = inspectBinaryHeader(zip);
  assert.equal(header.format, "Archive");
  assert.equal(header.archiveEntries?.length, 1);
  assert.equal(header.archiveEntries?.[0].suspicious, true);
  assert.match(header.archiveEntries?.[0].reason ?? "", /ZipSlip/);
});

test("scanDirectory and toSarifReport produce valid SARIF 2.1.0 output", () => {
  const dir = mkdtempSync(join(tmpdir(), "sentinel-trace-dir-"));
  try {
    mkdirSync(join(dir, "node_modules"), { recursive: true });
    writeFileSync(join(dir, "node_modules", "ignored.js"), "eval('1+1')");
    writeFileSync(join(dir, "app.js"), "const { execSync } = require('child_process'); execSync('id');");

    const scan = scanDirectory(dir);
    assert.equal(scan.filesScanned, 1);
    const sarif = toSarifReport(scan, dir) as { version: string; runs: Array<{ results: unknown[] }> };
    assert.equal(sarif.version, "2.1.0");
    assert.ok(sarif.runs[0].results.length >= 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("guardrails validateCaseId and meetsSeverityThreshold enforce boundaries", () => {
  assert.equal(validateCaseId("inc-2026_01"), "inc-2026_01");
  assert.throws(() => validateCaseId("../escape"), /Invalid caseId/);
  assert.equal(meetsSeverityThreshold("high", "medium"), true);
  assert.equal(meetsSeverityThreshold("low", "high"), false);
});
