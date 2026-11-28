import { createHash } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { basename } from "node:path";
import type { ArtifactFingerprint, BinaryHardeningInfo, BinaryHeaderInfo, SectionInfo } from "../types.ts";
import { inspectZipCentralDirectory } from "./archive.ts";

/**
 * Compute Shannon entropy (0.0 to 8.0 bits/byte) for a buffer slice.
 * Values above ~7.2 often indicate compression, encryption, or packing.
 */
export function computeEntropy(buffer: Uint8Array): number {
  if (buffer.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buffer.length; i++) {
    counts[buffer[i]]++;
  }
  let entropy = 0;
  const len = buffer.length;
  for (let i = 0; i < 256; i++) {
    const c = counts[i];
    if (c === 0) continue;
    const p = c / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(4));
}

function parsePeHeader(buf: Buffer): BinaryHeaderInfo {
  const notes: string[] = [];
  if (buf.length < 64) {
    return { format: "PE", notes: ["Truncated DOS header (< 64 bytes)."] };
  }
  const peOffset = buf.readUInt32LE(0x3c);
  if (peOffset + 24 > buf.length || buf.toString("ascii", peOffset, peOffset + 4) !== "PE\0\0") {
    return { format: "PE", notes: ["MZ signature present, but PE\\0\\0 header not found at e_lfanew."] };
  }

  const machine = buf.readUInt16LE(peOffset + 4);
  const numberOfSections = buf.readUInt16LE(peOffset + 6);
  const sizeOfOptionalHeader = buf.readUInt16LE(peOffset + 20);
  const optionalOffset = peOffset + 24;

  let is64Bit: boolean | undefined;
  let hardening: BinaryHardeningInfo | undefined;
  if (optionalOffset + 2 <= buf.length) {
    const magic = buf.readUInt16LE(optionalOffset);
    if (magic === 0x20b) is64Bit = true;
    else if (magic === 0x10b) is64Bit = false;

    // DllCharacteristics is at offset 70 in PE32 and PE32+ Optional Headers
    const dllCharOffset = optionalOffset + 70;
    if (sizeOfOptionalHeader >= 72 && dllCharOffset + 2 <= buf.length) {
      const dllChars = buf.readUInt16LE(dllCharOffset);
      const aslrEnabled = (dllChars & 0x0040) !== 0;
      const depNxEnabled = (dllChars & 0x0100) !== 0;
      const cfgEnabled = (dllChars & 0x4000) !== 0;
      const missingMitigations: string[] = [];
      if (!aslrEnabled) missingMitigations.push("DYNAMIC_BASE (ASLR)");
      if (!depNxEnabled) missingMitigations.push("NX_COMPAT (DEP)");
      if (!cfgEnabled) missingMitigations.push("GUARD_CF (Control Flow Guard)");
      hardening = { aslrEnabled, depNxEnabled, cfgEnabled, missingMitigations };
    }
  }

  const machineMap: Record<number, string> = {
    0x014c: "x86 (i386)",
    0x8664: "x86_64 (AMD64)",
    0xaa64: "ARM64",
    0x01c4: "ARMv7",
  };
  const architecture = machineMap[machine] ?? `Unknown (0x${machine.toString(16)})`;

  const sectionTableOffset = optionalOffset + sizeOfOptionalHeader;
  const sections: SectionInfo[] = [];
  const maxSections = Math.min(numberOfSections, 32);

  for (let i = 0; i < maxSections; i++) {
    const entryOffset = sectionTableOffset + i * 40;
    if (entryOffset + 40 > buf.length) {
      notes.push("Section table truncated before all sections could be read.");
      break;
    }
    const rawName = buf.subarray(entryOffset, entryOffset + 8).toString("ascii");
    const name = rawName.replace(/\0+$/g, "") || `<sec_${i}>`;
    const virtualSize = buf.readUInt32LE(entryOffset + 8);
    const rawSize = buf.readUInt32LE(entryOffset + 16);
    const rawPtr = buf.readUInt32LE(entryOffset + 20);

    let entropy = 0;
    if (rawSize > 0 && rawPtr < buf.length) {
      const end = Math.min(buf.length, rawPtr + rawSize);
      entropy = computeEntropy(buf.subarray(rawPtr, end));
    }

    sections.push({
      name,
      virtualSize,
      rawSize,
      entropy,
      highEntropy: entropy >= 7.2,
    });
  }

  return {
    format: "PE",
    architecture,
    is64Bit,
    sections,
    hardening,
    notes,
  };
}

function parseElfHeader(buf: Buffer): BinaryHeaderInfo {
  const notes: string[] = [];
  if (buf.length < 20) {
    return { format: "ELF", notes: ["Truncated ELF header (< 20 bytes)."] };
  }
  const eiClass = buf[4];
  const is64Bit = eiClass === 2;
  const eiData = buf[5];
  const littleEndian = eiData === 1;
  const machine = littleEndian ? buf.readUInt16LE(18) : buf.readUInt16BE(18);
  const elfType = littleEndian ? buf.readUInt16LE(16) : buf.readUInt16BE(16);

  const machineMap: Record<number, string> = {
    0x03: "x86",
    0x3e: "x86_64",
    0x28: "ARM",
    0xb7: "AArch64",
    0xf3: "RISC-V",
  };
  const typeMap: Record<number, string> = {
    1: "Relocatable",
    2: "Executable",
    3: "Shared Object / PIE",
    4: "Core",
  };

  return {
    format: "ELF",
    architecture: machineMap[machine] ?? `Machine 0x${machine.toString(16)}`,
    subsystem: typeMap[elfType] ?? `ELF Type ${elfType}`,
    is64Bit,
    notes,
  };
}

function detectTextOrScript(buf: Buffer): boolean {
  const sample = buf.subarray(0, Math.min(buf.length, 4096));
  if (sample.length === 0) return true;
  let printable = 0;
  for (let i = 0; i < sample.length; i++) {
    const b = sample[i];
    if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d) {
      printable++;
    }
  }
  return printable / sample.length >= 0.85;
}

export function inspectBinaryHeader(buf: Buffer): BinaryHeaderInfo {
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) {
    return parsePeHeader(buf);
  }
  if (buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
    return parseElfHeader(buf);
  }
  if (
    buf.length >= 4 &&
    ((buf[0] === 0xcf && buf[1] === 0xfa && buf[2] === 0xed && buf[3] === 0xfe) ||
      (buf[0] === 0xfe && buf[1] === 0xed && buf[2] === 0xfa && buf[3] === 0xcf) ||
      (buf[0] === 0xca && buf[1] === 0xfe && buf[2] === 0xba && buf[3] === 0xbe))
  ) {
    return {
      format: "Mach-O",
      is64Bit: buf[0] === 0xcf || buf[3] === 0xcf,
      notes: ["Mach-O or Fat binary magic detected."],
    };
  }
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) {
    const archiveEntries = inspectZipCentralDirectory(buf);
    return {
      format: "Archive",
      subsystem: "ZIP / JAR / APK / DOCX container",
      archiveEntries,
      notes: [
        `PKZIP container detected (${archiveEntries.length} central directory entries inspected without extraction).`,
      ],
    };
  }
  if (detectTextOrScript(buf)) {
    return {
      format: "TextOrScript",
      notes: ["High printable ASCII ratio; treated as source code, script, or configuration."],
    };
  }
  return {
    format: "Unknown",
    notes: ["Unrecognized binary magic bytes."],
  };
}

export function fingerprintArtifact(filePath: string): ArtifactFingerprint {
  const stats = statSync(filePath);
  const buf = readFileSync(filePath);

  const sha256 = createHash("sha256").update(buf).digest("hex");
  const sha1 = createHash("sha1").update(buf).digest("hex");
  const md5 = createHash("md5").update(buf).digest("hex");
  const overallEntropy = computeEntropy(buf);
  const header = inspectBinaryHeader(buf);
  const highEntropySections = (header.sections ?? []).some((s) => s.highEntropy);

  return {
    path: filePath,
    fileName: basename(filePath),
    sizeBytes: stats.size,
    sha256,
    sha1,
    md5,
    overallEntropy,
    packedLikely: overallEntropy >= 7.2 || highEntropySections,
    header,
  };
}
