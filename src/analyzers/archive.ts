import type { ArchiveEntrySummary } from "../types.ts";

const EXECUTABLE_EXT_REGEX = /\.(exe|dll|sys|scr|bat|cmd|ps1|vbs|js|jse|hta|sh|elf|so|dylib)$/i;

/**
 * Pure-buffer ZIP Central Directory parser (PK\x01\x02) for safe, zero-extraction triage.
 * Detects ZipSlip path traversal and embedded executable/script entries.
 */
export function inspectZipCentralDirectory(buf: Buffer, maxEntries = 200): ArchiveEntrySummary[] {
  const entries: ArchiveEntrySummary[] = [];
  // Locate End of Central Directory (EOCD: PK\x05\x06) scanning backwards from end
  const minOffset = Math.max(0, buf.length - 65557);
  let eocdOffset = -1;
  for (let i = buf.length - 22; i >= minOffset; i--) {
    if (buf[i] === 0x50 && buf[i + 1] === 0x4b && buf[i + 2] === 0x05 && buf[i + 3] === 0x06) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1 || eocdOffset + 22 > buf.length) {
    return entries;
  }

  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  let cdOffset = buf.readUInt32LE(eocdOffset + 16);

  for (let idx = 0; idx < Math.min(totalEntries, maxEntries); idx++) {
    if (cdOffset + 46 > buf.length) break;
    if (
      buf[cdOffset] !== 0x50 ||
      buf[cdOffset + 1] !== 0x4b ||
      buf[cdOffset + 2] !== 0x01 ||
      buf[cdOffset + 3] !== 0x02
    ) {
      break;
    }

    const compressedSize = buf.readUInt32LE(cdOffset + 20);
    const uncompressedSize = buf.readUInt32LE(cdOffset + 24);
    const fileNameLen = buf.readUInt16LE(cdOffset + 28);
    const extraLen = buf.readUInt16LE(cdOffset + 30);
    const commentLen = buf.readUInt16LE(cdOffset + 32);

    const nameStart = cdOffset + 46;
    const nameEnd = Math.min(buf.length, nameStart + fileNameLen);
    const name = buf.subarray(nameStart, nameEnd).toString("utf8");

    let suspicious = false;
    let reason: string | undefined;

    if (name.includes("..") || name.startsWith("/") || /^[A-Za-z]:/.test(name)) {
      suspicious = true;
      reason = "Potential ZipSlip path traversal entry";
    } else if (EXECUTABLE_EXT_REGEX.test(name)) {
      suspicious = true;
      reason = "Embedded executable or script inside archive";
    }

    entries.push({
      name,
      compressedSize,
      uncompressedSize,
      suspicious,
      reason,
    });

    cdOffset = nameStart + fileNameLen + extraLen + commentLen;
  }

  return entries;
}
