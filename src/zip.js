import zlib from "node:zlib";

const EOCD_SIG = 0x06054b50;
const CD_SIG = 0x02014b50;
const LFH_SIG = 0x04034b50;

function findEocd(buf) {
  const minOffset = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= minOffset; i--) {
    if (buf.readUInt32LE(i) === EOCD_SIG) return i;
  }
  return -1;
}

/**
 * Pure-JS ZIP / WHL reader via Central Directory (supports store=0 and deflate=8).
 * Never extracts files to disk.
 */
export function parseZipEntries(buf) {
  const eocdOffset = findEocd(buf);
  if (eocdOffset === -1) {
    throw new Error("Invalid ZIP/wheel archive: End of Central Directory not found");
  }

  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);
  const entries = [];
  let pos = cdOffset;

  for (let i = 0; i < totalEntries; i++) {
    if (pos + 46 > buf.length || buf.readUInt32LE(pos) !== CD_SIG) break;

    const flags = buf.readUInt16LE(pos + 8);
    const method = buf.readUInt16LE(pos + 10);
    const compressedSize = buf.readUInt32LE(pos + 20);
    const uncompressedSize = buf.readUInt32LE(pos + 24);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const localHeaderOffset = buf.readUInt32LE(pos + 42);

    const name = buf.toString("utf8", pos + 46, pos + 46 + nameLen).replace(/^\.?\//, "");
    pos += 46 + nameLen + extraLen + commentLen;

    if (!name) continue;
    if (name.endsWith("/")) {
      entries.push({ name, size: 0, isDir: true, getBuffer: () => Buffer.alloc(0) });
      continue;
    }

    const encrypted = (flags & 0x1) !== 0;
    entries.push({
      name,
      size: uncompressedSize,
      isDir: false,
      encrypted,
      getBuffer: () => {
        if (encrypted) return Buffer.alloc(0);
        if (localHeaderOffset + 30 > buf.length) return Buffer.alloc(0);
        if (buf.readUInt32LE(localHeaderOffset) !== LFH_SIG) return Buffer.alloc(0);
        const lNameLen = buf.readUInt16LE(localHeaderOffset + 26);
        const lExtraLen = buf.readUInt16LE(localHeaderOffset + 28);
        const dataStart = localHeaderOffset + 30 + lNameLen + lExtraLen;
        const dataEnd = dataStart + compressedSize;
        if (dataEnd > buf.length) return Buffer.alloc(0);
        const slice = buf.subarray(dataStart, dataEnd);
        if (method === 0) return slice;
        if (method === 8) return zlib.inflateRawSync(slice);
        return Buffer.alloc(0);
      },
    });
  }

  return entries;
}
