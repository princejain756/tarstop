import zlib from "node:zlib";

function readString(buf, start, length) {
  let end = start + length;
  for (let i = start; i < start + length; i++) {
    if (buf[i] === 0) {
      end = i;
      break;
    }
  }
  return buf.toString("utf8", start, end);
}

function readOctal(buf, start, length) {
  const raw = readString(buf, start, length).trim();
  if (!raw) return 0;
  // Base-256 GNU binary size encoding (high bit set)
  if ((buf[start] & 0x80) !== 0) {
    let val = BigInt(buf[start] & 0x7f);
    for (let i = 1; i < length; i++) {
      val = (val << 8n) | BigInt(buf[start + i]);
    }
    return Number(val);
  }
  const parsed = parseInt(raw, 8);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
}

function parsePaxRecords(buf) {
  const records = {};
  let pos = 0;
  while (pos < buf.length) {
    const space = buf.indexOf(0x20, pos);
    if (space === -1) break;
    const len = parseInt(buf.toString("ascii", pos, space), 10);
    if (!Number.isFinite(len) || len <= 0 || pos + len > buf.length) break;
    const record = buf.toString("utf8", space + 1, pos + len - 1);
    const eq = record.indexOf("=");
    if (eq !== -1) {
      records[record.slice(0, eq)] = record.slice(eq + 1);
    }
    pos += len;
  }
  return records;
}

export function isGzipBuffer(buf) {
  return buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b;
}

/**
 * Pure-JS tar / tar.gz reader supporting POSIX ustar, GNU LongLink, and PAX headers.
 * Yields { name, size, type, getBuffer() } entries without extracting to disk.
 */
export function parseTarEntries(rawBuf) {
  const buf = isGzipBuffer(rawBuf) ? zlib.gunzipSync(rawBuf) : rawBuf;
  const entries = [];
  let offset = 0;
  let pendingLongName = null;
  let pendingPax = null;

  while (offset + 512 <= buf.length) {
    const header = buf.subarray(offset, offset + 512);
    // Two consecutive zero blocks mark end of archive
    let allZero = true;
    for (let i = 0; i < 512; i++) {
      if (header[i] !== 0) {
        allZero = false;
        break;
      }
    }
    if (allZero) break;

    const rawName = readString(header, 0, 100);
    const size = pendingPax && pendingPax.size !== undefined
      ? Number(pendingPax.size)
      : readOctal(header, 124, 12);
    const typeFlag = header[156] === 0 ? "0" : String.fromCharCode(header[156]);
    const prefix = readString(header, 345, 155);

    const dataStart = offset + 512;
    const dataEnd = dataStart + size;
    const paddedSize = Math.ceil(size / 512) * 512;
    offset = dataStart + paddedSize;

    if (dataEnd > buf.length) break;

    // GNU LongLink path
    if (typeFlag === "L") {
      pendingLongName = buf.toString("utf8", dataStart, dataEnd).replace(/\0+$/, "");
      continue;
    }
    // PAX extended header for next entry
    if (typeFlag === "x") {
      pendingPax = { ...(pendingPax || {}), ...parsePaxRecords(buf.subarray(dataStart, dataEnd)) };
      continue;
    }
    // PAX global header
    if (typeFlag === "g") {
      continue;
    }

    let name = pendingPax?.path || pendingLongName || (prefix ? `${prefix}/${rawName}` : rawName);
    pendingLongName = null;
    pendingPax = null;

    // Normalize leading ./ or /
    name = name.replace(/^\.?\//, "");
    if (!name) continue;

    // Directory entries
    if (typeFlag === "5" || name.endsWith("/")) {
      entries.push({ name, size: 0, isDir: true, getBuffer: () => Buffer.alloc(0) });
      continue;
    }

    // Regular file (or contiguous / empty-flag regular file)
    if (typeFlag === "0" || typeFlag === "7") {
      entries.push({
        name,
        size,
        isDir: false,
        getBuffer: () => buf.subarray(dataStart, dataEnd),
      });
    }
  }

  return entries;
}
