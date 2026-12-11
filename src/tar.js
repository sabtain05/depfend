import zlib from "node:zlib";

function readNullTerminated(buf, start, length) {
  let end = start;
  const max = Math.min(start + length, buf.length);
  while (end < max && buf[end] !== 0) {
    end += 1;
  }
  return buf.subarray(start, end).toString("utf8");
}

function parseTarSize(buf, start, length) {
  const first = buf[start];
  if ((first & 0x80) !== 0) {
    let value = 0;
    for (let i = start + 1; i < start + length; i += 1) {
      value = value * 256 + buf[i];
    }
    return value;
  }

  const raw = readNullTerminated(buf, start, length).trim();
  if (!raw) {
    return 0;
  }
  const parsed = parseInt(raw, 8);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
}

function parsePaxHeaders(contentBuffer) {
  const records = {};
  let offset = 0;
  const text = contentBuffer.toString("utf8");

  while (offset < text.length) {
    const spaceIdx = text.indexOf(" ", offset);
    if (spaceIdx === -1) {
      break;
    }
    const len = parseInt(text.slice(offset, spaceIdx), 10);
    if (!Number.isFinite(len) || len <= 0) {
      break;
    }
    const recordEnd = offset + len;
    const record = text.slice(spaceIdx + 1, recordEnd - 1);
    const eqIdx = record.indexOf("=");
    if (eqIdx !== -1) {
      const key = record.slice(0, eqIdx);
      const value = record.slice(eqIdx + 1);
      records[key] = value;
    }
    offset = recordEnd;
  }

  return records;
}

function isZeroBlock(buf, offset) {
  const end = Math.min(offset + 512, buf.length);
  for (let i = offset; i < end; i += 1) {
    if (buf[i] !== 0) {
      return false;
    }
  }
  return true;
}

export function extractTgz(tgzBuffer, options = {}) {
  const maxFiles = options.maxFiles ?? 2000;
  const maxTotalBytes = options.maxTotalBytes ?? 32 * 1024 * 1024;

  const tarBuffer = zlib.gunzipSync(tgzBuffer, {
    maxOutputLength: maxTotalBytes + 2 * 1024 * 1024
  });

  const entries = [];
  let offset = 0;
  let totalBytes = 0;
  let nextPax = null;
  let nextLongName = null;

  while (offset + 512 <= tarBuffer.length) {
    if (isZeroBlock(tarBuffer, offset)) {
      offset += 512;
      continue;
    }

    const header = tarBuffer.subarray(offset, offset + 512);
    const nameField = readNullTerminated(header, 0, 100);
    const prefixField = readNullTerminated(header, 345, 155);
    const typeFlag = String.fromCharCode(header[156]);
    let size = parseTarSize(header, 124, 12);

    if (nextPax && nextPax.size) {
      const paxSize = parseInt(nextPax.size, 10);
      if (Number.isFinite(paxSize) && paxSize >= 0) {
        size = paxSize;
      }
    }

    offset += 512;
    const dataEnd = Math.min(offset + size, tarBuffer.length);
    const content = tarBuffer.subarray(offset, dataEnd);
    const paddedSize = Math.ceil(size / 512) * 512;
    offset += paddedSize;

    if (typeFlag === "x") {
      nextPax = parsePaxHeaders(content);
      continue;
    }

    if (typeFlag === "g") {
      continue;
    }

    if (typeFlag === "L") {
      nextLongName = readNullTerminated(content, 0, content.length);
      continue;
    }

    let entryPath = prefixField ? `${prefixField}/${nameField}` : nameField;
    if (nextLongName) {
      entryPath = nextLongName;
      nextLongName = null;
    }
    if (nextPax && nextPax.path) {
      entryPath = nextPax.path;
    }
    nextPax = null;

    if (typeFlag === "0" || typeFlag === "\0") {
      if (entries.length >= maxFiles) {
        break;
      }
      totalBytes += content.length;
      if (totalBytes > maxTotalBytes) {
        break;
      }
      entries.push({
        path: entryPath.replace(/^package\//, ""),
        size: content.length,
        content: Buffer.from(content)
      });
    }
  }

  return entries;
}
