/**
 * Streaming ZIP & ZIP64 Writer and Reader for QRDrop.
 *
 * - Writer yields Uint8Array chunks or writes directly to any `{ write(chunk) }` sink
 *   (OPFS, File System Access API `showSaveFilePicker`, or Blob chunk array) without
 *   holding all SVG strings or the full archive in memory.
 * - Supports >65,535 entries and >4 GiB archives (ZIP64 extra fields, EOCD64, Locator64).
 * - Reader operates on Blob/File slices via random access (never loads entire ZIP into RAM),
 *   supports V1 (no manifest.json) and V2 (with manifest.json) archives, and enforces
 *   path-traversal, entry-count, size-bound, CRC32, and ZIP-bomb protections.
 */

import { crc32Fast } from "./qr-render.js";

const textEnc = new TextEncoder();
const textDec = new TextDecoder();

const SIG_LFH = 0x04034b50;
const SIG_CDH = 0x02014b50;
const SIG_EOCD = 0x06054b50;
const SIG_ZIP64_EOCD = 0x06064b50;
const SIG_ZIP64_LOCATOR = 0x07064b50;
const EXTRA_ZIP64_TAG = 0x0001;
const U16_MAX = 0xffff;
const U32_MAX = 0xffffffff;

export function sanitizeZipEntryPath(rawPath) {
  const s = String(rawPath ?? "").replace(/\\/g, "/");
  if (!s || s.includes("\0") || s.startsWith("/")) {
    throw new Error(`Unsafe ZIP entry path: ${rawPath}`);
  }
  const parts = s.split("/").filter((p) => p.length > 0 && p !== ".");
  if (!parts.length || parts.some((p) => p === "..")) {
    throw new Error(`Path traversal rejected in ZIP entry: ${rawPath}`);
  }
  return parts.join("/");
}

function dosTimeDate(date = new Date()) {
  const year = Math.max(1980, date.getFullYear());
  const dosTime = (date.getHours() << 11) | (date.getMinutes() << 5) | (date.getSeconds() >> 1);
  const dosDate = ((year - 1980) << 9) | ((date.getMonth() + 1) << 5) | date.getDate();
  return { dosTime, dosDate };
}

async function deflateRaw(bytes) {
  if (typeof CompressionStream === "undefined") {
    return { method: 0, compressed: bytes };
  }
  const cs = new CompressionStream("deflate-raw");
  const writer = cs.writable.getWriter();
  writer.write(bytes);
  writer.close();
  const chunks = [];
  const reader = cs.readable.getReader();
  let total = 0;
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    chunks.push(value);
    total += value.length;
  }
  const out = new Uint8Array(total);
  let o = 0;
  for (const c of chunks) {
    out.set(c, o);
    o += c.length;
  }
  return { method: 8, compressed: out };
}

export class Zip64StreamWriter {
  /**
   * @param {{ write: (chunk: Uint8Array) => Promise<void> | void }} sink
   * @param {{ compressText?: boolean }} [opts]
   */
  constructor(sink, opts = {}) {
    this.sink = sink;
    this.compressText = Boolean(opts.compressText);
    this.offset = 0; // exact byte offset (JS Number is exact up to 9 PB)
    this.entries = [];
    this.closed = false;
  }

  async addFile(name, dataBytes, options = {}) {
    if (this.closed) throw new Error("ZIP64 writer already closed");
    const safePath = sanitizeZipEntryPath(name);
    const nameBytes = textEnc.encode(safePath);
    const raw = dataBytes instanceof Uint8Array ? dataBytes : new Uint8Array(dataBytes);
    const crc = crc32Fast(raw);
    const shouldDeflate = options.compress ?? (this.compressText && raw.length >= 256);

    let method = 0;
    let payload = raw;
    if (shouldDeflate) {
      const def = await deflateRaw(raw);
      if (def.method === 8 && def.compressed.length < raw.length) {
        method = 8;
        payload = def.compressed;
      }
    }

    const uncompSize = raw.length;
    const compSize = payload.length;
    const needZip64Sizes = uncompSize >= U32_MAX || compSize >= U32_MAX;
    const versionNeeded = needZip64Sizes ? 45 : 20;
    const { dosTime, dosDate } = dosTimeDate(options.date);

    let lfhExtra = new Uint8Array(0);
    if (needZip64Sizes) {
      lfhExtra = new Uint8Array(20);
      const ev = new DataView(lfhExtra.buffer);
      ev.setUint16(0, EXTRA_ZIP64_TAG, true);
      ev.setUint16(2, 16, true);
      ev.setBigUint64(4, BigInt(uncompSize), true);
      ev.setBigUint64(12, BigInt(compSize), true);
    }

    const localOffset = this.offset;
    const lfh = new Uint8Array(30 + nameBytes.length + lfhExtra.length);
    const lv = new DataView(lfh.buffer);
    lv.setUint32(0, SIG_LFH, true);
    lv.setUint16(4, versionNeeded, true);
    lv.setUint16(6, 0x0800, true); // UTF-8 filename flag
    lv.setUint16(8, method, true);
    lv.setUint16(10, dosTime, true);
    lv.setUint16(12, dosDate, true);
    lv.setUint32(14, crc, true);
    lv.setUint32(18, needZip64Sizes ? U32_MAX : compSize, true);
    lv.setUint32(22, needZip64Sizes ? U32_MAX : uncompSize, true);
    lv.setUint16(26, nameBytes.length, true);
    lv.setUint16(28, lfhExtra.length, true);
    lfh.set(nameBytes, 30);
    if (lfhExtra.length) lfh.set(lfhExtra, 30 + nameBytes.length);

    await this.sink.write(lfh);
    if (payload.length) await this.sink.write(payload);
    this.offset += lfh.length + payload.length;

    this.entries.push({
      nameBytes,
      method,
      dosTime,
      dosDate,
      crc,
      compSize,
      uncompSize,
      localOffset,
    });
  }

  async finish() {
    if (this.closed) return { totalBytes: this.offset, entryCount: this.entries.length };
    this.closed = true;

    const cdStart = this.offset;
    let cdSize = 0;

    // Buffer central directory in moderate batches to minimize sink write overhead
    let batch = [];
    let batchBytes = 0;
    const flushBatch = async () => {
      if (!batch.length) return;
      const merged = new Uint8Array(batchBytes);
      let o = 0;
      for (const b of batch) {
        merged.set(b, o);
        o += b.length;
      }
      await this.sink.write(merged);
      batch = [];
      batchBytes = 0;
    };

    for (const e of this.entries) {
      const needUncomp = e.uncompSize >= U32_MAX;
      const needComp = e.compSize >= U32_MAX;
      const needOff = e.localOffset >= U32_MAX;
      const z64Vals = [];
      if (needUncomp) z64Vals.push(BigInt(e.uncompSize));
      if (needComp) z64Vals.push(BigInt(e.compSize));
      if (needOff) z64Vals.push(BigInt(e.localOffset));

      let extraLen = 0;
      if (z64Vals.length) extraLen = 4 + z64Vals.length * 8;

      const cd = new Uint8Array(46 + e.nameBytes.length + extraLen);
      const cv = new DataView(cd.buffer);
      const versionNeeded = z64Vals.length ? 45 : 20;
      cv.setUint32(0, SIG_CDH, true);
      cv.setUint16(4, (3 << 8) | 45, true); // Version made by: Unix, spec 4.5
      cv.setUint16(6, versionNeeded, true);
      cv.setUint16(8, 0x0800, true); // UTF-8
      cv.setUint16(10, e.method, true);
      cv.setUint16(12, e.dosTime, true);
      cv.setUint16(14, e.dosDate, true);
      cv.setUint32(16, e.crc, true);
      cv.setUint32(20, needComp ? U32_MAX : e.compSize, true);
      cv.setUint32(24, needUncomp ? U32_MAX : e.uncompSize, true);
      cv.setUint16(28, e.nameBytes.length, true);
      cv.setUint16(30, extraLen, true);
      cv.setUint32(42, needOff ? U32_MAX : e.localOffset, true);
      cd.set(e.nameBytes, 46);
      if (z64Vals.length) {
        const eo = 46 + e.nameBytes.length;
        cv.setUint16(eo, EXTRA_ZIP64_TAG, true);
        cv.setUint16(eo + 2, z64Vals.length * 8, true);
        for (let i = 0; i < z64Vals.length; i += 1) {
          cv.setBigUint64(eo + 4 + i * 8, z64Vals[i], true);
        }
      }

      cdSize += cd.length;
      batch.push(cd);
      batchBytes += cd.length;
      if (batchBytes >= 512 * 1024) await flushBatch();
    }
    await flushBatch();
    this.offset += cdSize;

    const count = this.entries.length;
    const needZip64End = count >= U16_MAX || cdSize >= U32_MAX || cdStart >= U32_MAX;

    if (needZip64End) {
      const zip64EocdOffset = this.offset;
      const z64 = new Uint8Array(56);
      const zv = new DataView(z64.buffer);
      zv.setUint32(0, SIG_ZIP64_EOCD, true);
      zv.setBigUint64(4, 44n, true);
      zv.setUint16(12, 45, true);
      zv.setUint16(14, 45, true);
      zv.setUint32(16, 0, true);
      zv.setUint32(20, 0, true);
      zv.setBigUint64(24, BigInt(count), true);
      zv.setBigUint64(32, BigInt(count), true);
      zv.setBigUint64(40, BigInt(cdSize), true);
      zv.setBigUint64(48, BigInt(cdStart), true);
      await this.sink.write(z64);
      this.offset += z64.length;

      const loc = new Uint8Array(20);
      const lv = new DataView(loc.buffer);
      lv.setUint32(0, SIG_ZIP64_LOCATOR, true);
      lv.setUint32(4, 0, true);
      lv.setBigUint64(8, BigInt(zip64EocdOffset), true);
      lv.setUint32(16, 1, true);
      await this.sink.write(loc);
      this.offset += loc.length;
    }

    const eocd = new Uint8Array(22);
    const ev = new DataView(eocd.buffer);
    ev.setUint32(0, SIG_EOCD, true);
    ev.setUint16(4, 0, true);
    ev.setUint16(6, 0, true);
    ev.setUint16(8, count >= U16_MAX ? U16_MAX : count, true);
    ev.setUint16(10, count >= U16_MAX ? U16_MAX : count, true);
    ev.setUint32(12, cdSize >= U32_MAX ? U32_MAX : cdSize, true);
    ev.setUint32(16, cdStart >= U32_MAX ? U32_MAX : cdStart, true);
    ev.setUint16(20, 0, true);
    await this.sink.write(eocd);
    this.offset += eocd.length;

    return { totalBytes: this.offset, entryCount: count };
  }
}

export class ZipReader {
  /**
   * @param {Blob} blob
   * @param {{ maxEntries?: number, maxEntryBytes?: number, maxTotalUncompressed?: number }} [limits]
   */
  constructor(blob, limits = {}) {
    this.blob = blob;
    this.maxEntries = limits.maxEntries ?? 500_000;
    this.maxEntryBytes = limits.maxEntryBytes ?? 64 * 1024 * 1024;
    this.maxTotalUncompressed = limits.maxTotalUncompressed ?? 24 * 1024 * 1024 * 1024;
    this.entries = [];
    this.cumulativeRead = 0;
  }

  async open() {
    const size = this.blob.size;
    if (size < 22) throw new Error("File is too small to be a valid ZIP archive");

    const tailLen = Math.min(size, 65558 + 76);
    const tailStart = size - tailLen;
    const tail = new Uint8Array(await this.blob.slice(tailStart, size).arrayBuffer());
    const tv = new DataView(tail.buffer, tail.byteOffset, tail.byteLength);

    let eocdPos = -1;
    for (let i = tail.length - 22; i >= 0; i -= 1) {
      if (tv.getUint32(i, true) === SIG_EOCD) {
        const commentLen = tv.getUint16(i + 20, true);
        if (i + 22 + commentLen === tail.length) {
          eocdPos = i;
          break;
        }
      }
    }
    if (eocdPos < 0) throw new Error("Invalid ZIP archive: EOCD record not found");

    let entryCount = tv.getUint16(eocdPos + 10, true);
    let cdSize = tv.getUint32(eocdPos + 12, true);
    let cdOffset = tv.getUint32(eocdPos + 16, true);

    // Check for ZIP64 End of Central Directory Locator right before EOCD
    if (eocdPos >= 20 && tv.getUint32(eocdPos - 20, true) === SIG_ZIP64_LOCATOR) {
      const z64EocdOffset = Number(tv.getBigUint64(eocdPos - 12, true));
      if (z64EocdOffset < 0 || z64EocdOffset + 56 > size) {
        throw new Error("Invalid ZIP64 EOCD offset");
      }
      const z64Buf = new Uint8Array(
        await this.blob.slice(z64EocdOffset, z64EocdOffset + 56).arrayBuffer(),
      );
      const zv = new DataView(z64Buf.buffer, z64Buf.byteOffset, z64Buf.byteLength);
      if (zv.getUint32(0, true) !== SIG_ZIP64_EOCD) {
        throw new Error("Invalid ZIP64 EOCD signature");
      }
      const totalEntries = Number(zv.getBigUint64(32, true));
      const z64CdSize = Number(zv.getBigUint64(40, true));
      const z64CdOffset = Number(zv.getBigUint64(48, true));
      if (entryCount === U16_MAX || totalEntries > entryCount) entryCount = totalEntries;
      if (cdSize === U32_MAX || z64CdSize > 0) cdSize = z64CdSize;
      if (cdOffset === U32_MAX || z64CdOffset > 0) cdOffset = z64CdOffset;
    }

    if (entryCount > this.maxEntries) {
      throw new Error(`ZIP archive contains too many entries (${entryCount} > ${this.maxEntries})`);
    }
    if (cdOffset < 0 || cdSize < 0 || cdOffset + cdSize > size || cdSize > 256 * 1024 * 1024) {
      throw new Error("Invalid ZIP central directory bounds");
    }

    // Parse central directory in buffered chunks so huge archives don't duplicate gigabytes
    const CD_BUF_CHUNK = 4 * 1024 * 1024;
    let cdCursor = 0;
    let carry = new Uint8Array(0);
    let parsedCount = 0;

    while (cdCursor < cdSize || carry.length > 0) {
      if (carry.length < 65536 && cdCursor < cdSize) {
        const readEnd = Math.min(cdSize, cdCursor + CD_BUF_CHUNK);
        const nextSlice = new Uint8Array(
          await this.blob.slice(cdOffset + cdCursor, cdOffset + readEnd).arrayBuffer(),
        );
        cdCursor = readEnd;
        const merged = new Uint8Array(carry.length + nextSlice.length);
        merged.set(carry, 0);
        merged.set(nextSlice, carry.length);
        carry = merged;
      }

      let o = 0;
      while (o + 46 <= carry.length && parsedCount < entryCount) {
        const cv = new DataView(carry.buffer, carry.byteOffset + o, carry.byteLength - o);
        if (cv.getUint32(0, true) !== SIG_CDH) {
          throw new Error("Corrupted ZIP central directory entry");
        }
        const method = cv.getUint16(10, true);
        const crc = cv.getUint32(16, true);
        let compSize = cv.getUint32(20, true);
        let uncompSize = cv.getUint32(24, true);
        const nameLen = cv.getUint16(28, true);
        const extraLen = cv.getUint16(30, true);
        const commentLen = cv.getUint16(32, true);
        let localOffset = cv.getUint32(42, true);
        const entryLen = 46 + nameLen + extraLen + commentLen;
        if (o + entryLen > carry.length) break;

        const rawName = textDec.decode(carry.subarray(o + 46, o + 46 + nameLen));
        const extra = carry.subarray(o + 46 + nameLen, o + 46 + nameLen + extraLen);

        // Parse ZIP64 extra field if present
        let eo = 0;
        const ev = new DataView(extra.buffer, extra.byteOffset, extra.byteLength);
        while (eo + 4 <= extra.length) {
          const tag = ev.getUint16(eo, true);
          const fsize = ev.getUint16(eo + 2, true);
          if (eo + 4 + fsize > extra.length) break;
          if (tag === EXTRA_ZIP64_TAG) {
            let fo = eo + 4;
            if (uncompSize === U32_MAX && fo + 8 <= eo + 4 + fsize) {
              uncompSize = Number(ev.getBigUint64(fo, true));
              fo += 8;
            }
            if (compSize === U32_MAX && fo + 8 <= eo + 4 + fsize) {
              compSize = Number(ev.getBigUint64(fo, true));
              fo += 8;
            }
            if (localOffset === U32_MAX && fo + 8 <= eo + 4 + fsize) {
              localOffset = Number(ev.getBigUint64(fo, true));
            }
          }
          eo += 4 + fsize;
        }

        if (!rawName.endsWith("/")) {
          const safeName = sanitizeZipEntryPath(rawName);
          if (uncompSize > this.maxEntryBytes) {
            throw new Error(`ZIP entry ${safeName} exceeds max size (${uncompSize} bytes)`);
          }
          if (localOffset < 0 || localOffset + 30 + compSize > cdOffset) {
            throw new Error(`ZIP entry ${safeName} points outside archive data`);
          }
          this.entries.push({
            name: safeName,
            method,
            crc,
            compSize,
            uncompSize,
            localOffset,
          });
        }
        parsedCount += 1;
        o += entryLen;
      }
      carry = carry.slice(o);
      if (parsedCount >= entryCount) break;
      if (o === 0 && cdCursor >= cdSize) {
        throw new Error("Truncated ZIP central directory");
      }
    }

    return this.entries;
  }

  async readEntry(entry) {
    if (entry.method !== 0 && entry.method !== 8) {
      throw new Error(`Unsupported compression method ${entry.method} for ${entry.name}`);
    }
    const lfh = new Uint8Array(
      await this.blob.slice(entry.localOffset, entry.localOffset + 30).arrayBuffer(),
    );
    if (lfh.length < 30) throw new Error("Truncated ZIP local file header");
    const lv = new DataView(lfh.buffer, lfh.byteOffset, lfh.byteLength);
    if (lv.getUint32(0, true) !== SIG_LFH) {
      throw new Error(`Corrupted local header for ${entry.name}`);
    }
    const nameLen = lv.getUint16(26, true);
    const extraLen = lv.getUint16(28, true);
    const dataStart = entry.localOffset + 30 + nameLen + extraLen;
    const dataEnd = dataStart + entry.compSize;
    if (dataEnd > this.blob.size) throw new Error(`Truncated data for ${entry.name}`);

    const compBlob = this.blob.slice(dataStart, dataEnd);
    let out;
    if (entry.method === 0) {
      if (entry.compSize !== entry.uncompSize) {
        throw new Error(`Mismatched stored entry size for ${entry.name}`);
      }
      out = new Uint8Array(await compBlob.arrayBuffer());
    } else {
      // Streaming inflate with ZIP-bomb byte cap enforcement
      if (typeof DecompressionStream === "undefined") {
        throw new Error("Browser does not support DecompressionStream('deflate-raw')");
      }
      const limit = Math.min(this.maxEntryBytes, Math.max(entry.uncompSize, 1024));
      const ds = new DecompressionStream("deflate-raw");
      const reader = compBlob.stream().pipeThrough(ds).getReader();
      const chunks = [];
      let total = 0;
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        total += value.length;
        if (total > limit || total > entry.uncompSize) {
          await reader.cancel().catch(() => undefined);
          throw new Error(`ZIP bomb / size mismatch detected inflating ${entry.name}`);
        }
        chunks.push(value);
      }
      if (total !== entry.uncompSize) {
        throw new Error(`Decompressed size mismatch for ${entry.name}`);
      }
      out = new Uint8Array(total);
      let o = 0;
      for (const c of chunks) {
        out.set(c, o);
        o += c.length;
      }
    }

    this.cumulativeRead += out.length;
    if (this.cumulativeRead > this.maxTotalUncompressed) {
      throw new Error("ZIP archive cumulative uncompressed limit exceeded (ZIP bomb protection)");
    }

    if (crc32Fast(out) !== entry.crc) {
      throw new Error(`CRC32 checksum failed for ${entry.name}`);
    }
    return out;
  }
}
