import assert from "node:assert/strict";
import { test } from "node:test";
import { sanitizeZipEntryPath, Zip64StreamWriter, ZipReader } from "./zip64.js";

class MemoryBlobSink {
  constructor() {
    this.chunks = [];
  }
  write(chunk) {
    this.chunks.push(new Uint8Array(chunk));
  }
  toBlob() {
    return new Blob(this.chunks, { type: "application/zip" });
  }
}

test("sanitizeZipEntryPath blocks path traversal, absolute paths, and null bytes", () => {
  assert.equal(sanitizeZipEntryPath("a/b/qr-001.png"), "a/b/qr-001.png");
  assert.throws(() => sanitizeZipEntryPath("../secret.txt"), /Path traversal/);
  assert.throws(() => sanitizeZipEntryPath("foo/../../bar"), /Path traversal/);
  assert.throws(() => sanitizeZipEntryPath("/etc/passwd"), /Unsafe ZIP entry path/);
  assert.throws(() => sanitizeZipEntryPath("bad\0name"), /Unsafe ZIP entry path/);
});

test("Zip64StreamWriter and ZipReader support >65,535 entries via ZIP64 EOCD64", async () => {
  const sink = new MemoryBlobSink();
  const writer = new Zip64StreamWriter(sink, { compressText: false });
  const enc = new TextEncoder();
  const count = 66_000;
  for (let i = 0; i < count; i += 1) {
    await writer.addFile(`f/${i}.txt`, enc.encode(String(i)), { compress: false });
  }
  const summary = await writer.finish();
  assert.equal(summary.entryCount, count);

  const blob = sink.toBlob();
  const reader = new ZipReader(blob);
  const entries = await reader.open();
  assert.equal(entries.length, count);

  // Spot check first, middle, and entry past 65,535 boundary
  for (const idx of [0, 32768, 65535, 65999]) {
    const bytes = await reader.readEntry(entries[idx]);
    assert.equal(new TextDecoder().decode(bytes), String(idx));
  }
});

test("Zip64StreamWriter deflate + ZipReader roundtrip & ZIP bomb size enforcement", async () => {
  const sink = new MemoryBlobSink();
  const writer = new Zip64StreamWriter(sink, { compressText: true });
  const bigSvg = `<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100"><path d="${"M0 0h1v1h-1z".repeat(400)}"/></svg>`;
  await writer.addFile("manifest.json", new TextEncoder().encode('{"proto":2}'), { compress: false });
  await writer.addFile("qr-0001.svg", new TextEncoder().encode(bigSvg), { compress: true });
  await writer.finish();

  const reader = new ZipReader(sink.toBlob());
  const entries = await reader.open();
  assert.equal(entries.length, 2);
  assert.equal(entries[1].method, 8);
  const inflated = new TextDecoder().decode(await reader.readEntry(entries[1]));
  assert.equal(inflated, bigSvg);

  // Simulate tampered header declaring smaller maxEntryBytes (ZIP bomb check)
  const bombReader = new ZipReader(sink.toBlob(), { maxEntryBytes: 100 });
  await assert.rejects(() => bombReader.open(), /exceeds max size/);
});
