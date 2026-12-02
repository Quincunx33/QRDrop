/**
 * QRDrop Dedicated Web Worker.
 *
 * Handles CPU- and memory-intensive operations off the main UI thread:
 *  - plan-estimate
 *  - stage-1 streaming V2 file hashing/compression/Argon2id/AEAD -> OPFS/IDB
 *  - stage-2 RS group encoding & parallel QR bitmap + SVG/PNG rendering
 *  - image (SVG / PNG / JPEG / WebP) QR decoding + header inspection
 *  - stage-3 streaming RS group reconstruction + V2 decrypt/decompress/BLAKE3 -> OPFS/IDB
 */

import { loadCore } from "./core-client.js";
import {
  bitmapToGrayPixels,
  bitmapToPng1Bit,
  bitmapToSvg,
  decodePngToRgba,
  rgbaToRgb24Png,
  safeSvgToGray,
} from "./qr-render.js";
import { loadChunksRange, openTempReader, openTempWriter } from "./storage.js";

async function decodeImageToRgba(rawBytes, mime) {
  const raw = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
  const exactPng = await decodePngToRgba(raw).catch(() => null);
  if (exactPng) return exactPng;

  if (typeof createImageBitmap !== "function") {
    throw new Error("createImageBitmap unavailable in worker");
  }
  const blob = new Blob([raw], { type: mime || "image/png" });
  const bmp = await createImageBitmap(blob, {
    premultiplyAlpha: "none",
    colorSpaceConversion: "none",
  });
  try {
    const w = bmp.width;
    const h = bmp.height;
    let canvas;
    if (typeof OffscreenCanvas !== "undefined") {
      canvas = new OffscreenCanvas(w, h);
    } else {
      throw new Error("OffscreenCanvas unavailable in worker");
    }
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    ctx.drawImage(bmp, 0, 0, w, h);
    const data = ctx.getImageData(0, 0, w, h).data;
    return {
      rgba: new Uint8Array(data.buffer, data.byteOffset, data.byteLength).slice(),
      width: w,
      height: h,
    };
  } finally {
    bmp.close();
  }
}

const SLICE_BYTES = 256 * 1024;
const textEnc = new TextEncoder();

self.onmessage = async (event) => {
  const msg = event.data;
  if (!msg || !msg.id) return;

  try {
    const wasmHint = msg.wasmModule ?? msg.wasmBytes ?? msg.wasmUrl;
    const core = await loadCore(wasmHint);

    switch (msg.type) {
      case "ping": {
        const ok = core.selfTest();
        self.postMessage({ id: msg.id, ok: true, result: { ok, wasmBytes: core.memoryBytes() } });
        return;
      }

      case "plan": {
        const plan = core.planEstimate(msg.meta);
        self.postMessage({ id: msg.id, ok: true, result: plan });
        return;
      }

      case "encode-stage1": {
        const { meta, file, streamKey } = msg;
        const writer = await openTempWriter(streamKey);
        const handle = core.encNew(meta, file.size);
        let offset = 0;
        let lastProgress = 0;
        try {
          while (offset < file.size) {
            const end = Math.min(file.size, offset + SLICE_BYTES);
            const slice = new Uint8Array(await file.slice(offset, end).arrayBuffer());
            const framed = core.encFeed(handle, slice);
            if (framed.length) await writer.write(framed);
            offset = end;
            const now = performance.now();
            if (now - lastProgress >= 80 || offset === file.size) {
              lastProgress = now;
              self.postMessage({
                id: msg.id,
                progress: true,
                stage: "encrypt",
                bytesProcessed: offset,
                bytesTotal: file.size,
                percent: Math.round((offset / file.size) * 100),
              });
            }
          }
          const { spec, tail } = core.encFinish(handle);
          if (tail.length) await writer.write(tail);
          const storedWritten = await writer.close();
          self.postMessage({
            id: msg.id,
            ok: true,
            result: { spec, storedWritten, backend: writer.backend },
          });
        } catch (err) {
          core.encFree(handle);
          await writer.abort().catch(() => undefined);
          throw err;
        }
        return;
      }

      case "rs-encode-group": {
        const { spec, gdata, gparity, startIndex, dataBytes, renderBitmaps } = msg;
        const shards = core.rsEncodeGroup(
          spec,
          gdata,
          gparity,
          startIndex,
          new Uint8Array(dataBytes),
          Boolean(renderBitmaps),
        );
        const transfer = [];
        const wire = shards.map((s) => {
          transfer.push(s.payload.buffer);
          if (s.bitmap.length) transfer.push(s.bitmap.buffer);
          return {
            index: s.index,
            flags: s.flags,
            version: s.version,
            ecc: s.ecc,
            width: s.width,
            payload: s.payload.buffer,
            bitmap: s.bitmap.buffer,
          };
        });
        self.postMessage({ id: msg.id, ok: true, result: wire }, transfer);
        return;
      }

      case "render-batch": {
        const { items, format, fg, bg } = msg;
        const decodedItems = items.map((it) => ({
          index: it.index,
          version: it.version,
          ecc: it.ecc,
          payload: new Uint8Array(it.payload),
        }));
        const rendered = core.renderQrBatch(decodedItems);
        const out = [];
        const transfer = [];
        for (let i = 0; i < rendered.length; i += 1) {
          const r = rendered[i];
          const idx = decodedItems[i].index;
          if (format === "png") {
            const png = await bitmapToPng1Bit(r.bitmap, r.width, 2, 4);
            transfer.push(png.buffer);
            out.push({ index: idx, width: r.width, bytes: png.buffer, ext: "png" });
          } else if (format === "bitmap") {
            transfer.push(r.bitmap.buffer);
            out.push({ index: idx, width: r.width, bytes: r.bitmap.buffer, ext: "bin" });
          } else {
            const svg = bitmapToSvg(r.bitmap, r.width, fg || "#111815", bg || "#ffffff", 4, 4);
            const encoded = textEnc.encode(svg);
            transfer.push(encoded.buffer);
            out.push({ index: idx, width: r.width, bytes: encoded.buffer, ext: "svg" });
          }
        }
        self.postMessage({ id: msg.id, ok: true, result: out }, transfer);
        return;
      }

      case "decode-image": {
        const { name, bytes, mime } = msg;
        const raw = new Uint8Array(bytes);
        const isSvg =
          (mime && mime.includes("svg")) ||
          /\.svg$/i.test(name || "") ||
          new TextDecoder().decode(raw.subarray(0, 256)).includes("<svg");

        let grayResult = null;
        if (isSvg) {
          const svgText = new TextDecoder().decode(raw);
          grayResult = safeSvgToGray(svgText, 1800);
          if (!grayResult) {
            throw new Error(`Could not rasterize SVG paths in ${name || "image"}`);
          }
        } else {
          if (typeof createImageBitmap !== "function") {
            throw new Error("createImageBitmap unavailable in worker");
          }
          const blob = new Blob([raw], { type: mime || "image/png" });
          const bmp = await createImageBitmap(blob);
          try {
            grayResult = bitmapToGrayPixels(bmp, bmp.width, bmp.height, 1800);
          } finally {
            bmp.close();
          }
        }

        const payloads = core.decodeGray(grayResult.gray, grayResult.width, grayResult.height);
        const inspected = payloads.map((payload) => {
          const check = core.inspect(payload);
          return {
            ok: check.ok,
            error: check.error || "",
            info: check.info || null,
            payload: payload.buffer,
          };
        });
        const transfer = inspected.map((item) => item.payload);
        self.postMessage({ id: msg.id, ok: true, result: inspected }, transfer);
        return;
      }

      case "frame": {
        // Legacy / live-camera frame compatibility
        const t0 = performance.now();
        const payloads = core.decodeGray(new Uint8Array(msg.gray), msg.width, msg.height);
        self.postMessage({
          type: "codes",
          id: msg.id,
          ms: performance.now() - t0,
          payloads,
        });
        return;
      }

      case "assemble-v2-stream": {
        const { transferId, meta, password, plan, outStreamKey } = msg;
        const sampleRows = await loadChunksRange(transferId, 0, Math.min(meta.totalShards, 256));
        if (!sampleRows.length) throw new Error("No stored shards found for this transfer");
        const samplePayload = sampleRows[0].payload;

        const decHandle = core.decNew(samplePayload, password || "");
        const writer = await openTempWriter(outStreamKey);
        const headerLen = core.headerLenV2(meta.name);
        let cursor = 0;

        try {
          for (let g = 0; g < plan.length; g += 1) {
            const [d, p] = plan[g];
            const groupTotal = d + p;
            const rows = await loadChunksRange(transferId, cursor, cursor + groupTotal);
            const byOffset = new Map();
            for (const row of rows) {
              const info = core.inspect(row.payload);
              if (!info.ok || info.info.transferId !== transferId) continue;
              byOffset.set(row.index - cursor, row.payload.subarray(headerLen));
            }
            const slots = [];
            for (let i = 0; i < groupTotal; i += 1) {
              slots.push(byOffset.get(i) || null);
            }
            const dataBytes = core.rsReconstructGroup(d, p, meta.shardLen, slots);
            const plain = core.decFeed(decHandle, dataBytes);
            if (plain.length) await writer.write(plain);
            cursor += groupTotal;
            if (g % 8 === 0 || g + 1 === plan.length) {
              self.postMessage({
                id: msg.id,
                progress: true,
                stage: "assemble",
                groupsDone: g + 1,
                groupsTotal: plan.length,
                percent: Math.round(((g + 1) / plan.length) * 100),
              });
            }
          }
          const blake3 = core.decFinish(decHandle);
          await writer.close();
          const reader = await openTempReader(outStreamKey);
          const outFile = await reader.getFile(meta.name, "application/octet-stream");
          await reader.close();
          self.postMessage({
            id: msg.id,
            ok: true,
            result: {
              status: "file",
              name: meta.name,
              size: outFile.size,
              blake3: Array.from(blake3, (b) => b.toString(16).padStart(2, "0")).join(""),
              file: outFile,
            },
          });
        } catch (err) {
          core.decFree(decHandle);
          await writer.abort().catch(() => undefined);
          throw err;
        }
        return;
      }

      case "assemble-v1": {
        const { transferId, password } = msg;
        const rows = await loadChunksRange(transferId, 0, 100_000);
        rows.sort((a, b) => a.index - b.index);
        const res = core.assemble(
          password || "",
          rows.map((r) => r.payload),
        );
        if (res.status === "file") {
          const transfer = [res.bytes.buffer, res.blake3.buffer];
          self.postMessage(
            {
              id: msg.id,
              ok: true,
              result: {
                status: "file",
                name: res.name,
                bytes: res.bytes.buffer,
                blake3: Array.from(res.blake3, (b) => b.toString(16).padStart(2, "0")).join(""),
              },
            },
            transfer,
          );
        } else {
          self.postMessage({ id: msg.id, ok: true, result: res });
        }
        return;
      }

      case "stego-probe-cover": {
        const { coverBytes, coverMime, nameLen, encrypted } = msg;
        const img = await decodeImageToRgba(coverBytes, coverMime);
        const cap1 = core.stegoCapacity(img.width, img.height, 1, nameLen || 32, Boolean(encrypted));
        const cap2 = core.stegoCapacity(img.width, img.height, 2, nameLen || 32, Boolean(encrypted));
        self.postMessage({
          id: msg.id,
          ok: true,
          result: { width: img.width, height: img.height, cap1, cap2 },
        });
        return;
      }

      case "stego-embed": {
        const { coverBytes, coverMime, secretBytes, meta } = msg;
        const img = await decodeImageToRgba(coverBytes, coverMime);
        const embedded = core.stegoEmbed(img.width, img.height, meta, img.rgba, new Uint8Array(secretBytes));
        const png = await rgbaToRgb24Png(embedded.rgba, img.width, img.height);
        self.postMessage(
          {
            id: msg.id,
            ok: true,
            result: { info: embedded.info, pngBytes: png.buffer },
          },
          [png.buffer],
        );
        return;
      }

      case "stego-inspect": {
        const { imageBytes, imageMime } = msg;
        const img = await decodeImageToRgba(imageBytes, imageMime);
        const info = core.stegoInspect(img.width, img.height, img.rgba);
        self.postMessage({ id: msg.id, ok: true, result: info });
        return;
      }

      case "stego-extract": {
        const { imageBytes, imageMime, password } = msg;
        const img = await decodeImageToRgba(imageBytes, imageMime);
        const extracted = core.stegoExtract(img.width, img.height, img.rgba, password || "");
        self.postMessage(
          {
            id: msg.id,
            ok: true,
            result: { meta: extracted.meta, bytes: extracted.bytes.buffer },
          },
          [extracted.bytes.buffer],
        );
        return;
      }

      default:
        throw new Error(`Unknown worker message type: ${msg.type}`);
    }
  } catch (err) {
    self.postMessage({
      id: msg.id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    });
  }
};
