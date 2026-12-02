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
  STEGO_MAX_PIXELS,
  bitmapToGrayPixels,
  bitmapToPng1Bit,
  bitmapToSvg,
  decodePngToRgba,
  rgbaToRgb24Png,
  safeSvgToGray,
} from "./qr-render.js";
import { loadChunksRange, openTempReader, openTempWriter } from "./storage.js";

const EMBED_MAX_PIXELS = 16_000_000; // 16 MP (~64 MB RGBA) crisp single-PNG limit
const EMBED_MAX_EDGE = 4096;
const MULTI_TARGET_PIXELS = 4_800_000; // ~4.8 MP (~19 MB RGBA) fast multi-part PNG target

function fitDimensions(origW, origH, minPixels = 0, maxPixels = EMBED_MAX_PIXELS, maxEdge = EMBED_MAX_EDGE) {
  let w = Math.max(1, Math.round(origW));
  let h = Math.max(1, Math.round(origH));
  const area = w * h;

  if (minPixels > 0 && area < minPixels) {
    const s = Math.sqrt(minPixels / area);
    w = Math.max(16, Math.ceil(w * s));
    h = Math.max(16, Math.ceil(h * s));
  }

  const curMax = Math.max(w, h);
  if (curMax > maxEdge) {
    const s = maxEdge / curMax;
    w = Math.max(16, Math.floor(w * s));
    h = Math.max(16, Math.floor(h * s));
  }

  const curArea = w * h;
  if (curArea > maxPixels) {
    const s = Math.sqrt(maxPixels / curArea);
    w = Math.max(16, Math.floor(w * s));
    h = Math.max(16, Math.floor(h * s));
  }

  if (w * h < 256) {
    const s = Math.sqrt(256 / (w * h));
    w = Math.max(16, Math.ceil(w * s));
    h = Math.max(16, Math.ceil(h * s));
  }
  return { width: w, height: h };
}

async function readBlobInput(rawOrBlob, mime, name) {
  if (rawOrBlob instanceof Blob) {
    const head = new Uint8Array(await rawOrBlob.slice(0, 256).arrayBuffer());
    const isSvg =
      (rawOrBlob.type && rawOrBlob.type.includes("svg")) ||
      (mime && mime.includes("svg")) ||
      /\.svg$/i.test(name || rawOrBlob.name || "") ||
      new TextDecoder().decode(head).includes("<svg");
    if (isSvg) {
      throw new Error("Steganography requires a raster photo or PNG (SVG vector images have no pixel LSB channels).");
    }
    return { blob: rawOrBlob, bytesPromise: () => rawOrBlob.arrayBuffer().then((b) => new Uint8Array(b)) };
  }
  const raw = rawOrBlob instanceof Uint8Array ? rawOrBlob : new Uint8Array(rawOrBlob);
  const isSvg =
    (mime && mime.includes("svg")) ||
    /\.svg$/i.test(name || "") ||
    new TextDecoder().decode(raw.subarray(0, 256)).includes("<svg");
  if (isSvg) {
    throw new Error("Steganography requires a raster photo or PNG (SVG vector images have no pixel LSB channels).");
  }
  const blob = new Blob([raw], { type: mime || "image/png" });
  return { blob, bytesPromise: async () => raw };
}

async function decodeImageToRgba(rawOrBlob, mime, name = "") {
  const { blob, bytesPromise } = await readBlobInput(rawOrBlob, mime, name);
  const raw = await bytesPromise();
  const exactPng = await decodePngToRgba(raw);
  if (exactPng) return exactPng;

  if (typeof createImageBitmap !== "function") {
    throw new Error("createImageBitmap unavailable in worker");
  }
  const bmp = await createImageBitmap(blob, {
    premultiplyAlpha: "none",
    colorSpaceConversion: "none",
  });
  try {
    const w = bmp.width;
    const h = bmp.height;
    if (!w || !h) throw new Error("Image has zero dimensions");
    if (w * h > STEGO_MAX_PIXELS) {
      throw new Error(`Image (${w}×${h}) exceeds ${STEGO_MAX_PIXELS.toLocaleString()} pixel stego limit`);
    }
    if (typeof OffscreenCanvas === "undefined") {
      throw new Error("OffscreenCanvas unavailable in worker");
    }
    const canvas = new OffscreenCanvas(w, h);
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    ctx.drawImage(bmp, 0, 0, w, h);
    const data = ctx.getImageData(0, 0, w, h).data;
    let hasTransparency = false;
    for (let i = 3; i < data.length; i += 4) {
      if (data[i] !== 255) {
        hasTransparency = true;
        break;
      }
    }
    return {
      rgba: new Uint8Array(data.buffer, data.byteOffset, data.byteLength).slice(),
      width: w,
      height: h,
      hasTransparency,
    };
  } finally {
    bmp.close();
  }
}

async function decodeCoverForEmbed(rawOrBlob, mime, name = "", opts = {}) {
  const { targetWidth = 0, targetHeight = 0, minPixels = 0, maxPixels = EMBED_MAX_PIXELS } = opts;
  const { blob, bytesPromise } = await readBlobInput(rawOrBlob, mime, name);
  if (typeof createImageBitmap !== "function" || typeof OffscreenCanvas === "undefined") {
    return decodeImageToRgba(rawOrBlob, mime, name);
  }

  let bmp = await createImageBitmap(blob, {
    premultiplyAlpha: "none",
    colorSpaceConversion: "none",
  });
  let origW = bmp.width;
  let origH = bmp.height;
  if (!origW || !origH) {
    bmp.close();
    throw new Error("Cover image has zero dimensions");
  }

  let outW = targetWidth;
  let outH = targetHeight;
  if (!outW || !outH) {
    const fitted = fitDimensions(origW, origH, minPixels, maxPixels, EMBED_MAX_EDGE);
    outW = fitted.width;
    outH = fitted.height;
  }

  // Exact match on an 8-bit RGB/RGBA PNG -> use bit-exact PNG decoder
  if (outW === origW && outH === origH && origW * origH <= maxPixels) {
    bmp.close();
    const raw = await bytesPromise();
    const exactPng = await decodePngToRgba(raw, { maxPixels, returnNullIfTooLarge: true });
    if (exactPng) {
      return { ...exactPng, origWidth: origW, origHeight: origH };
    }
    bmp = await createImageBitmap(blob, {
      premultiplyAlpha: "none",
      colorSpaceConversion: "none",
    });
  } else if (origW * origH > maxPixels) {
    // Downscale ultra-large camera photos natively before rasterizing into OffscreenCanvas
    bmp.close();
    bmp = await createImageBitmap(blob, {
      resizeWidth: outW,
      resizeHeight: outH,
      resizeQuality: "high",
      premultiplyAlpha: "none",
      colorSpaceConversion: "none",
    });
  }

  try {
    const canvas = new OffscreenCanvas(outW, outH);
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = "high";
    ctx.drawImage(bmp, 0, 0, outW, outH);
    const data = ctx.getImageData(0, 0, outW, outH).data;
    let hasTransparency = false;
    for (let i = 3; i < data.length; i += 4) {
      if (data[i] !== 255) {
        hasTransparency = true;
        break;
      }
    }
    return {
      rgba: new Uint8Array(data.buffer, data.byteOffset, data.byteLength).slice(),
      width: outW,
      height: outH,
      origWidth: origW,
      origHeight: origH,
      hasTransparency,
    };
  } finally {
    bmp.close();
  }
}

let cachedCoverTemplate = null;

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
        const { coverFile, coverBytes, coverMime, coverName, nameLen, encrypted } = msg;
        const src = coverFile || coverBytes;
        const { blob } = await readBlobInput(src, coverMime, coverName);
        if (typeof createImageBitmap !== "function") {
          throw new Error("createImageBitmap unavailable in worker");
        }
        const bmp = await createImageBitmap(blob);
        const origWidth = bmp.width;
        const origHeight = bmp.height;
        bmp.close();
        if (!origWidth || !origHeight) throw new Error("Cover image has zero dimensions");

        // Sample small preview thumbnail (max 512px) to quickly check transparency without full RGBA allocation
        const thumb = fitDimensions(origWidth, origHeight, 0, 512 * 512, 512);
        const thumbImg = await decodeCoverForEmbed(blob, coverMime, coverName, {
          targetWidth: thumb.width,
          targetHeight: thumb.height,
        });

        const baseFit = fitDimensions(origWidth, origHeight, 256, EMBED_MAX_PIXELS, EMBED_MAX_EDGE);
        const maxSingleFit = fitDimensions(origWidth, origHeight, EMBED_MAX_PIXELS, EMBED_MAX_PIXELS, EMBED_MAX_EDGE);
        const multiFit = fitDimensions(
          origWidth,
          origHeight,
          Math.min(MULTI_TARGET_PIXELS, EMBED_MAX_PIXELS),
          MULTI_TARGET_PIXELS,
          EMBED_MAX_EDGE,
        );

        const nl = nameLen || 32;
        const enc = Boolean(encrypted);
        const cap1 = core.stegoCapacity(baseFit.width, baseFit.height, 1, nl, enc);
        const cap2 = core.stegoCapacity(baseFit.width, baseFit.height, 2, nl, enc);
        const zeroOverheadCap1 = core.stegoCapacity(baseFit.width, baseFit.height, 1, 0, false);
        const zeroOverheadCap2 = core.stegoCapacity(baseFit.width, baseFit.height, 2, 0, false);
        const singleMaxZeroCap1 = core.stegoCapacity(maxSingleFit.width, maxSingleFit.height, 1, 0, false);
        const singleMaxZeroCap2 = core.stegoCapacity(maxSingleFit.width, maxSingleFit.height, 2, 0, false);
        const multiZeroPartCap1 = core.stegoPartCapacity(multiFit.width, multiFit.height, 1, 0, false);
        const multiZeroPartCap2 = core.stegoPartCapacity(multiFit.width, multiFit.height, 2, 0, false);
        const baseZeroPartCap1 = core.stegoPartCapacity(baseFit.width, baseFit.height, 1, 0, false);
        const baseZeroPartCap2 = core.stegoPartCapacity(baseFit.width, baseFit.height, 2, 0, false);

        self.postMessage({
          id: msg.id,
          ok: true,
          result: {
            origWidth,
            origHeight,
            width: baseFit.width,
            height: baseFit.height,
            maxSingleWidth: maxSingleFit.width,
            maxSingleHeight: maxSingleFit.height,
            multiWidth: multiFit.width,
            multiHeight: multiFit.height,
            cap1,
            cap2,
            zeroOverheadCap1,
            zeroOverheadCap2,
            singleMaxZeroCap1,
            singleMaxZeroCap2,
            multiZeroPartCap1,
            multiZeroPartCap2,
            baseZeroPartCap1,
            baseZeroPartCap2,
            hasTransparency: Boolean(thumbImg.hasTransparency),
          },
        });
        return;
      }

      case "stego-embed": {
        const { coverFile, coverBytes, coverMime, coverName, secretFile, secretBytes, meta, targetWidth, targetHeight } = msg;
        const img = await decodeCoverForEmbed(coverFile || coverBytes, coverMime, coverName, {
          targetWidth: targetWidth || 0,
          targetHeight: targetHeight || 0,
          minPixels: 256,
        });
        const secArr = secretFile ? new Uint8Array(await secretFile.arrayBuffer()) : new Uint8Array(secretBytes);
        const embedded = core.stegoEmbed(img.width, img.height, meta, img.rgba, secArr);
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

      case "stego-prepare-pack": {
        const { coverFile, coverMime, coverName, secretFile, password, saltBytes, targetWidth, targetHeight } = msg;
        const img = await decodeCoverForEmbed(coverFile, coverMime, coverName, {
          targetWidth: targetWidth || 0,
          targetHeight: targetHeight || 0,
          minPixels: 256,
        });
        cachedCoverTemplate = { width: img.width, height: img.height, rgba: img.rgba };

        // Stream full-file BLAKE3 in 512 KiB slices
        const hashHandle = core.blake3New();
        const HASH_SLICE = 512 * 1024;
        let offset = 0;
        let fileBlake3Hex = "";
        try {
          while (offset < secretFile.size) {
            const end = Math.min(secretFile.size, offset + HASH_SLICE);
            const slice = new Uint8Array(await secretFile.slice(offset, end).arrayBuffer());
            core.blake3Feed(hashHandle, slice);
            offset = end;
            self.postMessage({
              id: msg.id,
              progress: true,
              stage: "hash",
              bytesProcessed: offset,
              bytesTotal: secretFile.size,
              percent: Math.round((offset / Math.max(1, secretFile.size)) * 100),
            });
          }
          fileBlake3Hex = core.blake3FinishHex(hashHandle);
        } catch (err) {
          core.blake3Free(hashHandle);
          throw err;
        }

        let keyHandle = 0;
        if (password) {
          keyHandle = core.stegoDeriveKey(password, new Uint8Array(saltBytes));
        }
        self.postMessage({
          id: msg.id,
          ok: true,
          result: {
            width: img.width,
            height: img.height,
            fileBlake3Hex,
            keyHandle,
          },
        });
        return;
      }

      case "stego-embed-pack-part": {
        const { secretFile, start, end, meta, keyHandle } = msg;
        if (!cachedCoverTemplate) throw new Error("Cover template not initialized in worker");
        const rgbaCopy = new Uint8Array(cachedCoverTemplate.rgba);
        const slice = new Uint8Array(await secretFile.slice(start, end).arrayBuffer());
        const embedded = core.stegoPartEmbed(
          cachedCoverTemplate.width,
          cachedCoverTemplate.height,
          meta,
          rgbaCopy,
          slice,
          keyHandle || 0,
        );
        const png = await rgbaToRgb24Png(embedded.rgba, cachedCoverTemplate.width, cachedCoverTemplate.height);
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

      case "stego-free-pack": {
        cachedCoverTemplate = null;
        if (msg.keyHandle) core.stegoKeyFree(msg.keyHandle);
        self.postMessage({ id: msg.id, ok: true, result: true });
        return;
      }

      case "stego-inspect": {
        const { imageFile, imageBytes, imageMime, imageName } = msg;
        const img = await decodeImageToRgba(imageFile || imageBytes, imageMime, imageName);
        const info = core.stegoInspect(img.width, img.height, img.rgba);
        self.postMessage({ id: msg.id, ok: true, result: info });
        return;
      }

      case "stego-extract": {
        const { imageFile, imageBytes, imageMime, imageName, password } = msg;
        const img = await decodeImageToRgba(imageFile || imageBytes, imageMime, imageName);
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

      case "stego-derive-key": {
        const { password, saltBytes, kdfMKib, kdfT, kdfP } = msg;
        const keyHandle = core.stegoDeriveKey(password || "", new Uint8Array(saltBytes), kdfMKib || 0, kdfT || 0, kdfP || 0);
        self.postMessage({ id: msg.id, ok: true, result: { keyHandle } });
        return;
      }

      case "stego-extract-pack-part": {
        const { imageFile, imageBytes, imageMime, imageName, keyHandle, password } = msg;
        const img = await decodeImageToRgba(imageFile || imageBytes, imageMime, imageName);
        const extracted = core.stegoPartExtract(img.width, img.height, img.rgba, keyHandle || 0, password || "");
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

      case "stego-blake3-new": {
        const hashHandle = core.blake3New();
        self.postMessage({ id: msg.id, ok: true, result: { hashHandle } });
        return;
      }

      case "stego-blake3-feed": {
        core.blake3Feed(msg.hashHandle, new Uint8Array(msg.bytes));
        self.postMessage({ id: msg.id, ok: true, result: true });
        return;
      }

      case "stego-blake3-finish": {
        const hex = core.blake3FinishHex(msg.hashHandle);
        self.postMessage({ id: msg.id, ok: true, result: { hex } });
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
