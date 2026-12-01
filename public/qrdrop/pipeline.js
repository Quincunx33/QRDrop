/**
 * QRDrop Worker Pool & Streaming Coordinator Pipeline.
 *
 * Manages bounded worker queues, crash recovery, pause/resume, cancellation,
 * streaming ZIP64 export, ZIP64 import, and persistent IndexedDB/OPFS state.
 */

import { bitmapToSvg } from "./qr-render.js";
import {
  checkStorageHeadroom,
  loadChunkIndices,
  openTempReader,
  openTempWriter,
  saveChunksBatch,
  saveTransferRecord,
} from "./storage.js";
import { Zip64StreamWriter, ZipReader } from "./zip64.js";

const WORKER_URL = new URL("./worker.js?v=2", import.meta.url).href;
const CORE_WASM_URL = new URL("../core/qrdrop.wasm", import.meta.url).href;
const CORE_CLIENT_URL = new URL("./core-client.js", import.meta.url).href;
const QR_RENDER_URL = new URL("./qr-render.js", import.meta.url).href;
const STORAGE_URL = new URL("./storage.js", import.meta.url).href;

let nextMsgId = 1;
let cachedBlobWorkerPromise = null;
let cachedWasmModulePromise = null;

async function fetchModuleText(url) {
  const res = await fetch(url, { credentials: "same-origin" });
  if (!res.ok) throw new Error(`Failed to fetch module ${url} (${res.status})`);
  const text = await res.text();
  if (text.trimStart().startsWith("<")) {
    throw new Error(`Received HTML instead of JavaScript for ${url}`);
  }
  return text;
}

async function getBlobWorkerUrl() {
  if (!cachedBlobWorkerPromise) {
    cachedBlobWorkerPromise = (async () => {
      const [coreText, renderText, storageText, workerText] = await Promise.all([
        fetchModuleText(CORE_CLIENT_URL),
        fetchModuleText(QR_RENDER_URL),
        fetchModuleText(STORAGE_URL),
        fetchModuleText(WORKER_URL),
      ]);
      const coreBlob = URL.createObjectURL(
        new Blob([`globalThis.__QRDROP_WASM_URL__ = ${JSON.stringify(CORE_WASM_URL)};\n${coreText}`], {
          type: "text/javascript",
        }),
      );
      const renderBlob = URL.createObjectURL(new Blob([renderText], { type: "text/javascript" }));
      const storageBlob = URL.createObjectURL(new Blob([storageText], { type: "text/javascript" }));
      const patchedWorker = workerText
        .replace(/["']\.\/core-client\.js["']/g, JSON.stringify(coreBlob))
        .replace(/["']\.\/qr-render\.js["']/g, JSON.stringify(renderBlob))
        .replace(/["']\.\/storage\.js["']/g, JSON.stringify(storageBlob));
      return URL.createObjectURL(new Blob([patchedWorker], { type: "text/javascript" }));
    })().catch((err) => {
      cachedBlobWorkerPromise = null;
      throw err;
    });
  }
  return cachedBlobWorkerPromise;
}

async function getSharedWasmModule() {
  if (!cachedWasmModulePromise) {
    cachedWasmModulePromise = (async () => {
      const res = await fetch(CORE_WASM_URL, { credentials: "same-origin" });
      if (!res.ok) throw new Error(`Failed to fetch WASM engine (${res.status})`);
      const buf = await res.arrayBuffer();
      const head = new Uint8Array(buf, 0, Math.min(4, buf.byteLength));
      if (head.length < 4 || head[0] !== 0x00 || head[1] !== 0x61 || head[2] !== 0x73 || head[3] !== 0x6d) {
        throw new Error("Invalid WASM binary response");
      }
      if (typeof WebAssembly.compile === "function") {
        try {
          return { module: await WebAssembly.compile(buf), bytes: null };
        } catch {
          // Fall back to transferring raw bytes
        }
      }
      return { module: null, bytes: buf };
    })().catch((err) => {
      cachedWasmModulePromise = null;
      throw err;
    });
  }
  return cachedWasmModulePromise;
}

export class WorkerPool {
  constructor(size = Math.min(Math.max(1, (navigator?.hardwareConcurrency || 4) - 1), 6)) {
    this.size = Math.max(1, size);
    this.workers = [];
    this.rr = 0;
    this.useBlobFallback = false;
    this.blobWorkerUrl = null;
    this.wasmArtifact = null;
    this.fallbackInitPromise = null;
  }

  ensureWorkers() {
    while (this.workers.length < this.size) {
      this.workers.push(this.#spawn(this.workers.length));
    }
  }

  #spawn(slot) {
    const scriptUrl = this.useBlobFallback && this.blobWorkerUrl ? this.blobWorkerUrl : WORKER_URL;
    const worker = new Worker(scriptUrl, { type: "module", credentials: "same-origin" });
    const entry = {
      slot,
      worker,
      inflight: new Map(),
      activeCount: 0,
      booted: false,
      failed: false,
      wasmSent: false,
      respawns: 0,
    };
    worker.onmessage = (event) => {
      entry.booted = true;
      entry.wasmSent = true;
      const msg = event.data;
      if (!msg || !msg.id) return;
      const job = entry.inflight.get(msg.id);
      if (!job) return;
      if (msg.progress) {
        job.onProgress?.(msg);
        return;
      }
      entry.inflight.delete(msg.id);
      entry.activeCount = Math.max(0, entry.activeCount - 1);
      if (msg.ok) job.resolve(msg.result);
      else job.reject(new Error(msg.error || "Worker task failed"));
    };
    worker.onerror = (err) => {
      err?.preventDefault?.();
      const message = err?.message || "Worker module failed to load";
      const bootFailure = !entry.booted;
      entry.failed = true;
      for (const [, job] of entry.inflight) {
        const wrapped = new Error(message);
        wrapped.isWorkerBootFailure = bootFailure;
        job.reject(wrapped);
      }
      entry.inflight.clear();
      entry.activeCount = 0;
      try {
        worker.terminate();
      } catch {
        // ignore
      }
      if (!bootFailure && entry.respawns < 2) {
        const nextEntry = this.#spawn(slot);
        nextEntry.respawns = entry.respawns + 1;
        this.workers[slot] = nextEntry;
      }
    };
    return entry;
  }

  async #activateBlobFallback() {
    if (!this.fallbackInitPromise) {
      this.fallbackInitPromise = (async () => {
        const [blobUrl, wasmArtifact] = await Promise.all([getBlobWorkerUrl(), getSharedWasmModule()]);
        this.blobWorkerUrl = blobUrl;
        this.wasmArtifact = wasmArtifact;
        this.useBlobFallback = true;
        this.terminateAll();
        this.ensureWorkers();
      })().catch((err) => {
        this.fallbackInitPromise = null;
        throw err;
      });
    }
    return this.fallbackInitPromise;
  }

  pickWorker(indexHint = null) {
    this.ensureWorkers();
    if (indexHint !== null) {
      const idx = indexHint % this.workers.length;
      if (this.workers[idx]?.failed) {
        this.workers[idx] = this.#spawn(idx);
      }
      return this.workers[idx];
    }
    let best = this.workers[this.rr % this.workers.length];
    this.rr = (this.rr + 1) % this.workers.length;
    for (let i = 0; i < this.workers.length; i += 1) {
      if (this.workers[i].failed) this.workers[i] = this.#spawn(i);
      if (this.workers[i].activeCount < best.activeCount) best = this.workers[i];
    }
    return best;
  }

  #sendToEntry(entry, payload, transfer = [], opts = {}) {
    const id = nextMsgId++;
    const messagePayload = { ...payload, id };
    const finalTransfer = [...transfer];
    if (!entry.wasmSent) {
      if (this.wasmArtifact?.module) {
        messagePayload.wasmModule = this.wasmArtifact.module;
      } else if (this.wasmArtifact?.bytes) {
        const copy = this.wasmArtifact.bytes.slice(0);
        messagePayload.wasmBytes = copy;
        finalTransfer.push(copy);
      } else {
        messagePayload.wasmUrl = CORE_WASM_URL;
      }
    }
    return new Promise((resolve, reject) => {
      if (opts.signal?.aborted) {
        reject(new DOMException("Operation cancelled", "AbortError"));
        return;
      }
      const onAbort = () => {
        entry.inflight.delete(id);
        entry.activeCount = Math.max(0, entry.activeCount - 1);
        reject(new DOMException("Operation cancelled", "AbortError"));
      };
      opts.signal?.addEventListener("abort", onAbort, { once: true });
      entry.activeCount += 1;
      entry.inflight.set(id, {
        onProgress: opts.onProgress,
        resolve: (val) => {
          opts.signal?.removeEventListener("abort", onAbort);
          resolve(val);
        },
        reject: (err) => {
          opts.signal?.removeEventListener("abort", onAbort);
          reject(err);
        },
      });
      entry.worker.postMessage(messagePayload, finalTransfer);
    });
  }

  async call(payload, transfer = [], opts = {}) {
    try {
      const entry = this.pickWorker(opts.workerIndex ?? null);
      return await this.#sendToEntry(entry, payload, transfer, opts);
    } catch (err) {
      if (err?.isWorkerBootFailure && !this.useBlobFallback && !opts.signal?.aborted) {
        await this.#activateBlobFallback();
        const entry = this.pickWorker(opts.workerIndex ?? null);
        return this.#sendToEntry(entry, payload, transfer, opts);
      }
      throw err;
    }
  }

  terminateAll() {
    for (const entry of this.workers) {
      for (const [, job] of entry.inflight) {
        job.reject(new DOMException("Operation cancelled", "AbortError"));
      }
      entry.inflight.clear();
      entry.worker.terminate();
    }
    this.workers = [];
  }
}

export class PauseGate {
  constructor() {
    this.paused = false;
    this._waiters = [];
  }
  pause() {
    this.paused = true;
  }
  resume() {
    this.paused = false;
    while (this._waiters.length) this._waiters.shift()();
  }
  async waitIfPaused(signal) {
    if (signal?.aborted) throw new DOMException("Operation cancelled", "AbortError");
    if (!this.paused) return;
    await new Promise((resolve, reject) => {
      const onAbort = () => reject(new DOMException("Operation cancelled", "AbortError"));
      signal?.addEventListener("abort", onAbort, { once: true });
      this._waiters.push(() => {
        signal?.removeEventListener("abort", onAbort);
        resolve();
      });
    });
  }
}

export function deterministicGroups(dataShards, permille, groupCap) {
  const groups = [];
  let left = dataShards;
  while (left > 0) {
    let n = Math.min(left, groupCap);
    const calcParity = (d) =>
      permille === 0 || d === 0 ? 0 : Math.min(Math.max(d, 1), Math.max(1, Math.floor((d * permille + 999) / 1000)));
    let p = calcParity(n);
    while (n + p > 255) {
      n -= 1;
      p = calcParity(n);
    }
    groups.push([n, p]);
    left -= n;
  }
  return groups;
}

/**
 * Runs Stage 1 of V2 generation: streams file slices -> Worker -> OPFS/IDB encrypted stream.
 */
export async function prepareV2Transfer(pool, file, meta, opts = {}) {
  const streamKey = `enc-${meta.transferIdHex}`;
  const est = await pool.call({ type: "plan", meta: { ...meta, originalSize: file.size } }, [], {
    workerIndex: 0,
    signal: opts.signal,
  });
  const headroom = await checkStorageHeadroom(est.worstCaseStoredSize);
  opts.onEstimate?.(est, headroom);

  const stage1 = await pool.call(
    { type: "encode-stage1", meta, file, streamKey },
    [],
    {
      workerIndex: 0,
      signal: opts.signal,
      onProgress: (p) => opts.onProgress?.(p),
    },
  );
  const spec = stage1.spec;

  await saveTransferRecord({
    id: spec.transferIdHex,
    direction: "create",
    protoVersion: 2,
    name: spec.name,
    originalSize: spec.originalSize,
    storedSize: spec.storedSize,
    dataShards: spec.dataShards,
    totalShards: spec.totalShards,
    shardLen: spec.shardLen,
    groupCap: spec.groupCap,
    parityPermille: spec.parityPermille,
    compressed: spec.compressed,
    encrypted: spec.encrypted,
    fileBlake3: spec.fileBlake3Hex,
    qrVersion: spec.qrVersion,
    ecc: spec.ecc,
    spec,
    streamKey,
    status: "ready",
  });

  return { spec, estimate: est, headroom, streamKey };
}

/**
 * Computes ANY single QR code bitmap + payload on-demand for live preview
 * without holding 200,000 QR codes in memory!
 */
export async function renderSingleShardPreview(pool, spec, streamKey, targetIndex) {
  const plan = spec.plan;
  let cursor = 0;
  let dataCursorBytes = 0;
  const shardLen = spec.shardLen;
  for (let g = 0; g < plan.length; g += 1) {
    const [d, p] = plan[g];
    const gTotal = d + p;
    if (targetIndex < cursor + gTotal) {
      const reader = await openTempReader(streamKey);
      try {
        const sliceBytes = await reader.readSlice(dataCursorBytes, d * shardLen);
        const shards = await pool.call(
          {
            type: "rs-encode-group",
            spec,
            gdata: d,
            gparity: p,
            startIndex: cursor,
            dataBytes: sliceBytes.buffer,
            renderBitmaps: false,
          },
          [sliceBytes.buffer],
          { workerIndex: 0 },
        );
        const chosen = shards[targetIndex - cursor];
        const rendered = await pool.call(
          {
            type: "render-batch",
            format: "bitmap",
            items: [{ index: chosen.index, version: chosen.version, ecc: chosen.ecc, payload: chosen.payload }],
          },
          [chosen.payload],
          { workerIndex: 0 },
        );
        return {
          index: chosen.index,
          width: rendered[0].width,
          bitmap: new Uint8Array(rendered[0].bytes),
          svgText: bitmapToSvg(new Uint8Array(rendered[0].bytes), rendered[0].width, "#111815", "#ffffff", 4, 4),
        };
      } finally {
        await reader.close();
      }
    }
    cursor += gTotal;
    dataCursorBytes += d * shardLen;
  }
  throw new Error(`Shard index ${targetIndex} out of bounds`);
}

/**
 * Streams all QR codes from OPFS `enc-<id>` through RS groups + parallel Worker QR
 * renderers directly into a ZIP64 archive (FileSystemWritableFileStream or OPFS file).
 */
export async function exportV2Zip64(pool, spec, streamKey, opts = {}) {
  const format = opts.format === "png" ? "png" : "svg";
  const batchLimit = Math.max(1, pool.size * 2);
  const reader = await openTempReader(streamKey);
  const enc = new TextEncoder();

  // Pick streaming disk sink: showSaveFilePicker -> OPFS disk-backed File -> Blob fallback
  const stem = (spec.name || "qrdrop").replace(/\.[^.]+$/, "").replace(/[^A-Za-z0-9._-]/g, "_") || "qrdrop";
  const zipFilename = `${stem}-qrdrop-codes.zip`;

  let sink;
  let pickedDirect = false;
  if (opts.writableStream) {
    pickedDirect = true;
    sink = {
      async write(bytes) {
        await opts.writableStream.write(bytes);
      },
    };
  } else {
    const outWriter = await openTempWriter(`zip-${spec.transferIdHex}`);
    sink = outWriter;
  }

  const zipWriter = new Zip64StreamWriter(sink, { compressText: format === "svg" });
  const padDigits = Math.max(4, String(spec.totalShards).length);

  try {
    const manifest = {
      format: "qrdrop-archive",
      protocolVersion: 2,
      createdAt: new Date().toISOString(),
      transferId: spec.transferIdHex,
      fileName: spec.name,
      originalSize: spec.originalSize,
      storedSize: spec.storedSize,
      compressed: spec.compressed,
      encrypted: spec.encrypted,
      encryption: spec.encrypted
        ? {
            cipher: "XChaCha20-Poly1305",
            kdf: "Argon2id",
            memoryKiB: spec.kdfMKib,
            iterations: spec.kdfT,
            parallelism: spec.kdfP,
            saltHex: spec.saltHex,
          }
        : null,
      fileBlake3: spec.fileBlake3Hex,
      qrVersion: spec.qrVersion,
      ecc: spec.ecc,
      shardLen: spec.shardLen,
      groupCap: spec.groupCap,
      parityPermille: spec.parityPermille,
      dataShards: spec.dataShards,
      totalShards: spec.totalShards,
      imageFormat: format,
      imagePrefix: "qrdrop-",
    };
    await zipWriter.addFile("manifest.json", enc.encode(JSON.stringify(manifest, null, 2)), {
      compress: false,
    });

    const plan = spec.plan;
    let shardCursor = 0;
    let dataCursor = 0;
    let writtenCount = 0;
    const inflight = [];

    const dispatchRenderGroup = async (groupIdx) => {
      const [d, p] = plan[groupIdx];
      const slice = await reader.readSlice(dataCursor, d * spec.shardLen);
      const startIndex = shardCursor;
      shardCursor += d + p;
      dataCursor += d * spec.shardLen;

      const shards = await pool.call(
        {
          type: "rs-encode-group",
          spec,
          gdata: d,
          gparity: p,
          startIndex,
          dataBytes: slice.buffer,
          renderBitmaps: false,
        },
        [slice.buffer],
        { workerIndex: groupIdx % pool.size, signal: opts.signal },
      );

      // Render QR image bytes across worker pool in bounded sub-batches
      const renderPromise = pool.call(
        {
          type: "render-batch",
          format,
          fg: "#111815",
          bg: "#ffffff",
          items: shards.map((s) => ({
            index: s.index,
            version: s.version,
            ecc: s.ecc,
            payload: s.payload,
          })),
        },
        shards.map((s) => s.payload),
        { workerIndex: groupIdx % pool.size, signal: opts.signal },
      );
      return renderPromise;
    };

    for (let g = 0; g < plan.length; g += 1) {
      await opts.pauseGate?.waitIfPaused(opts.signal);
      if (opts.signal?.aborted) throw new DOMException("Operation cancelled", "AbortError");

      inflight.push(dispatchRenderGroup(g));
      if (inflight.length >= batchLimit || g === plan.length - 1) {
        while (inflight.length > (g === plan.length - 1 ? 0 : Math.max(1, pool.size))) {
          const batch = await inflight.shift();
          for (const item of batch) {
            const name = `qrdrop-${String(item.index + 1).padStart(padDigits, "0")}.${item.ext}`;
            await zipWriter.addFile(name, new Uint8Array(item.bytes));
            writtenCount += 1;
          }
          opts.onProgress?.({
            stage: "zip",
            generatedShards: writtenCount,
            totalShards: spec.totalShards,
            percent: Math.round((writtenCount / spec.totalShards) * 100),
          });
        }
      }
    }

    const summary = await zipWriter.finish();
    if (pickedDirect) {
      await opts.writableStream.close();
      return { file: null, filename: zipFilename, ...summary, streamedDirect: true };
    }
    await sink.close();
    const file = await sink.getFile(zipFilename, "application/zip");
    return { file, filename: zipFilename, ...summary, streamedDirect: false };
  } catch (err) {
    if (pickedDirect) await opts.writableStream.abort().catch(() => undefined);
    else await sink.abort?.().catch(() => undefined);
    throw err;
  } finally {
    await reader.close();
  }
}

/**
 * Streaming Receive Importer for ZIP/ZIP64 archives OR multi-image File lists.
 * Validates headers, deduplicates via compact bitset, stores batches in IndexedDB,
 * supports pause/resume/cancel, and computes coverage across RS groups.
 */
export async function importReceiveFiles(pool, files, opts = {}) {
  const signal = opts.signal;
  const pauseGate = opts.pauseGate;
  const state = opts.resumeState || {
    transferId: null,
    meta: null,
    bitset: null,
    received: 0,
    duplicates: 0,
    rejected: 0,
    foreign: 0,
    manifest: null,
    lastError: "",
  };

  let pendingIdb = [];
  const flushIdb = async () => {
    if (!pendingIdb.length || !state.meta) return;
    await saveChunksBatch(
      {
        ...state.meta,
        direction: "receive",
        receivedCount: state.received,
        status: state.received >= state.meta.dataShards ? "ready" : "in_progress",
      },
      pendingIdb,
    );
    pendingIdb = [];
  };

  const hasBit = (idx) => Boolean(state.bitset && (state.bitset[idx >> 3] & (1 << (idx & 7))));
  const setBit = (idx) => {
    if (!state.bitset) return;
    state.bitset[idx >> 3] |= 1 << (idx & 7);
  };

  const acceptDecoded = async (items) => {
    for (const item of items) {
      if (!item.ok) {
        state.rejected += 1;
        state.lastError = item.error || "Invalid QRDrop code";
        continue;
      }
      const info = item.info;
      if (state.transferId && info.transferId !== state.transferId) {
        state.foreign += 1;
        continue;
      }
      if (!state.transferId) {
        state.transferId = info.transferId;
        state.meta = info;
        state.bitset = new Uint8Array(Math.ceil(info.totalShards / 8));
        // If resuming existing transfer in IDB, hydrate existing indices cleanly
        const existingIndices = await loadChunkIndices(info.transferId);
        for (const existingIdx of existingIndices) {
          if (!hasBit(existingIdx)) {
            setBit(existingIdx);
            state.received += 1;
          }
        }
      } else if (
        state.meta.fileBlake3 !== info.fileBlake3 ||
        state.meta.dataShards !== info.dataShards ||
        state.meta.totalShards !== info.totalShards ||
        state.meta.shardLen !== info.shardLen ||
        state.meta.originalSize !== info.originalSize
      ) {
        state.rejected += 1;
        state.lastError = "Chunk metadata mismatch within transfer";
        continue;
      }
      if (hasBit(info.index)) {
        state.duplicates += 1;
        continue;
      }
      setBit(info.index);
      state.received += 1;
      pendingIdb.push({ index: info.index, payload: new Uint8Array(item.payload) });
      if (pendingIdb.length >= 64) {
        await flushIdb();
      }
    }
  };

  const imageQueue = [];
  for (const f of files) {
    if (/\.zip$/i.test(f.name) || f.type === "application/zip") {
      const zr = new ZipReader(f);
      const entries = await zr.open();
      const manifestEntry = entries.find((e) => e.name === "manifest.json" || e.name.endsWith("/manifest.json"));
      if (manifestEntry) {
        try {
          const mBytes = await zr.readEntry(manifestEntry);
          state.manifest = JSON.parse(new TextDecoder().decode(mBytes));
        } catch (err) {
          throw new Error(`Invalid manifest.json in ZIP: ${err.message}`);
        }
      }
      const qrEntries = entries.filter((e) => /\.(svg|png|jpe?g|webp)$/i.test(e.name));
      for (const entry of qrEntries) {
        imageQueue.push({ kind: "zip-entry", reader: zr, entry, name: entry.name });
      }
    } else {
      imageQueue.push({ kind: "file", file: f, name: f.name });
    }
  }

  const totalItems = imageQueue.length;
  let processed = 0;
  const maxConcurrent = Math.max(1, pool.size);
  const inflight = new Set();

  for (let i = 0; i < imageQueue.length; i += 1) {
    await pauseGate?.waitIfPaused(signal);
    if (signal?.aborted) throw new DOMException("Operation cancelled", "AbortError");

    const source = imageQueue[i];
    const runOne = (async () => {
      try {
        const bytes =
          source.kind === "zip-entry"
            ? await source.reader.readEntry(source.entry)
            : new Uint8Array(await source.file.arrayBuffer());
        const mime = source.kind === "file" ? source.file.type : "";
        const items = await pool.call(
          { type: "decode-image", name: source.name, bytes: bytes.buffer, mime },
          [bytes.buffer],
          { workerIndex: i % pool.size, signal },
        );
        await acceptDecoded(items);
      } catch (err) {
        if (err?.name === "AbortError") throw err;
        state.rejected += 1;
        state.lastError = err instanceof Error ? err.message : "Failed reading image";
      } finally {
        processed += 1;
        opts.onProgress?.({
          stage: "scan",
          processedImages: processed,
          totalImages: totalItems,
          received: state.received,
          dataShards: state.meta?.dataShards || state.manifest?.dataShards || 0,
          totalShards: state.meta?.totalShards || state.manifest?.totalShards || 0,
          duplicates: state.duplicates,
          rejected: state.rejected,
          percent: totalItems ? Math.round((processed / totalItems) * 100) : 0,
        });
      }
    })();

    inflight.add(runOne);
    runOne.finally(() => inflight.delete(runOne));
    if (inflight.size >= maxConcurrent) {
      await Promise.race(inflight);
    }
  }

  await Promise.all(inflight);
  await flushIdb();

  return {
    state,
    coverage: computeCoverage(state),
  };
}

export function computeCoverage(state) {
  const meta = state.meta;
  if (!meta) {
    return {
      ready: false,
      received: 0,
      dataShards: 0,
      totalShards: 0,
      missingCount: 0,
      missingSample: [],
      missingGroups: 0,
      percent: 0,
    };
  }
  const defaultCap = meta.protoVersion === 2 ? 64 : 32;
  const plan = deterministicGroups(meta.dataShards, meta.parityPermille || 0, meta.groupCap || defaultCap);
  let cursor = 0;
  let missingGroups = 0;
  let missingCount = 0;
  const missingSample = [];
  for (const [d, p] of plan) {
    let have = 0;
    const absent = [];
    for (let i = 0; i < d + p; i += 1) {
      const idx = cursor + i;
      if (state.bitset && (state.bitset[idx >> 3] & (1 << (idx & 7)))) {
        have += 1;
      } else {
        missingCount += 1;
        absent.push(idx);
      }
    }
    if (have < d) {
      missingGroups += 1;
      for (const a of absent) {
        if (missingSample.length < 32) missingSample.push(a);
      }
    }
    cursor += d + p;
  }
  return {
    ready: missingGroups === 0 && state.received >= meta.dataShards,
    received: state.received,
    dataShards: meta.dataShards,
    totalShards: meta.totalShards,
    missingCount,
    missingSample,
    missingGroups,
    percent: meta.dataShards
      ? Math.min(100, Math.round((Math.min(state.received, meta.dataShards) / meta.dataShards) * 100))
      : 0,
  };
}

export async function rebuildTransferStream(pool, meta, password, opts = {}) {
  if (!meta) throw new Error("No transfer metadata available");
  if ((meta.protoVersion || 1) === 1) {
    const res = await pool.call(
      { type: "assemble-v1", transferId: meta.transferId, password },
      [],
      { workerIndex: 0, signal: opts.signal },
    );
    if (res.status === "file") {
      const file = new File([new Uint8Array(res.bytes)], res.name, { type: "application/octet-stream" });
      return { status: "file", name: res.name, size: file.size, blake3: res.blake3, file };
    }
    return res;
  }

  const plan = deterministicGroups(meta.dataShards, meta.parityPermille || 0, meta.groupCap || 64);
  const outStreamKey = `out-${meta.transferId}`;
  return pool.call(
    {
      type: "assemble-v2-stream",
      transferId: meta.transferId,
      meta,
      password,
      plan,
      outStreamKey,
    },
    [],
    { workerIndex: 0, signal: opts.signal, onProgress: opts.onProgress },
  );
}
