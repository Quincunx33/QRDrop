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

// ── Streaming Image Steganography (QST1 Single PNG & QST2 Multi-PNG ZIP64) ──

const stegoEnc = new TextEncoder();

function stegoRandomBytes(len) {
  const out = new Uint8Array(len);
  crypto.getRandomValues(out);
  return out;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex) {
  const clean = String(hex || "").trim();
  if (!clean || clean.length % 2 !== 0) return new Uint8Array(0);
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Computes deterministic single-PNG (QST1) vs multi-PNG ZIP64 (QST2) plan.
 */
export function computeStegoPlan(coverInfo, secretFile, opts = {}) {
  if (!coverInfo) return null;
  const coverFit = opts.coverFit === "exact" ? "exact" : "auto";
  const bpc = Number(opts.bpc || 0); // 0 = auto, 1, 2
  const compress = opts.compress || "auto";
  const encrypted = Boolean(opts.password);
  const secretName = secretFile?.name || "secret.bin";
  const secretSize = secretFile?.size || 0;
  const nameBytesLen = Math.min(255, stegoEnc.encode(secretName).length);
  const delta = nameBytesLen + (encrypted ? 16 : 0);

  const baseCap1 = Math.max(0, (coverInfo.zeroOverheadCap1 ?? coverInfo.cap1 ?? 0) - delta);
  const baseCap2 = Math.max(0, (coverInfo.zeroOverheadCap2 ?? coverInfo.cap2 ?? 0) - delta);
  const maxSingleCap1 = Math.max(0, (coverInfo.singleMaxZeroCap1 ?? baseCap1) - delta);
  const maxSingleCap2 = Math.max(0, (coverInfo.singleMaxZeroCap2 ?? baseCap2) - delta);

  const partBaseCap1 = Math.max(0, (coverInfo.baseZeroPartCap1 ?? 0) - delta);
  const partBaseCap2 = Math.max(0, (coverInfo.baseZeroPartCap2 ?? 0) - delta);
  const partMultiCap1 = Math.max(0, (coverInfo.multiZeroPartCap1 ?? partBaseCap1) - delta);
  const partMultiCap2 = Math.max(0, (coverInfo.multiZeroPartCap2 ?? partBaseCap2) - delta);

  const baseSingleLimit = bpc === 1 ? baseCap1 : baseCap2;
  const autoSingleLimit = coverFit === "exact" ? baseSingleLimit : bpc === 1 ? maxSingleCap1 : maxSingleCap2;

  if (!secretFile || secretSize === 0 || secretSize <= autoSingleLimit) {
    let targetWidth = coverInfo.width;
    let targetHeight = coverInfo.height;
    let scaledUp = false;

    if (secretSize > baseSingleLimit && coverFit === "auto") {
      // Scale cover proportionally just enough to fit the file in 1 single PNG (up to 16 MP)
      const effectiveBpc = bpc === 1 ? 1 : 2;
      const needEnvBytes = 102 + nameBytesLen + (encrypted ? 16 : 0) + secretSize + 32;
      const reqPixels = Math.ceil((needEnvBytes * 8) / (3 * effectiveBpc)) + 43 + 16;
      const origArea = Math.max(1, (coverInfo.origWidth || coverInfo.width) * (coverInfo.origHeight || coverInfo.height));
      const scale = Math.sqrt(reqPixels / origArea);
      targetWidth = Math.min(
        coverInfo.maxSingleWidth || coverInfo.width,
        Math.max(coverInfo.width, Math.ceil((coverInfo.origWidth || coverInfo.width) * scale)),
      );
      targetHeight = Math.min(
        coverInfo.maxSingleHeight || coverInfo.height,
        Math.max(coverInfo.height, Math.ceil((coverInfo.origHeight || coverInfo.height) * scale)),
      );
      // Verify rounding margin cleanly reaches capacity
      while (
        Math.floor(((targetWidth * targetHeight - 43) * 3 * effectiveBpc) / 8) < needEnvBytes &&
        (targetWidth < (coverInfo.maxSingleWidth || targetWidth) ||
          targetHeight < (coverInfo.maxSingleHeight || targetHeight))
      ) {
        if (targetWidth < (coverInfo.maxSingleWidth || targetWidth)) targetWidth += 16;
        if (targetHeight < (coverInfo.maxSingleHeight || targetHeight)) targetHeight += 16;
        targetWidth = Math.min(targetWidth, coverInfo.maxSingleWidth || targetWidth);
        targetHeight = Math.min(targetHeight, coverInfo.maxSingleHeight || targetHeight);
      }
      scaledUp = targetWidth !== coverInfo.origWidth || targetHeight !== coverInfo.origHeight;
    }

    const chosenBpc = bpc === 1 ? 1 : bpc === 2 ? 2 : 0;
    return {
      mode: "single",
      format: "QST1",
      coverFit,
      compress,
      bpc,
      chosenBpc,
      targetWidth,
      targetHeight,
      scaled: scaledUp || targetWidth !== coverInfo.origWidth || targetHeight !== coverInfo.origHeight,
      baseCap1,
      baseCap2,
      maxSingleCap1,
      maxSingleCap2,
      totalParts: 1,
      partPlainBudget: secretSize,
      blockedReason: "",
    };
  }

  // Multi-part QST2 pack (streaming lossless PNGs in ZIP64)
  const targetWidth = coverFit === "auto" ? coverInfo.multiWidth || coverInfo.width : coverInfo.width;
  const targetHeight = coverFit === "auto" ? coverInfo.multiHeight || coverInfo.height : coverInfo.height;
  const chosenBpc = bpc === 1 ? 1 : 2;
  const rawPartCap =
    coverFit === "auto"
      ? chosenBpc === 1
        ? partMultiCap1
        : partMultiCap2
      : chosenBpc === 1
        ? partBaseCap1
        : partBaseCap2;
  const partPlainBudget = Math.max(0, rawPartCap - 32);
  if (partPlainBudget < 64) {
    return {
      mode: "pack",
      format: "QST2",
      coverFit,
      compress,
      bpc,
      chosenBpc,
      targetWidth,
      targetHeight,
      scaled: targetWidth !== coverInfo.origWidth || targetHeight !== coverInfo.origHeight,
      baseCap1,
      baseCap2,
      maxSingleCap1,
      maxSingleCap2,
      totalParts: 0,
      partPlainBudget: 0,
      blockedReason:
        "Cover dimensions at 'Keep exact pixels' are too small for multi-part headers. Select 'Auto-fit cover' instead.",
    };
  }
  const totalParts = Math.ceil(secretSize / partPlainBudget);
  const blockedReason =
    coverFit === "exact" && totalParts > 2500
      ? `At exact ${targetWidth}×${targetHeight} dimensions this file needs ${totalParts.toLocaleString()} PNGs. Switch to 'Auto-fit cover' for fast multi-PNG packs.`
      : "";

  return {
    mode: "pack",
    format: "QST2",
    coverFit,
    compress,
    bpc,
    chosenBpc,
    targetWidth,
    targetHeight,
    scaled: targetWidth !== coverInfo.origWidth || targetHeight !== coverInfo.origHeight,
    baseCap1,
    baseCap2,
    maxSingleCap1,
    maxSingleCap2,
    totalParts,
    partPlainBudget,
    blockedReason,
  };
}

/**
 * Hides any-size secret file inside any-size cover image:
 * - Single lossless RGB24 PNG (`QST1`) when it fits inside <= 16 MP cover (scaled if needed in Auto-fit).
 * - Streaming multi-PNG ZIP64 pack (`QST2`) when secret file exceeds single-PNG capacity.
 */
export async function exportStegoPackage(pool, coverFile, secretFile, opts = {}, callbacks = {}) {
  const { password = "", compress = "auto", bpc = 0, coverFit = "auto", coverInfo } = opts;
  const { signal, pauseGate, onProgress } = callbacks;
  if (!coverFile || !secretFile || !coverInfo) {
    throw new Error("Cover image and non-empty secret file are required.");
  }
  if (secretFile.size === 0) {
    throw new Error("Secret file cannot be empty.");
  }

  const plan = computeStegoPlan(coverInfo, secretFile, { password, bpc, compress, coverFit });
  if (!plan) throw new Error("Unable to plan stego package");
  if (plan.blockedReason) throw new Error(plan.blockedReason);

  const secretName = secretFile.name || "secret.bin";
  const stem =
    (coverFile.name || "cover").replace(/\.[^.]+$/, "").replace(/[^A-Za-z0-9._-]/g, "_") || "cover";

  if (plan.mode === "single") {
    onProgress?.({
      stage: "single",
      partsDone: 0,
      totalParts: 1,
      percent: 15,
      detail: `Embedding ${secretName} into ${plan.targetWidth}×${plan.targetHeight} lossless PNG…`,
    });
    const res = await pool.call(
      {
        type: "stego-embed",
        coverFile,
        coverMime: coverFile.type || "image/png",
        coverName: coverFile.name || "",
        secretFile,
        targetWidth: plan.targetWidth,
        targetHeight: plan.targetHeight,
        meta: {
          name: secretName,
          password,
          compress,
          bpc: plan.chosenBpc,
          saltHex: password ? bytesToHex(stegoRandomBytes(16)) : "",
          nonceHex: bytesToHex(stegoRandomBytes(24)),
        },
      },
      [],
      { workerIndex: 0, signal },
    );
    const pngBlob = new Blob([res.pngBytes], { type: "image/png" });
    onProgress?.({ stage: "done", partsDone: 1, totalParts: 1, percent: 100 });
    return {
      kind: "single",
      format: "QST1",
      blob: pngBlob,
      fileName: `${stem}-hidden.png`,
      info: res.info,
      totalParts: 1,
    };
  }

  // Multi-part QST2 streaming ZIP64 pack
  const transferIdHex = bytesToHex(stegoRandomBytes(16));
  const encrypted = Boolean(password);
  const saltBytes = encrypted ? stegoRandomBytes(16) : new Uint8Array(0);
  const saltHex = encrypted ? bytesToHex(saltBytes) : "";

  onProgress?.({
    stage: "prepare",
    partsDone: 0,
    totalParts: plan.totalParts,
    percent: 5,
    detail: encrypted
      ? "Hashing secret file & deriving Argon2id key in Rust WASM…"
      : "Computing full-file BLAKE3 digest in Rust WASM…",
  });

  const prep = await pool.call(
    {
      type: "stego-prepare-pack",
      coverFile,
      coverMime: coverFile.type || "image/png",
      coverName: coverFile.name || "",
      secretFile,
      password,
      saltBytes: saltBytes.buffer,
      targetWidth: plan.targetWidth,
      targetHeight: plan.targetHeight,
    },
    encrypted ? [saltBytes.buffer] : [],
    {
      workerIndex: 0,
      signal,
      onProgress: (p) => {
        onProgress?.({
          stage: "hash",
          partsDone: 0,
          totalParts: plan.totalParts,
          percent: Math.min(20, Math.round((p.percent || 0) * 0.2)),
          detail: "Hashing secret file (BLAKE3)…",
        });
      },
    },
  );

  const sink = await openTempWriter(`stego-zip-${transferIdHex}`);
  const zipWriter = new Zip64StreamWriter(sink, { compressText: false });
  const padDigits = Math.max(4, String(plan.totalParts).length);
  const zipName = `${stem}-stego-pack.zip`;
  let lastInfo = null;

  try {
    const manifest = {
      format: "qrdrop-stego-pack",
      protocolVersion: "QST2",
      transferId: transferIdHex,
      fileName: secretName,
      originalSize: secretFile.size,
      totalParts: plan.totalParts,
      partPlainBudget: plan.partPlainBudget,
      bpc: plan.chosenBpc,
      compressed: compress !== "off",
      encrypted,
      fileBlake3: prep.fileBlake3Hex,
      width: prep.width,
      height: prep.height,
    };
    await zipWriter.addFile("stego-manifest.json", stegoEnc.encode(JSON.stringify(manifest, null, 2)), {
      compress: false,
    });

    for (let i = 0; i < plan.totalParts; i += 1) {
      await pauseGate?.waitIfPaused(signal);
      if (signal?.aborted) throw new DOMException("Operation cancelled", "AbortError");

      const start = i * plan.partPlainBudget;
      const end = Math.min(secretFile.size, start + plan.partPlainBudget);
      const partMeta = {
        transferIdHex,
        partIndex: i,
        totalParts: plan.totalParts,
        name: secretName,
        originalSize: secretFile.size,
        fileBlake3Hex: prep.fileBlake3Hex,
        compress,
        bpc: plan.chosenBpc,
        encrypted,
        saltHex,
        nonceHex: bytesToHex(stegoRandomBytes(24)),
      };

      const res = await pool.call(
        {
          type: "stego-embed-pack-part",
          secretFile,
          start,
          end,
          meta: partMeta,
          keyHandle: prep.keyHandle || 0,
        },
        [],
        { workerIndex: 0, signal },
      );
      lastInfo = res.info;
      const partName = `stego-part-${String(i + 1).padStart(padDigits, "0")}.png`;
      await zipWriter.addFile(partName, new Uint8Array(res.pngBytes), { compress: false });

      const pct = 20 + Math.round(((i + 1) / plan.totalParts) * 80);
      onProgress?.({
        stage: "pack",
        partsDone: i + 1,
        totalParts: plan.totalParts,
        percent: pct,
        detail: `Encoded & archived part ${i + 1} / ${plan.totalParts} PNGs…`,
      });
    }

    await zipWriter.finish();
    await sink.close();
    const outFile = await sink.getFile(zipName, "application/zip");
    return {
      kind: "pack",
      format: "QST2",
      blob: outFile,
      fileName: zipName,
      totalParts: plan.totalParts,
      bpc: plan.chosenBpc,
      width: prep.width,
      height: prep.height,
      compressed: Boolean(lastInfo?.compressed),
      encrypted,
      fileBlake3Hex: prep.fileBlake3Hex,
      originalSize: secretFile.size,
      name: secretName,
    };
  } catch (err) {
    await sink.abort?.().catch(() => undefined);
    throw err;
  } finally {
    await pool
      .call({ type: "stego-free-pack", keyHandle: prep.keyHandle || 0 }, [], { workerIndex: 0 })
      .catch(() => undefined);
  }
}

/**
 * Inspects a single stego PNG (`QST1` or `QST2`), a `.zip`/`.zip64` stego pack,
 * OR multiple selected `.png` parts (merging optionally into an existing QST2 inspection).
 */
export async function inspectStegoSources(pool, files, opts = {}) {
  const list = Array.from(files || []).filter(Boolean);
  if (!list.length) throw new Error("No stego image or ZIP selected.");
  const { signal, onProgress, resumeInspect } = opts;

  const isZipFile = async (f) => {
    if (/\.zip$/i.test(f.name || "") || f.type === "application/zip") return true;
    if (f.size >= 4) {
      const head = new Uint8Array(await f.slice(0, 4).arrayBuffer());
      if (head[0] === 0x50 && head[1] === 0x4b && (head[2] === 0x03 || head[2] === 0x05)) return true;
    }
    return false;
  };
  if (list.length === 1 && !(await isZipFile(list[0])) && !resumeInspect) {
    const f = list[0];
    const info = await pool.call(
      {
        type: "stego-inspect",
        imageFile: f,
        imageMime: f.type || "image/png",
        imageName: f.name || "",
      },
      [],
      { workerIndex: 0, signal },
    );
    if (info.format !== "QST2") {
      return {
        kind: "single",
        format: "QST1",
        info,
        sourceFile: f,
        ready: true,
        foundParts: 1,
        totalParts: 1,
        missingIndices: [],
      };
    }
    const partsByIndex = new Map([[info.partIndex, { sourceKind: "file", file: f, info }]]);
    const missingIndices = [];
    for (let i = 0; i < info.totalParts; i += 1) {
      if (!partsByIndex.has(i)) missingIndices.push(i);
    }
    return {
      kind: "pack",
      format: "QST2",
      info,
      partsByIndex,
      foundParts: partsByIndex.size,
      totalParts: info.totalParts,
      missingIndices,
      ready: missingIndices.length === 0,
      rejected: 0,
      duplicates: 0,
      previewBlob: f,
    };
  }

  // Queue entries from ZIP archives and/or individual image files
  const candidates = [];
  for (const f of list) {
    if (await isZipFile(f)) {
      const zr = new ZipReader(f, { maxEntryBytes: 256 * 1024 * 1024 });
      const entries = await zr.open();
      for (const entry of entries) {
        if (entry.name.startsWith("__MACOSX/") || entry.name.endsWith("/")) continue;
        if (/\.png$/i.test(entry.name)) {
          candidates.push({ sourceKind: "zip-entry", reader: zr, entry, name: entry.name });
        }
      }
    } else {
      candidates.push({ sourceKind: "file", file: f, name: f.name || "stego.png" });
    }
  }
  if (!candidates.length) {
    throw new Error("No PNG stego images found in the selected input.");
  }

  const partsByIndex = resumeInspect?.kind === "pack" ? new Map(resumeInspect.partsByIndex) : new Map();
  let anchorInfo = resumeInspect?.kind === "pack" ? resumeInspect.info : null;
  let duplicates = resumeInspect?.duplicates || 0;
  let rejected = resumeInspect?.rejected || 0;
  let lastError = "";
  let previewBlob = resumeInspect?.previewBlob || null;
  let firstSingle = null;

  for (let i = 0; i < candidates.length; i += 1) {
    if (signal?.aborted) throw new DOMException("Operation cancelled", "AbortError");
    const item = candidates[i];
    try {
      let info;
      if (item.sourceKind === "zip-entry") {
        const bytes = await item.reader.readEntry(item.entry);
        if (!previewBlob && i === 0) previewBlob = new Blob([bytes], { type: "image/png" });
        info = await pool.call(
          { type: "stego-inspect", imageBytes: bytes.buffer, imageMime: "image/png", imageName: item.name },
          [bytes.buffer],
          { workerIndex: 0, signal },
        );
      } else {
        if (!previewBlob) previewBlob = item.file;
        info = await pool.call(
          { type: "stego-inspect", imageFile: item.file, imageMime: item.file.type || "image/png", imageName: item.name },
          [],
          { workerIndex: 0, signal },
        );
      }

      if (info.format !== "QST2") {
        if (candidates.length === 1 && !anchorInfo) {
          firstSingle = {
            kind: "single",
            format: "QST1",
            info,
            sourceFile: item.sourceKind === "file" ? item.file : null,
            sourceReader: item.sourceKind === "zip-entry" ? item.reader : null,
            sourceEntry: item.sourceKind === "zip-entry" ? item.entry : null,
            ready: true,
            foundParts: 1,
            totalParts: 1,
            missingIndices: [],
            previewBlob,
          };
          break;
        }
        rejected += 1;
        continue;
      }

      if (!anchorInfo) {
        anchorInfo = info;
      } else if (
        info.transferId !== anchorInfo.transferId ||
        info.totalParts !== anchorInfo.totalParts ||
        info.originalSize !== anchorInfo.originalSize ||
        info.fileBlake3Hex !== anchorInfo.fileBlake3Hex
      ) {
        rejected += 1;
        lastError = "Mixed stego pack parts from different transfers.";
        continue;
      }

      if (partsByIndex.has(info.partIndex)) {
        duplicates += 1;
      } else {
        partsByIndex.set(info.partIndex, { ...item, info });
      }
    } catch (err) {
      if (err?.name === "AbortError") throw err;
      rejected += 1;
      lastError = err instanceof Error ? err.message : "Invalid stego PNG";
    } finally {
      onProgress?.({
        stage: "inspect",
        done: i + 1,
        total: candidates.length,
        percent: Math.round(((i + 1) / candidates.length) * 100),
      });
    }
  }

  if (firstSingle) return firstSingle;
  if (!anchorInfo || partsByIndex.size === 0) {
    throw new Error(lastError || "No valid QRDrop QST1 or QST2 stego PNGs found.");
  }

  const missingIndices = [];
  for (let idx = 0; idx < anchorInfo.totalParts; idx += 1) {
    if (!partsByIndex.has(idx)) missingIndices.push(idx);
  }
  return {
    kind: "pack",
    format: "QST2",
    info: anchorInfo,
    partsByIndex,
    foundParts: partsByIndex.size,
    totalParts: anchorInfo.totalParts,
    missingIndices,
    ready: missingIndices.length === 0,
    duplicates,
    rejected,
    previewBlob,
  };
}

/**
 * Extracts & verifies either a single `QST1` PNG or a complete multi-part `QST2` pack.
 */
export async function extractStegoSources(pool, inspected, password = "", opts = {}) {
  const { signal, onProgress } = opts;
  if (!inspected) throw new Error("Inspect a stego PNG or pack first.");

  if (inspected.kind === "single") {
    let payload;
    let transfer = [];
    if (inspected.sourceFile) {
      payload = {
        type: "stego-extract",
        imageFile: inspected.sourceFile,
        imageMime: inspected.sourceFile.type || "image/png",
        imageName: inspected.sourceFile.name || "",
        password: password || "",
      };
    } else if (inspected.sourceReader && inspected.sourceEntry) {
      const raw = await inspected.sourceReader.readEntry(inspected.sourceEntry);
      payload = {
        type: "stego-extract",
        imageBytes: raw.buffer,
        imageMime: "image/png",
        imageName: inspected.sourceEntry.name || "",
        password: password || "",
      };
      transfer = [raw.buffer];
    } else {
      throw new Error("Missing single stego source");
    }
    const res = await pool.call(payload, transfer, { workerIndex: 0, signal });
    const bytes = new Uint8Array(res.bytes);
    return {
      name: res.meta.name,
      originalSize: res.meta.originalSize,
      blake3: res.meta.blake3,
      file: new File([bytes], res.meta.name, { type: "application/octet-stream" }),
    };
  }

  if (!inspected.ready || inspected.missingIndices.length > 0) {
    throw new Error(
      `Missing ${inspected.missingIndices.length} stego part(s) (e.g. #${inspected.missingIndices
        .slice(0, 8)
        .map((n) => n + 1)
        .join(", ")}). Add all parts before extracting.`,
    );
  }

  const info = inspected.info;
  if (info.encrypted && !password) {
    throw new Error("Passphrase required to decrypt this QST2 stego pack.");
  }

  let keyHandle = 0;
  if (info.encrypted) {
    onProgress?.({
      stage: "kdf",
      partsDone: 0,
      totalParts: info.totalParts,
      percent: 5,
      detail: "Deriving Argon2id master key…",
    });
    const saltBytes = hexToBytes(info.saltHex);
    const derived = await pool.call(
      {
        type: "stego-derive-key",
        password,
        saltBytes: saltBytes.buffer,
        kdfMKib: info.kdfMKib || 0,
        kdfT: info.kdfT || 0,
        kdfP: info.kdfP || 0,
      },
      [saltBytes.buffer],
      { workerIndex: 0, signal },
    );
    keyHandle = derived.keyHandle;
  }

  const hashInit = await pool.call({ type: "stego-blake3-new" }, [], { workerIndex: 0, signal });
  const hashHandle = hashInit.hashHandle;
  const writer = await openTempWriter(`stego-out-${info.transferId}`);

  try {
    for (let i = 0; i < info.totalParts; i += 1) {
      if (signal?.aborted) throw new DOMException("Operation cancelled", "AbortError");
      const part = inspected.partsByIndex.get(i);
      if (!part) throw new Error(`Missing stego part #${i + 1}`);

      let extracted;
      if (part.sourceKind === "zip-entry") {
        const raw = await part.reader.readEntry(part.entry);
        extracted = await pool.call(
          {
            type: "stego-extract-pack-part",
            imageBytes: raw.buffer,
            imageMime: "image/png",
            imageName: part.name,
            keyHandle,
            password: password || "",
          },
          [raw.buffer],
          { workerIndex: 0, signal },
        );
      } else {
        extracted = await pool.call(
          {
            type: "stego-extract-pack-part",
            imageFile: part.file,
            imageMime: part.file.type || "image/png",
            imageName: part.name,
            keyHandle,
            password: password || "",
          },
          [],
          { workerIndex: 0, signal },
        );
      }

      if (
        extracted.meta.transferId !== info.transferId ||
        extracted.meta.partIndex !== i ||
        extracted.meta.fileBlake3 !== info.fileBlake3Hex
      ) {
        throw new Error(`Part #${i + 1} header mismatch during extraction.`);
      }

      const plainBytes = new Uint8Array(extracted.bytes);
      const hashCopy = plainBytes.slice();
      await pool.call(
        { type: "stego-blake3-feed", hashHandle, bytes: hashCopy.buffer },
        [hashCopy.buffer],
        { workerIndex: 0, signal },
      );
      await writer.write(plainBytes);

      onProgress?.({
        stage: "extract",
        partsDone: i + 1,
        totalParts: info.totalParts,
        percent: 10 + Math.round(((i + 1) / info.totalParts) * 85),
        detail: `Verified & extracted part ${i + 1} / ${info.totalParts}…`,
      });
    }

    const fin = await pool.call({ type: "stego-blake3-finish", hashHandle }, [], { workerIndex: 0, signal });
    if (fin.hex !== info.fileBlake3Hex) {
      throw new Error("Reassembled file failed full-file BLAKE3 verification.");
    }
    await writer.close();
    const outFile = await writer.getFile(info.name, "application/octet-stream");
    if (outFile.size !== info.originalSize) {
      throw new Error(`Reassembled size (${outFile.size}) does not match expected (${info.originalSize}).`);
    }
    onProgress?.({ stage: "done", partsDone: info.totalParts, totalParts: info.totalParts, percent: 100 });
    return {
      name: info.name,
      originalSize: info.originalSize,
      blake3: fin.hex,
      file: outFile,
    };
  } catch (err) {
    await writer.abort?.().catch(() => undefined);
    throw err;
  } finally {
    if (keyHandle) {
      await pool.call({ type: "stego-free-pack", keyHandle }, [], { workerIndex: 0 }).catch(() => undefined);
    }
  }
}

