/**
 * QRDrop persistent storage layer (IndexedDB v2 + OPFS streaming files).
 *
 * - Keeps a single cached IndexedDB connection across operations.
 * - Uses batched transactions so 100k+ shards persist quickly.
 * - Stores large temporary streams (encrypted/compressed intermediate bytes
 *   and reconstructed output files up to 500+ MiB) in OPFS (`SyncAccessHandle`
 *   in workers or `WritableStream` on main thread) with automatic IndexedDB
 *   chunked fallback when OPFS is unavailable.
 */

const DB_NAME = "qrdrop";
const DB_VERSION = 2;
const OPFS_DIR = "qrdrop-tmp";
const FALLBACK_CHUNK_BYTES = 1024 * 1024; // 1 MiB per IDB fallback chunk

let dbPromise = null;

function openDb() {
  if (!dbPromise) {
    dbPromise = new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains("transfers")) {
          db.createObjectStore("transfers", { keyPath: "id" });
        }
        if (!db.objectStoreNames.contains("chunks")) {
          const store = db.createObjectStore("chunks", { keyPath: ["transferId", "index"] });
          store.createIndex("byTransfer", "transferId");
        }
        if (!db.objectStoreNames.contains("blobs")) {
          const blobStore = db.createObjectStore("blobs", { keyPath: ["key", "part"] });
          blobStore.createIndex("byKey", "key");
        }
      };
      req.onsuccess = () => {
        const db = req.result;
        db.onversionchange = () => {
          db.close();
          dbPromise = null;
        };
        db.onclose = () => {
          dbPromise = null;
        };
        resolve(db);
      };
      req.onerror = () => {
        dbPromise = null;
        reject(req.error || new Error("IndexedDB open failed"));
      };
    });
  }
  return dbPromise;
}

function reqPromise(req) {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error("IndexedDB request failed"));
  });
}

function txDone(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(normalizeQuotaError(tx.error));
    tx.onabort = () => reject(normalizeQuotaError(tx.error));
  });
}

export function normalizeQuotaError(err) {
  if (!err) return new Error("Storage operation failed");
  if (err.name === "QuotaExceededError" || /quota/i.test(err.message || "")) {
    const wrapped = new Error(
      "Browser storage quota exceeded. Free disk space or clear old QRDrop transfers from history.",
    );
    wrapped.name = "QuotaExceededError";
    return wrapped;
  }
  return err instanceof Error ? err : new Error(String(err));
}

export async function estimateStorage() {
  try {
    if (typeof navigator !== "undefined" && navigator.storage?.estimate) {
      const est = await navigator.storage.estimate();
      const quota = est.quota ?? 0;
      const usage = est.usage ?? 0;
      return {
        supported: true,
        quota,
        usage,
        available: Math.max(0, quota - usage),
        opfsSupported: Boolean(navigator.storage?.getDirectory),
      };
    }
  } catch {
    // ignore
  }
  return {
    supported: false,
    quota: 0,
    usage: 0,
    available: 0,
    opfsSupported: typeof navigator !== "undefined" && Boolean(navigator.storage?.getDirectory),
  };
}

export async function checkStorageHeadroom(requiredBytes) {
  const est = await estimateStorage();
  if (!est.supported || !est.quota) return { ok: true, ...est, requiredBytes };
  const ok = est.available >= requiredBytes;
  return {
    ok,
    ...est,
    requiredBytes,
    message: ok
      ? ""
      : `Estimated need (${formatMb(requiredBytes)}) exceeds available browser storage (${formatMb(est.available)}).`,
  };
}

function formatMb(bytes) {
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export async function saveTransferRecord(record) {
  const db = await openDb();
  const tx = db.transaction("transfers", "readwrite");
  tx.objectStore("transfers").put({
    ...record,
    updatedAt: Date.now(),
  });
  await txDone(tx);
}

export async function getTransferRecord(transferId) {
  const db = await openDb();
  const tx = db.transaction("transfers", "readonly");
  const row = await reqPromise(tx.objectStore("transfers").get(transferId));
  await txDone(tx);
  return row || null;
}

export async function listTransfers() {
  const db = await openDb();
  const tx = db.transaction("transfers", "readonly");
  const rows = (await reqPromise(tx.objectStore("transfers").getAll())) || [];
  await txDone(tx);
  return rows.sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
}

export async function saveChunksBatch(meta, items) {
  if (!items.length) return;
  const db = await openDb();
  const tx = db.transaction(["transfers", "chunks"], "readwrite");
  const existingReq = tx.objectStore("transfers").get(meta.transferId);
  const existing = await reqPromise(existingReq);
  tx.objectStore("transfers").put({
    ...(existing || {}),
    id: meta.transferId,
    direction: meta.direction || existing?.direction || "receive",
    protoVersion: meta.protoVersion || existing?.protoVersion || 1,
    name: meta.name,
    originalSize: meta.originalSize,
    storedSize: meta.storedSize,
    totalShards: meta.totalShards,
    dataShards: meta.dataShards,
    shardLen: meta.shardLen,
    groupCap: meta.groupCap,
    parityPermille: meta.parityPermille,
    encrypted: Boolean(meta.encrypted),
    compressed: Boolean(meta.compressed),
    fileBlake3: meta.fileBlake3,
    qrVersion: meta.qrVersion,
    ecc: meta.ecc,
    status: meta.status || existing?.status || "in_progress",
    receivedCount: meta.receivedCount ?? existing?.receivedCount,
    updatedAt: Date.now(),
  });
  const chunkStore = tx.objectStore("chunks");
  for (const item of items) {
    const bytes =
      item.payload instanceof Uint8Array
        ? item.payload.buffer.slice(item.payload.byteOffset, item.payload.byteOffset + item.payload.byteLength)
        : item.payload;
    chunkStore.put({
      transferId: meta.transferId,
      index: item.index,
      payload: bytes,
    });
  }
  await txDone(tx);
}

export async function saveChunk(meta, index, payload) {
  return saveChunksBatch(meta, [{ index, payload }]);
}

export async function loadChunkIndices(transferId) {
  const db = await openDb();
  const tx = db.transaction("chunks", "readonly");
  const index = tx.objectStore("chunks").index("byTransfer");
  const keys = (await reqPromise(index.getAllKeys(transferId))) || [];
  await txDone(tx);
  return keys.map((k) => k[1]);
}

export async function loadChunksRange(transferId, startIndex, endIndexExclusive) {
  const db = await openDb();
  const tx = db.transaction("chunks", "readonly");
  const range = IDBKeyRange.bound([transferId, startIndex], [transferId, endIndexExclusive - 1]);
  const rows = (await reqPromise(tx.objectStore("chunks").getAll(range))) || [];
  await txDone(tx);
  return rows.map((r) => ({ index: r.index, payload: new Uint8Array(r.payload) }));
}

export async function loadChunks(transferId) {
  const db = await openDb();
  const tx = db.transaction("chunks", "readonly");
  const rows = (await reqPromise(tx.objectStore("chunks").index("byTransfer").getAll(transferId))) || [];
  await txDone(tx);
  return rows.map((row) => ({ index: row.index, payload: new Uint8Array(row.payload) }));
}

export async function deleteTransfer(transferId) {
  const db = await openDb();
  const tx = db.transaction(["transfers", "chunks"], "readwrite");
  tx.objectStore("transfers").delete(transferId);
  const range = IDBKeyRange.bound([transferId, 0], [transferId, 0xffffffff]);
  tx.objectStore("chunks").delete(range);
  await txDone(tx);
  await deleteTempStream(`enc-${transferId}`).catch(() => undefined);
  await deleteTempStream(`out-${transferId}`).catch(() => undefined);
}

export async function clearAllTransfers() {
  const db = await openDb();
  const tx = db.transaction(["transfers", "chunks", "blobs"], "readwrite");
  tx.objectStore("transfers").clear();
  tx.objectStore("chunks").clear();
  tx.objectStore("blobs").clear();
  await txDone(tx);
  try {
    if (typeof navigator !== "undefined" && navigator.storage?.getDirectory) {
      const root = await navigator.storage.getDirectory();
      await root.removeEntry(OPFS_DIR, { recursive: true }).catch(() => undefined);
    }
  } catch {
    // ignore
  }
}

// ── Streaming Temp Storage (OPFS primary, IndexedDB chunked fallback) ───────

function safeKey(key) {
  return String(key).replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 96) || "stream";
}

async function getOpfsDir() {
  if (typeof navigator === "undefined" || !navigator.storage?.getDirectory) {
    return null;
  }
  const root = await navigator.storage.getDirectory();
  return root.getDirectoryHandle(OPFS_DIR, { create: true });
}

export async function openTempWriter(rawKey) {
  const key = safeKey(rawKey);
  try {
    const dir = await getOpfsDir();
    if (dir) {
      const handle = await dir.getFileHandle(key, { create: true });
      // Inside DedicatedWorkerGlobalScope, createSyncAccessHandle is fast & synchronous
      if (typeof handle.createSyncAccessHandle === "function") {
        const access = await handle.createSyncAccessHandle();
        access.truncate(0);
        let offset = 0;
        return {
          backend: "opfs-sync",
          key,
          async write(bytes) {
            if (!bytes?.length) return;
            const written = access.write(bytes, { at: offset });
            offset += written;
          },
          async close() {
            access.flush();
            access.close();
            return offset;
          },
          async abort() {
            try {
              access.close();
            } catch {
              // ignore
            }
            await dir.removeEntry(key).catch(() => undefined);
          },
          async getFile() {
            return handle.getFile();
          },
        };
      }
      if (typeof handle.createWritable === "function") {
        const writable = await handle.createWritable();
        let offset = 0;
        return {
          backend: "opfs-writable",
          key,
          async write(bytes) {
            if (!bytes?.length) return;
            await writable.write(bytes);
            offset += bytes.length;
          },
          async close() {
            await writable.close();
            return offset;
          },
          async abort() {
            await writable.abort().catch(() => undefined);
            await dir.removeEntry(key).catch(() => undefined);
          },
          async getFile() {
            return handle.getFile();
          },
        };
      }
    }
  } catch (err) {
    // Fall through to IDB fallback if OPFS not supported/restricted
    if (err?.name === "QuotaExceededError") throw normalizeQuotaError(err);
  }

  // IndexedDB chunked blob fallback
  await deleteIdbBlob(key);
  let partIdx = 0;
  let totalBytes = 0;
  let pending = new Uint8Array(0);

  async function flushPart(bytes) {
    const db = await openDb();
    const tx = db.transaction("blobs", "readwrite");
    const ab = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
    tx.objectStore("blobs").put({ key, part: partIdx, data: ab });
    partIdx += 1;
    await txDone(tx);
  }

  return {
    backend: "idb",
    key,
    async write(bytes) {
      if (!bytes?.length) return;
      totalBytes += bytes.length;
      const merged = new Uint8Array(pending.length + bytes.length);
      merged.set(pending, 0);
      merged.set(bytes, pending.length);
      let at = 0;
      while (merged.length - at >= FALLBACK_CHUNK_BYTES) {
        await flushPart(merged.subarray(at, at + FALLBACK_CHUNK_BYTES));
        at += FALLBACK_CHUNK_BYTES;
      }
      pending = merged.slice(at);
    },
    async close() {
      if (pending.length) {
        await flushPart(pending);
        pending = new Uint8Array(0);
      }
      return totalBytes;
    },
    async abort() {
      pending = new Uint8Array(0);
      await deleteIdbBlob(key).catch(() => undefined);
    },
    async getFile(name = "download.bin", type = "application/octet-stream") {
      const parts = await readIdbBlobParts(key);
      return new File(parts, name, { type });
    },
  };
}

export async function openTempReader(rawKey) {
  const key = safeKey(rawKey);
  try {
    const dir = await getOpfsDir();
    if (dir) {
      const handle = await dir.getFileHandle(key, { create: false });
      if (typeof handle.createSyncAccessHandle === "function") {
        const access = await handle.createSyncAccessHandle();
        const size = access.getSize();
        return {
          backend: "opfs-sync",
          size,
          async readSlice(offset, length) {
            const len = Math.max(0, Math.min(length, size - offset));
            const buf = new Uint8Array(len);
            if (len > 0) access.read(buf, { at: offset });
            return buf;
          },
          async getFile() {
            return handle.getFile();
          },
          async close() {
            access.close();
          },
        };
      }
      const file = await handle.getFile();
      return {
        backend: "opfs-file",
        size: file.size,
        async readSlice(offset, length) {
          const end = Math.min(file.size, offset + length);
          return new Uint8Array(await file.slice(offset, end).arrayBuffer());
        },
        async getFile() {
          return file;
        },
        async close() {},
      };
    }
  } catch {
    // Fallback to IDB blob chunks
  }

  const db = await openDb();
  const tx = db.transaction("blobs", "readonly");
  const range = IDBKeyRange.bound([key, 0], [key, 0xffffffff]);
  const keys = (await reqPromise(tx.objectStore("blobs").getAllKeys(range))) || [];
  await txDone(tx);
  const parts = await readIdbBlobParts(key);
  const blob = new Blob(parts);
  return {
    backend: "idb",
    size: blob.size,
    partCount: keys.length,
    async readSlice(offset, length) {
      const end = Math.min(blob.size, offset + length);
      return new Uint8Array(await blob.slice(offset, end).arrayBuffer());
    },
    async getFile(name = "download.bin", type = "application/octet-stream") {
      return new File([blob], name, { type });
    },
    async close() {},
  };
}

export async function deleteTempStream(rawKey) {
  const key = safeKey(rawKey);
  try {
    const dir = await getOpfsDir();
    if (dir) {
      await dir.removeEntry(key).catch(() => undefined);
    }
  } catch {
    // ignore
  }
  await deleteIdbBlob(key).catch(() => undefined);
}

async function readIdbBlobParts(key) {
  const db = await openDb();
  const tx = db.transaction("blobs", "readonly");
  const range = IDBKeyRange.bound([key, 0], [key, 0xffffffff]);
  const rows = (await reqPromise(tx.objectStore("blobs").getAll(range))) || [];
  await txDone(tx);
  return rows.map((r) => new Uint8Array(r.data));
}

async function deleteIdbBlob(key) {
  const db = await openDb();
  const tx = db.transaction("blobs", "readwrite");
  const range = IDBKeyRange.bound([key, 0], [key, 0xffffffff]);
  tx.objectStore("blobs").delete(range);
  await txDone(tx);
}
