function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open("qrdrop", 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains("transfers")) db.createObjectStore("transfers", { keyPath: "id" });
      if (!db.objectStoreNames.contains("chunks")) {
        const store = db.createObjectStore("chunks", { keyPath: ["transferId", "index"] });
        store.createIndex("byTransfer", "transferId");
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

function txDone(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error);
  });
}

export async function saveChunk(meta, index, payload) {
  const db = await openDb();
  const bytes = payload.buffer.slice(payload.byteOffset, payload.byteOffset + payload.byteLength);
  const tx = db.transaction(["transfers", "chunks"], "readwrite");
  tx.objectStore("transfers").put({
    id: meta.transferId,
    name: meta.name,
    fileSize: meta.originalSize,
    total: meta.totalShards,
    dataShards: meta.dataShards,
    encrypted: meta.encrypted,
    blake3: meta.fileBlake3,
    updatedAt: Date.now(),
  });
  tx.objectStore("chunks").put({ transferId: meta.transferId, index, payload: bytes });
  await txDone(tx);
  db.close();
}

export async function listTransfers() {
  const db = await openDb();
  const tx = db.transaction("transfers", "readonly");
  const rows = await new Promise((resolve, reject) => {
    const req = tx.objectStore("transfers").getAll();
    req.onsuccess = () => resolve(req.result || []);
    req.onerror = () => reject(req.error);
  });
  db.close();
  return rows.sort((a, b) => b.updatedAt - a.updatedAt);
}

export async function loadChunks(transferId) {
  const db = await openDb();
  const tx = db.transaction("chunks", "readonly");
  const rows = await new Promise((resolve, reject) => {
    const req = tx.objectStore("chunks").index("byTransfer").getAll(transferId);
    req.onsuccess = () => resolve(req.result || []);
    req.onerror = () => reject(req.error);
  });
  db.close();
  return rows.map((row) => ({ index: row.index, payload: new Uint8Array(row.payload) }));
}

export async function deleteTransfer(transferId) {
  const db = await openDb();
  const tx = db.transaction(["transfers", "chunks"], "readwrite");
  tx.objectStore("transfers").delete(transferId);
  const index = tx.objectStore("chunks").index("byTransfer");
  const keys = await new Promise((resolve, reject) => {
    const req = index.getAllKeys(transferId);
    req.onsuccess = () => resolve(req.result || []);
    req.onerror = () => reject(req.error);
  });
  for (const key of keys) tx.objectStore("chunks").delete(key);
  await txDone(tx);
  db.close();
}
