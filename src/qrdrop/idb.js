const DB = "qrdrop";
const VERSION = 1;

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains("transfers")) db.createObjectStore("transfers", { keyPath: "id" });
      if (!db.objectStoreNames.contains("chunks")) db.createObjectStore("chunks", { keyPath: ["transferId", "index"] });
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

export async function saveChunk(transfer, info, payload) {
  const db = await openDb();
  const tx = db.transaction(["transfers", "chunks"], "readwrite");
  tx.objectStore("transfers").put({
    id: transfer.id,
    name: info.name,
    originalSize: info.originalSize,
    totalShards: info.totalShards,
    dataShards: info.dataShards,
    encrypted: info.encrypted,
    compressed: info.compressed,
    fileBlake3: info.fileBlake3,
    updatedAt: Date.now(),
  });
  tx.objectStore("chunks").put({
    transferId: info.transferId,
    index: info.index,
    payload,
  });
  await txDone(tx);
  db.close();
}

export async function loadTransfer(id) {
  const db = await openDb();
  const tx = db.transaction(["transfers", "chunks"], "readonly");
  const meta = await reqToPromise(tx.objectStore("transfers").get(id));
  const all = await reqToPromise(tx.objectStore("chunks").getAll());
  await txDone(tx);
  db.close();
  const chunks = all.filter((row) => row.transferId === id);
  return { meta, chunks };
}

export async function listTransfers() {
  const db = await openDb();
  const tx = db.transaction("transfers", "readonly");
  const rows = await reqToPromise(tx.objectStore("transfers").getAll());
  await txDone(tx);
  db.close();
  return rows.sort((a, b) => b.updatedAt - a.updatedAt);
}

export async function deleteTransfer(id) {
  const db = await openDb();
  const tx = db.transaction(["transfers", "chunks"], "readwrite");
  tx.objectStore("transfers").delete(id);
  const chunks = await reqToPromise(tx.objectStore("chunks").getAll());
  for (const row of chunks) {
    if (row.transferId === id) tx.objectStore("chunks").delete([id, row.index]);
  }
  await txDone(tx);
  db.close();
}

function reqToPromise(req) {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
