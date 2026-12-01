export function createReceiveState() {
  return {
    phase: "idle",
    transferId: null,
    meta: null,
    shards: new Map(),
    duplicates: 0,
    rejected: 0,
    foreign: 0,
    lastError: "",
    result: null,
    integrity: "pending",
  };
}

function sameMeta(a, b) {
  return (
    a.transferId === b.transferId &&
    a.dataShards === b.dataShards &&
    a.totalShards === b.totalShards &&
    a.shardLen === b.shardLen &&
    a.originalSize === b.originalSize &&
    a.storedSize === b.storedSize &&
    a.fileBlake3 === b.fileBlake3 &&
    a.name === b.name &&
    a.groupCap === b.groupCap &&
    a.parityPermille === b.parityPermille &&
    a.compressed === b.compressed &&
    a.encrypted === b.encrypted
  );
}

export function ingest(state, info, payload) {
  if (!info || info.ok === false) {
    state.rejected += 1;
    state.lastError = (info && info.error) || "Rejected a code that is not a valid QRDrop chunk.";
    return { stored: false };
  }
  if (state.transferId && info.transferId !== state.transferId) {
    state.foreign += 1;
    return { stored: false };
  }
  if (!state.transferId) {
    state.transferId = info.transferId;
    state.meta = info;
    if (state.phase === "idle") state.phase = "scanning";
  } else if (!sameMeta(state.meta, info)) {
    state.rejected += 1;
    state.lastError = "This code belongs to a different packaging of the same transfer.";
    return { stored: false };
  }
  if (state.shards.has(info.index)) {
    state.duplicates += 1;
    return { stored: false, duplicate: true };
  }
  state.shards.set(info.index, payload);
  return { stored: true };
}

export function progressOf(state) {
  const meta = state.meta;
  if (!meta) {
    return {
      received: 0,
      total: 0,
      missing: [],
      dataMissing: [],
      duplicates: state.duplicates,
      percent: 0,
      ready: false,
    };
  }
  const total = meta.totalShards;
  const missing = [];
  for (let i = 0; i < total; i += 1) {
    if (!state.shards.has(i)) missing.push(i);
  }
  const received = total - missing.length;
  const need = meta.dataShards || 0;
  const percent = need === 0 ? 0 : Math.min(100, Math.floor((Math.min(received, need) / need) * 100));
  const ready = received >= need && need > 0;
  return {
    received,
    total,
    missing,
    duplicates: state.duplicates,
    percent,
    ready,
  };
}

export function payloadsInOrder(state) {
  return [...state.shards.keys()]
    .sort((a, b) => a - b)
    .map((k) => state.shards.get(k));
}
