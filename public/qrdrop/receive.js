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
    tried: -1,
  };
}

export function ingest(state, items) {
  for (const item of items) {
    if (!item.ok) {
      state.rejected += 1;
      state.lastError = item.error || "rejected code";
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
      state.phase = "scanning";
    } else if (!sameTransfer(state.meta, info)) {
      state.rejected += 1;
      state.lastError = "chunk metadata does not match this transfer";
      continue;
    }
    if (state.shards.has(info.index)) {
      state.duplicates += 1;
      continue;
    }
    state.shards.set(info.index, item.payload);
  }
  return state;
}

function sameTransfer(a, b) {
  return (
    a.fileBlake3 === b.fileBlake3 &&
    a.dataShards === b.dataShards &&
    a.totalShards === b.totalShards &&
    a.shardLen === b.shardLen &&
    a.originalSize === b.originalSize &&
    a.name === b.name
  );
}

export function coverage(state) {
  const meta = state.meta;
  if (!meta) {
    return {
      received: 0,
      total: 0,
      missing: [],
      duplicates: state.duplicates,
      percent: 0,
      ready: false,
    };
  }
  const missing = [];
  for (let i = 0; i < meta.totalShards; i += 1) {
    if (!state.shards.has(i)) missing.push(i);
  }
  const received = state.shards.size;
  const percent = meta.dataShards
    ? Math.min(100, Math.floor((Math.min(received, meta.dataShards) / meta.dataShards) * 100))
    : 0;
  return {
    received,
    total: meta.totalShards,
    missing,
    duplicates: state.duplicates,
    percent,
    ready: received >= meta.dataShards,
  };
}
