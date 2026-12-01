import { computeCoverage } from "./pipeline.js";

export function createReceiveState() {
  return {
    phase: "idle",
    transferId: null,
    meta: null,
    shards: new Map(),
    bitset: null,
    received: 0,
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
      state.bitset = new Uint8Array(Math.ceil(info.totalShards / 8));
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
    if (state.bitset) state.bitset[info.index >> 3] |= 1 << (info.index & 7);
    state.received = state.shards.size;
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
    (a.protoVersion || 1) === (b.protoVersion || 1) &&
    a.name === b.name
  );
}

export function coverage(state) {
  const cov = computeCoverage(state);
  return {
    ...cov,
    total: cov.totalShards,
    duplicates: state.duplicates,
  };
}
