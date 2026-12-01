let loading;

export function loadCore() {
  if (!loading) {
    loading = (async () => {
      const res = await fetch("/core/qrdrop.wasm");
      if (!res.ok) throw new Error("The QR engine did not load. Reload once while online so it can be cached.");
      const { instance } = await WebAssembly.instantiate(await res.arrayBuffer(), {});
      const exp = instance.exports;
      if (typeof exp.qrd_package !== "function" || !exp.memory) {
        throw new Error("QR engine exports are missing.");
      }
      return exp;
    })();
  }
  return loading;
}

function readRet(exp, ret) {
  const ptr = Number(BigInt(ret) & 0xffffffffn);
  const len = Number((BigInt(ret) >> 32n) & 0xffffffffn);
  const out = new Uint8Array(exp.memory.buffer, ptr, len).slice();
  exp.qrd_free(ptr, len);
  return out;
}

function allocCopy(exp, bytes) {
  const ptr = exp.qrd_alloc(bytes.length);
  if (bytes.length) new Uint8Array(exp.memory.buffer, ptr, bytes.length).set(bytes);
  return ptr;
}

function u32(view, offset) {
  return view.getUint32(offset, true);
}
function u16(view, offset) {
  return view.getUint16(offset, true);
}

export async function headerLen() {
  const exp = await loadCore();
  return exp.qrd_header_len();
}

export async function capacity(version, ecc) {
  const exp = await loadCore();
  const idx = { L: 0, M: 1, Q: 2, H: 3 }[ecc] ?? 1;
  return exp.qrd_capacity(version, idx);
}

export async function selfTest() {
  const exp = await loadCore();
  return exp.qrd_selftest() === 1;
}

export function randomHex(n) {
  const bytes = crypto.getRandomValues(new Uint8Array(n));
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

export async function packageFile(meta, fileBytes) {
  const exp = await loadCore();
  const metaBytes = new TextEncoder().encode(JSON.stringify(meta));
  const mp = allocCopy(exp, metaBytes);
  const fp = allocCopy(exp, fileBytes);
  let blob;
  try {
    blob = readRet(exp, exp.qrd_package(mp, metaBytes.length, fp, fileBytes.length));
  } finally {
    exp.qrd_free(mp, metaBytes.length);
    exp.qrd_free(fp, fileBytes.length);
  }
  if (blob[0] !== 1) {
    throw new Error(new TextDecoder().decode(blob.subarray(1)) || "package failed");
  }
  const view = new DataView(blob.buffer, blob.byteOffset, blob.byteLength);
  let o = 1;
  const jsonLen = u32(view, o);
  o += 4;
  const metaOut = JSON.parse(new TextDecoder().decode(blob.subarray(o, o + jsonLen)));
  o += jsonLen;
  const count = u32(view, o);
  o += 4;
  const chunks = [];
  for (let i = 0; i < count; i += 1) {
    const index = u16(view, o);
    o += 2;
    const flags = blob[o];
    o += 1;
    const version = blob[o];
    o += 1;
    const ecc = blob[o];
    o += 1;
    const width = u16(view, o);
    o += 2;
    const payloadLen = u32(view, o);
    o += 4;
    const payload = blob.subarray(o, o + payloadLen).slice();
    o += payloadLen;
    const bitmapLen = u32(view, o);
    o += 4;
    const bitmap = blob.subarray(o, o + bitmapLen).slice();
    o += bitmapLen;
    chunks.push({ index, flags, version, ecc, width, payload, bitmap });
  }
  return { meta: metaOut, chunks };
}

export async function inspect(payload) {
  const exp = await loadCore();
  const ptr = allocCopy(exp, payload);
  let blob;
  try {
    blob = readRet(exp, exp.qrd_inspect(ptr, payload.length));
  } finally {
    exp.qrd_free(ptr, payload.length);
  }
  if (blob[0] !== 1) {
    return { ok: false, error: new TextDecoder().decode(blob.subarray(1)) || "rejected" };
  }
  const info = JSON.parse(new TextDecoder().decode(blob.subarray(1)));
  info.ok = true;
  return info;
}

export async function decodeGray(gray, width, height) {
  const exp = await loadCore();
  const ptr = allocCopy(exp, gray);
  let blob;
  try {
    blob = readRet(exp, exp.qrd_decode_gray(ptr, gray.length, width, height));
  } finally {
    exp.qrd_free(ptr, gray.length);
  }
  if (blob[0] !== 1) {
    throw new Error(new TextDecoder().decode(blob.subarray(1)) || "decode failed");
  }
  const view = new DataView(blob.buffer, blob.byteOffset, blob.byteLength);
  const count = u16(view, 1);
  let o = 3;
  const payloads = [];
  for (let i = 0; i < count; i += 1) {
    const n = u32(view, o);
    o += 4;
    payloads.push(blob.subarray(o, o + n).slice());
    o += n;
  }
  return payloads;
}

export async function assemble(password, payloads) {
  const exp = await loadCore();
  const pass = new TextEncoder().encode(password || "");
  let size = 4 + pass.length + 4;
  for (const p of payloads) size += 4 + p.length;
  const buf = new Uint8Array(size);
  const view = new DataView(buf.buffer);
  view.setUint32(0, pass.length, true);
  buf.set(pass, 4);
  let o = 4 + pass.length;
  view.setUint32(o, payloads.length, true);
  o += 4;
  for (const p of payloads) {
    view.setUint32(o, p.length, true);
    o += 4;
    buf.set(p, o);
    o += p.length;
  }
  const ptr = allocCopy(exp, buf);
  let blob;
  try {
    blob = readRet(exp, exp.qrd_assemble(ptr, buf.length));
  } finally {
    exp.qrd_free(ptr, buf.length);
  }
  const code = blob[0];
  if (code === 1) {
    const v = new DataView(blob.buffer, blob.byteOffset, blob.byteLength);
    const nameLen = v.getUint16(1, true);
    let at = 3;
    const name = new TextDecoder().decode(blob.subarray(at, at + nameLen));
    at += nameLen;
    const fileLen = v.getUint32(at, true);
    at += 4;
    const bytes = blob.subarray(at, at + fileLen).slice();
    at += fileLen;
    const blake3 = blob.subarray(at, at + 32).slice();
    return { status: "file", name, bytes, blake3 };
  }
  if (code === 2) {
    const v = new DataView(blob.buffer, blob.byteOffset, blob.byteLength);
    const n = v.getUint16(1, true);
    const missing = [];
    for (let i = 0; i < n; i += 1) missing.push(v.getUint16(3 + i * 2, true));
    return { status: "need-more", missing };
  }
  const message = new TextDecoder().decode(blob.subarray(1));
  if (code === 3) return { status: "integrity", message };
  if (code === 4) return { status: "decrypt", message };
  return { status: "error", message: message || "assemble failed" };
}
