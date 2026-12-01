let corePromise = null;

function wrap(instance) {
  const exp = instance.exports;
  const memory = () => exp.memory;
  function alloc(bytes) {
    const len = bytes?.length ?? 0;
    const ptr = exp.qrd_alloc(len);
    if (len) new Uint8Array(memory().buffer, ptr, len).set(bytes);
    return ptr;
  }
  function take(ret) {
    const big = typeof ret === "bigint" ? ret : BigInt(ret);
    const len = Number(big >> 32n);
    const ptr = Number(big & 0xffffffffn);
    const out = new Uint8Array(memory().buffer, ptr, len).slice();
    exp.qrd_free(ptr, len);
    return out;
  }
  function textError(buf) {
    return new TextDecoder().decode(buf.subarray(1));
  }
  return {
    headerLen() {
      return exp.qrd_header_len();
    },
    capacity(version, ecc) {
      return exp.qrd_capacity(version, ecc);
    },
    selfTest() {
      return exp.qrd_selftest() === 1;
    },
    packageFile(meta, file) {
      const metaBytes = new TextEncoder().encode(JSON.stringify(meta));
      const metaPtr = alloc(metaBytes);
      const filePtr = alloc(file);
      try {
        const buf = take(exp.qrd_package(metaPtr, metaBytes.length, filePtr, file.length));
        if (buf[0] !== 1) throw new Error(textError(buf));
        return parsePackage(buf);
      } finally {
        exp.qrd_free(metaPtr, metaBytes.length);
        exp.qrd_free(filePtr, file.length);
      }
    },
    inspect(payload) {
      const ptr = alloc(payload);
      try {
        const buf = take(exp.qrd_inspect(ptr, payload.length));
        if (buf[0] !== 1) return { ok: false, error: textError(buf) };
        return { ok: true, info: JSON.parse(new TextDecoder().decode(buf.subarray(1))) };
      } finally {
        exp.qrd_free(ptr, payload.length);
      }
    },
    assemble(password, payloads) {
      const container = buildAssemble(password, payloads);
      const ptr = alloc(container);
      try {
        return parseAssemble(take(exp.qrd_assemble(ptr, container.length)));
      } finally {
        exp.qrd_free(ptr, container.length);
      }
    },
    decodeGray(gray, width, height) {
      const ptr = alloc(gray);
      try {
        const buf = take(exp.qrd_decode_gray(ptr, gray.length, width, height));
        if (buf[0] !== 1) throw new Error(textError(buf));
        const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
        let o = 1;
        const count = view.getUint16(o, true);
        o += 2;
        const found = [];
        for (let i = 0; i < count; i += 1) {
          const n = view.getUint32(o, true);
          o += 4;
          found.push(buf.slice(o, o + n));
          o += n;
        }
        return found;
      } finally {
        exp.qrd_free(ptr, gray.length);
      }
    },
  };
}

export function initFromBytes(bytes) {
  if (!corePromise) {
    corePromise = WebAssembly.instantiate(bytes).then(({ instance }) => wrap(instance));
  }
  return corePromise;
}

export function loadCore() {
  if (!corePromise) {
    corePromise = fetch("/core/qrdrop.wasm")
      .then((res) => {
        if (!res.ok) throw new Error("QR engine failed to download");
        return res.arrayBuffer();
      })
      .then((buf) => WebAssembly.instantiate(buf))
      .then(({ instance }) => wrap(instance))
      .catch((err) => {
        corePromise = null;
        throw err;
      });
  }
  return corePromise;
}

export function parsePackage(buf) {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let o = 1;
  const jsonLen = view.getUint32(o, true);
  o += 4;
  const meta = JSON.parse(new TextDecoder().decode(buf.subarray(o, o + jsonLen)));
  o += jsonLen;
  const count = view.getUint32(o, true);
  o += 4;
  const chunks = [];
  for (let i = 0; i < count; i += 1) {
    const index = view.getUint16(o, true);
    o += 2;
    const flags = buf[o];
    o += 1;
    const version = buf[o];
    o += 1;
    const ecc = buf[o];
    o += 1;
    const width = view.getUint16(o, true);
    o += 2;
    const payloadLen = view.getUint32(o, true);
    o += 4;
    const payload = buf.slice(o, o + payloadLen);
    o += payloadLen;
    const bitmapLen = view.getUint32(o, true);
    o += 4;
    const bitmap = buf.slice(o, o + bitmapLen);
    o += bitmapLen;
    chunks.push({ index, flags, version, ecc, width, payload, bitmap });
  }
  return { meta, chunks };
}

export function buildAssemble(password, payloads) {
  const pass = new TextEncoder().encode(password || "");
  let size = 4 + pass.length + 4;
  for (const payload of payloads) size += 4 + payload.length;
  const out = new Uint8Array(size);
  const view = new DataView(out.buffer);
  let o = 0;
  view.setUint32(o, pass.length, true);
  o += 4;
  out.set(pass, o);
  o += pass.length;
  view.setUint32(o, payloads.length, true);
  o += 4;
  for (const payload of payloads) {
    view.setUint32(o, payload.length, true);
    o += 4;
    out.set(payload, o);
    o += payload.length;
  }
  return out;
}

export function parseAssemble(buf) {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const status = buf[0];
  if (status === 1) {
    let o = 1;
    const nameLen = view.getUint16(o, true);
    o += 2;
    const name = new TextDecoder().decode(buf.subarray(o, o + nameLen));
    o += nameLen;
    const fileLen = view.getUint32(o, true);
    o += 4;
    const bytes = buf.slice(o, o + fileLen);
    o += fileLen;
    const blake3 = buf.slice(o, o + 32);
    return { status: "file", name, bytes, blake3 };
  }
  if (status === 2) {
    let o = 1;
    const count = view.getUint16(o, true);
    o += 2;
    const missing = [];
    for (let i = 0; i < count; i += 1) {
      missing.push(view.getUint16(o, true));
      o += 2;
    }
    return { status: "need", missing };
  }
  return { status: "fail", code: status, message: new TextDecoder().decode(buf.subarray(1)) };
}

export function randomHex(size) {
  const bytes = new Uint8Array(size);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function unpackModules(bitmap, width) {
  const rows = [];
  let i = 0;
  for (let y = 0; y < width; y += 1) {
    const row = new Uint8Array(width);
    for (let x = 0; x < width; x += 1) {
      row[x] = (bitmap[i >> 3] >> (7 - (i & 7))) & 1;
      i += 1;
    }
    rows.push(row);
  }
  return rows;
}
