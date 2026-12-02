/**
 * QRDrop WASM Core Client (V1 + V2 Streaming API).
 *
 * Uses reusable WASM scratch allocations where appropriate and enforces
 * clean deallocation in finally blocks so WASM linear memory stays bounded.
 */

let corePromise = null;

function wrap(instance) {
  const exp = instance.exports;
  const memory = () => exp.memory;
  const enc = new TextEncoder();
  const dec = new TextDecoder();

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
    return dec.decode(buf.subarray(1));
  }

  return {
    memoryBytes() {
      return memory().buffer.byteLength;
    },
    headerLen() {
      return exp.qrd_header_len();
    },
    headerLenV2(name) {
      const nb = enc.encode(name || "");
      const ptr = alloc(nb);
      try {
        return exp.qrd_v2_header_len(ptr, nb.length);
      } finally {
        exp.qrd_free(ptr, nb.length);
      }
    },
    capacity(version, ecc) {
      return exp.qrd_capacity(version, ecc);
    },
    selfTest() {
      return exp.qrd_selftest() === 1;
    },
    planEstimate(meta) {
      const metaBytes = enc.encode(JSON.stringify(meta));
      const ptr = alloc(metaBytes);
      try {
        const buf = take(exp.qrd_v2_plan_estimate(ptr, metaBytes.length));
        if (buf[0] !== 1) throw new Error(textError(buf));
        return JSON.parse(dec.decode(buf.subarray(1)));
      } finally {
        exp.qrd_free(ptr, metaBytes.length);
      }
    },
    packageFile(meta, file) {
      const metaBytes = enc.encode(JSON.stringify(meta));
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
    encNew(meta, originalSize) {
      const metaBytes = enc.encode(JSON.stringify(meta));
      const ptr = alloc(metaBytes);
      const lo = originalSize >>> 0;
      const hi = Math.floor(originalSize / 4294967296) >>> 0;
      try {
        const buf = take(exp.qrd_v2_enc_new(ptr, metaBytes.length, lo, hi));
        if (buf[0] !== 1) throw new Error(textError(buf));
        return new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getUint32(1, true);
      } finally {
        exp.qrd_free(ptr, metaBytes.length);
      }
    },
    encFeed(handle, slice) {
      const ptr = alloc(slice);
      try {
        const buf = take(exp.qrd_v2_enc_feed(handle, ptr, slice.length));
        if (buf[0] !== 1) throw new Error(textError(buf));
        return buf.slice(1);
      } finally {
        exp.qrd_free(ptr, slice.length);
      }
    },
    encFinish(handle) {
      const buf = take(exp.qrd_v2_enc_finish(handle));
      if (buf[0] !== 1) throw new Error(textError(buf));
      const v = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
      const jsonLen = v.getUint32(1, true);
      const spec = JSON.parse(dec.decode(buf.subarray(5, 5 + jsonLen)));
      const tailLen = v.getUint32(5 + jsonLen, true);
      const tail = buf.slice(9 + jsonLen, 9 + jsonLen + tailLen);
      return { spec, tail };
    },
    encFree(handle) {
      exp.qrd_v2_enc_free(handle);
    },
    rsEncodeGroup(spec, gdata, gparity, startIndex, dataBytes, renderBitmaps = true) {
      const specBytes = enc.encode(JSON.stringify(spec));
      const sPtr = alloc(specBytes);
      const dPtr = alloc(dataBytes);
      try {
        const buf = take(
          exp.qrd_v2_rs_encode_group(
            sPtr,
            specBytes.length,
            gdata,
            gparity,
            startIndex,
            dPtr,
            dataBytes.length,
            renderBitmaps ? 1 : 0,
          ),
        );
        if (buf[0] !== 1) throw new Error(textError(buf));
        return parseGroupShards(buf);
      } finally {
        exp.qrd_free(sPtr, specBytes.length);
        exp.qrd_free(dPtr, dataBytes.length);
      }
    },
    renderQrBatch(items) {
      let totalSize = 4;
      for (const item of items) totalSize += 6 + item.payload.length;
      const inBuf = new Uint8Array(totalSize);
      const iv = new DataView(inBuf.buffer);
      iv.setUint32(0, items.length, true);
      let o = 4;
      for (const item of items) {
        inBuf[o] = item.version;
        inBuf[o + 1] = item.ecc;
        iv.setUint32(o + 2, item.payload.length, true);
        inBuf.set(item.payload, o + 6);
        o += 6 + item.payload.length;
      }
      const ptr = alloc(inBuf);
      try {
        const out = take(exp.qrd_v2_render_qr_batch(ptr, inBuf.length));
        if (out[0] !== 1) throw new Error(textError(out));
        const ov = new DataView(out.buffer, out.byteOffset, out.byteLength);
        const count = ov.getUint32(1, true);
        let at = 5;
        const rendered = [];
        for (let i = 0; i < count; i += 1) {
          const width = ov.getUint16(at, true);
          const blen = ov.getUint32(at + 2, true);
          at += 6;
          const bitmap = out.slice(at, at + blen);
          at += blen;
          rendered.push({ width, bitmap });
        }
        return rendered;
      } finally {
        exp.qrd_free(ptr, inBuf.length);
      }
    },
    rsReconstructGroup(gdata, gparity, shardLen, slots) {
      let totalSize = 0;
      for (const s of slots) totalSize += s ? 5 + s.length : 1;
      const inBuf = new Uint8Array(totalSize);
      const iv = new DataView(inBuf.buffer);
      let o = 0;
      for (const s of slots) {
        if (!s) {
          inBuf[o] = 0;
          o += 1;
        } else {
          inBuf[o] = 1;
          iv.setUint32(o + 1, s.length, true);
          inBuf.set(s, o + 5);
          o += 5 + s.length;
        }
      }
      const ptr = alloc(inBuf);
      try {
        const out = take(exp.qrd_v2_rs_reconstruct_group(gdata, gparity, shardLen, ptr, inBuf.length));
        if (out[0] !== 1) throw new Error(textError(out));
        return out.slice(1);
      } finally {
        exp.qrd_free(ptr, inBuf.length);
      }
    },
    decNew(samplePayload, password) {
      const sPtr = alloc(samplePayload);
      const pBytes = enc.encode(password || "");
      const pPtr = alloc(pBytes);
      try {
        const buf = take(exp.qrd_v2_dec_new(sPtr, samplePayload.length, pPtr, pBytes.length));
        if (buf[0] !== 1) throw new Error(textError(buf));
        return new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getUint32(1, true);
      } finally {
        exp.qrd_free(sPtr, samplePayload.length);
        exp.qrd_free(pPtr, pBytes.length);
      }
    },
    decFeed(handle, data) {
      const ptr = alloc(data);
      try {
        const buf = take(exp.qrd_v2_dec_feed(handle, ptr, data.length));
        if (buf[0] !== 1) throw new Error(textError(buf));
        return buf.slice(1);
      } finally {
        exp.qrd_free(ptr, data.length);
      }
    },
    decFinish(handle) {
      const buf = take(exp.qrd_v2_dec_finish(handle));
      if (buf[0] !== 1) throw new Error(textError(buf));
      return buf.slice(1, 33);
    },
    decFree(handle) {
      exp.qrd_v2_dec_free(handle);
    },
    inspect(payload) {
      const ptr = alloc(payload);
      try {
        const buf = take(exp.qrd_inspect(ptr, payload.length));
        if (buf[0] !== 1) return { ok: false, error: textError(buf) };
        return { ok: true, info: JSON.parse(dec.decode(buf.subarray(1))) };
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
    stegoCapacity(width, height, bpc, nameLen = 32, encrypted = false) {
      return exp.qrd_stego_capacity(width, height, bpc, nameLen, encrypted ? 1 : 0);
    },
    stegoEmbed(width, height, meta, rgba, fileBytes) {
      const metaBytes = enc.encode(JSON.stringify(meta));
      const metaPtr = alloc(metaBytes);
      const rgbaPtr = alloc(rgba);
      const filePtr = alloc(fileBytes);
      try {
        const buf = take(
          exp.qrd_stego_embed(
            width,
            height,
            metaPtr,
            metaBytes.length,
            rgbaPtr,
            rgba.length,
            filePtr,
            fileBytes.length,
          ),
        );
        if (buf[0] !== 1) throw new Error(textError(buf));
        const info = JSON.parse(dec.decode(buf.subarray(1)));
        const outRgba = new Uint8Array(memory().buffer, rgbaPtr, rgba.length).slice();
        return { info, rgba: outRgba };
      } finally {
        exp.qrd_free(metaPtr, metaBytes.length);
        exp.qrd_free(rgbaPtr, rgba.length);
        exp.qrd_free(filePtr, fileBytes.length);
      }
    },
    stegoInspect(width, height, rgba) {
      const rgbaPtr = alloc(rgba);
      try {
        const buf = take(exp.qrd_stego_inspect(width, height, rgbaPtr, rgba.length));
        if (buf[0] !== 1) throw new Error(textError(buf));
        return JSON.parse(dec.decode(buf.subarray(1)));
      } finally {
        exp.qrd_free(rgbaPtr, rgba.length);
      }
    },
    stegoExtract(width, height, rgba, password = "") {
      const rgbaPtr = alloc(rgba);
      const passBytes = enc.encode(password || "");
      const passPtr = alloc(passBytes);
      try {
        const buf = take(
          exp.qrd_stego_extract(width, height, rgbaPtr, rgba.length, passPtr, passBytes.length),
        );
        if (buf[0] !== 1) throw new Error(textError(buf));
        const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
        let o = 1;
        const jsonLen = view.getUint32(o, true);
        o += 4;
        const meta = JSON.parse(dec.decode(buf.subarray(o, o + jsonLen)));
        o += jsonLen;
        const fileLen = view.getUint32(o, true);
        o += 4;
        const bytes = buf.slice(o, o + fileLen);
        return { meta, bytes };
      } finally {
        exp.qrd_free(rgbaPtr, rgba.length);
        exp.qrd_free(passPtr, passBytes.length);
      }
    },
    stegoPartCapacity(width, height, bpc, nameLen = 32, encrypted = false) {
      return exp.qrd_stego_part_capacity(width, height, bpc, nameLen, encrypted ? 1 : 0);
    },
    stegoDeriveKey(password, saltBytes, mKib = 0, tCost = 0, pCost = 0) {
      const pBytes = enc.encode(password || "");
      const pPtr = alloc(pBytes);
      const sPtr = alloc(saltBytes);
      try {
        const buf = take(
          exp.qrd_stego_derive_key(pPtr, pBytes.length, sPtr, saltBytes.length, mKib, tCost, pCost),
        );
        if (buf[0] !== 1) throw new Error(textError(buf));
        return new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getUint32(1, true);
      } finally {
        exp.qrd_free(pPtr, pBytes.length);
        exp.qrd_free(sPtr, saltBytes.length);
      }
    },
    stegoKeyFree(handle) {
      if (handle) exp.qrd_stego_key_free(handle);
    },
    stegoPartEmbed(width, height, meta, rgba, sliceBytes, keyHandle = 0) {
      const metaBytes = enc.encode(JSON.stringify(meta));
      const metaPtr = alloc(metaBytes);
      const rgbaPtr = alloc(rgba);
      const slicePtr = alloc(sliceBytes);
      try {
        const buf = take(
          exp.qrd_stego_part_embed(
            width,
            height,
            metaPtr,
            metaBytes.length,
            rgbaPtr,
            rgba.length,
            slicePtr,
            sliceBytes.length,
            keyHandle || 0,
          ),
        );
        if (buf[0] !== 1) throw new Error(textError(buf));
        const info = JSON.parse(dec.decode(buf.subarray(1)));
        const outRgba = new Uint8Array(memory().buffer, rgbaPtr, rgba.length).slice();
        return { info, rgba: outRgba };
      } finally {
        exp.qrd_free(metaPtr, metaBytes.length);
        exp.qrd_free(rgbaPtr, rgba.length);
        exp.qrd_free(slicePtr, sliceBytes.length);
      }
    },
    stegoPartExtract(width, height, rgba, keyHandle = 0, password = "") {
      const rgbaPtr = alloc(rgba);
      const passBytes = enc.encode(password || "");
      const passPtr = alloc(passBytes);
      try {
        const buf = take(
          exp.qrd_stego_part_extract(
            width,
            height,
            rgbaPtr,
            rgba.length,
            keyHandle || 0,
            passPtr,
            passBytes.length,
          ),
        );
        if (buf[0] !== 1) throw new Error(textError(buf));
        const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
        let o = 1;
        const jsonLen = view.getUint32(o, true);
        o += 4;
        const meta = JSON.parse(dec.decode(buf.subarray(o, o + jsonLen)));
        o += jsonLen;
        const fileLen = view.getUint32(o, true);
        o += 4;
        const bytes = buf.slice(o, o + fileLen);
        return { meta, bytes };
      } finally {
        exp.qrd_free(rgbaPtr, rgba.length);
        exp.qrd_free(passPtr, passBytes.length);
      }
    },
    blake3New() {
      return exp.qrd_blake3_new();
    },
    blake3Feed(handle, slice) {
      const ptr = alloc(slice);
      try {
        if (exp.qrd_blake3_feed(handle, ptr, slice.length) !== 1) {
          throw new Error("BLAKE3 feed failed");
        }
      } finally {
        exp.qrd_free(ptr, slice.length);
      }
    },
    blake3FinishHex(handle) {
      const buf = take(exp.qrd_blake3_finish(handle));
      if (buf[0] !== 1) throw new Error(textError(buf));
      return [...buf.subarray(1, 33)].map((b) => b.toString(16).padStart(2, "0")).join("");
    },
    blake3Free(handle) {
      if (handle) exp.qrd_blake3_free(handle);
    },
  };
}

function parseGroupShards(buf) {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const count = view.getUint32(1, true);
  let o = 5;
  const shards = [];
  for (let i = 0; i < count; i += 1) {
    const index = view.getUint32(o, true);
    o += 4;
    const flags = buf[o];
    const version = buf[o + 1];
    const ecc = buf[o + 2];
    o += 3;
    const width = view.getUint16(o, true);
    o += 2;
    const plen = view.getUint32(o, true);
    o += 4;
    const payload = buf.slice(o, o + plen);
    o += plen;
    const blen = view.getUint32(o, true);
    o += 4;
    const bitmap = buf.slice(o, o + blen);
    o += blen;
    shards.push({ index, flags, version, ecc, width, payload, bitmap });
  }
  return shards;
}

function instantiateCore(source) {
  if (typeof WebAssembly !== "undefined" && source instanceof WebAssembly.Module) {
    return WebAssembly.instantiate(source).then((instance) => wrap(instance));
  }
  return WebAssembly.instantiate(source).then(({ instance }) => wrap(instance));
}

export function initFromBytes(bytesOrModule) {
  if (!corePromise) {
    corePromise = instantiateCore(bytesOrModule).catch((err) => {
      corePromise = null;
      throw err;
    });
  }
  return corePromise;
}

export function loadCore(hint) {
  if (!corePromise) {
    if (
      hint &&
      (hint instanceof ArrayBuffer ||
        ArrayBuffer.isView(hint) ||
        (typeof WebAssembly !== "undefined" && hint instanceof WebAssembly.Module))
    ) {
      return initFromBytes(hint);
    }
    const wasmUrl =
      (typeof hint === "string" && hint) ||
      globalThis.__QRDROP_WASM_URL__ ||
      new URL("../core/qrdrop.wasm", import.meta.url).href;
    corePromise = fetch(wasmUrl, { credentials: "same-origin" })
      .then(async (res) => {
        if (!res.ok) throw new Error(`QR engine failed to download (${res.status})`);
        const ct = (res.headers.get("content-type") || "").toLowerCase();
        if (ct.includes("text/html")) {
          throw new Error("QR engine download returned HTML instead of WebAssembly");
        }
        return res.arrayBuffer();
      })
      .then((buf) => {
        const bytes = new Uint8Array(buf);
        if (bytes.length < 4 || bytes[0] !== 0x00 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d) {
          throw new Error("Invalid WebAssembly binary header");
        }
        return WebAssembly.instantiate(buf);
      })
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
