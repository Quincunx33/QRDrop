/**
 * Compact QR rendering (run-merged SVG, worker-safe 1-bit Grayscale PNG)
 * and safe SVG/raster decoding without executing untrusted SVG markup.
 */

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    t[n] = c >>> 0;
  }
  return t;
})();

export function crc32Fast(bytes, init = 0) {
  let c = (init ^ 0xffffffff) >>> 0;
  for (let i = 0; i < bytes.length; i += 1) {
    c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

/**
 * Generates an SVG string directly from a packed QR module bitmap, merging
 * adjacent dark horizontal runs to cut output size by ~50%.
 */
export function bitmapToSvg(bitmap, width, fg = "#111815", bg = "#ffffff", scale = 4, quiet = 4) {
  const side = (width + quiet * 2) * scale;
  const parts = [];
  let bitIdx = 0;
  for (let y = 0; y < width; y += 1) {
    let runStart = -1;
    for (let x = 0; x <= width; x += 1) {
      const dark = x < width ? (bitmap[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1 : 0;
      if (x < width) bitIdx += 1;
      if (dark && runStart === -1) {
        runStart = x;
      } else if (!dark && runStart !== -1) {
        const rx = (runStart + quiet) * scale;
        const ry = (y + quiet) * scale;
        const rw = (x - runStart) * scale;
        parts.push(`M${rx} ${ry}h${rw}v${scale}h-${rw}z`);
        runStart = -1;
      }
    }
  }
  return `<?xml version="1.0" encoding="UTF-8"?>\n<svg xmlns="http://www.w3.org/2000/svg" width="${side}" height="${side}" viewBox="0 0 ${side} ${side}" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="${bg}"/><path fill="${fg}" d="${parts.join("")}"/></svg>`;
}

/**
 * Pure-JS 1-bit Grayscale PNG encoder (colorType=0, bitDepth=1) that works inside
 * Web Workers without Canvas/DOM. Produces compact ~3.5 KB PNGs for Version 40 QRs.
 */
export async function bitmapToPng1Bit(bitmap, width, scale = 2, quiet = 4) {
  const side = (width + quiet * 2) * scale;
  const stride = Math.ceil(side / 8);
  const raw = new Uint8Array(side * (1 + stride));
  raw.fill(0xff); // white background (1 = white in 1-bit PNG grayscale)

  // Clear filter byte at start of each scanline
  for (let py = 0; py < side; py += 1) {
    raw[py * (1 + stride)] = 0;
  }

  let bitIdx = 0;
  for (let y = 0; y < width; y += 1) {
    for (let x = 0; x < width; x += 1) {
      const dark = (bitmap[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1;
      bitIdx += 1;
      if (!dark) continue;
      const ox = (x + quiet) * scale;
      const oy = (y + quiet) * scale;
      for (let dy = 0; dy < scale; dy += 1) {
        const rowOff = (oy + dy) * (1 + stride) + 1;
        for (let dx = 0; dx < scale; dx += 1) {
          const px = ox + dx;
          raw[rowOff + (px >> 3)] &= ~(1 << (7 - (px & 7)));
        }
      }
    }
  }

  const idat = await deflateZlib(raw);
  const ihdr = new Uint8Array(13);
  const iv = new DataView(ihdr.buffer);
  iv.setUint32(0, side, false);
  iv.setUint32(4, side, false);
  ihdr[8] = 1; // bit depth
  ihdr[9] = 0; // grayscale
  ihdr[10] = 0; // compression
  ihdr[11] = 0; // filter
  ihdr[12] = 0; // interlace

  const sig = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]);
  const c1 = pngChunk("IHDR", ihdr);
  const c2 = pngChunk("IDAT", idat);
  const c3 = pngChunk("IEND", new Uint8Array(0));
  const out = new Uint8Array(sig.length + c1.length + c2.length + c3.length);
  let o = 0;
  for (const part of [sig, c1, c2, c3]) {
    out.set(part, o);
    o += part.length;
  }
  return out;
}

function pngChunk(type, data) {
  const out = new Uint8Array(12 + data.length);
  const v = new DataView(out.buffer);
  v.setUint32(0, data.length, false);
  for (let i = 0; i < 4; i += 1) out[4 + i] = type.charCodeAt(i);
  out.set(data, 8);
  const crc = crc32Fast(out.subarray(4, 8 + data.length));
  v.setUint32(8 + data.length, crc, false);
  return out;
}

async function deflateZlib(bytes) {
  if (typeof CompressionStream !== "undefined") {
    const cs = new CompressionStream("deflate");
    const writer = cs.writable.getWriter();
    writer.write(bytes);
    writer.close();
    const chunks = [];
    const reader = cs.readable.getReader();
    let total = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.length;
    }
    const out = new Uint8Array(total);
    let o = 0;
    for (const c of chunks) {
      out.set(c, o);
      o += c.length;
    }
    return out;
  }
  throw new Error("CompressionStream('deflate') is unavailable in this runtime");
}

export const STEGO_MAX_PIXELS = 36_000_000;

async function inflateZlib(bytes, maxBytes = 160 * 1024 * 1024) {
  if (typeof DecompressionStream !== "undefined") {
    const ds = new DecompressionStream("deflate");
    const writer = ds.writable.getWriter();
    const writePromise = writer.write(bytes).then(() => writer.close());
    const chunks = [];
    const reader = ds.readable.getReader();
    let total = 0;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        total += value.length;
        if (total > maxBytes) {
          await reader.cancel();
          throw new Error("PNG decompressed pixel stream exceeds safety limit");
        }
        chunks.push(value);
      }
    } finally {
      await writePromise.catch(() => undefined);
    }
    const out = new Uint8Array(total);
    let o = 0;
    for (const c of chunks) {
      out.set(c, o);
      o += c.length;
    }
    return out;
  }
  throw new Error("DecompressionStream('deflate') is unavailable in this runtime");
}

/**
 * Encodes RGBA pixels into a strictly lossless 8-bit RGB24 PNG (no alpha,
 * no ICC/gamma chunks) so LSB steganography bits are preserved bit-for-bit.
 */
export async function rgbaToRgb24Png(rgba, width, height) {
  const stride = width * 3;
  const raw = new Uint8Array(height * (1 + stride));
  for (let y = 0; y < height; y += 1) {
    const rowStart = y * (1 + stride);
    raw[rowStart] = 1; // Sub filter
    const pxRow = y * width * 4;
    for (let x = 0; x < width; x += 1) {
      const s = pxRow + x * 4;
      const d = rowStart + 1 + x * 3;
      if (x === 0) {
        raw[d] = rgba[s];
        raw[d + 1] = rgba[s + 1];
        raw[d + 2] = rgba[s + 2];
      } else {
        raw[d] = (rgba[s] - rgba[s - 4]) & 0xff;
        raw[d + 1] = (rgba[s + 1] - rgba[s - 3]) & 0xff;
        raw[d + 2] = (rgba[s + 2] - rgba[s - 2]) & 0xff;
      }
    }
  }
  const idat = await deflateZlib(raw);
  const ihdr = new Uint8Array(13);
  const iv = new DataView(ihdr.buffer);
  iv.setUint32(0, width, false);
  iv.setUint32(4, height, false);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 2; // RGB
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const sig = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]);
  const c1 = pngChunk("IHDR", ihdr);
  const c2 = pngChunk("IDAT", idat);
  const c3 = pngChunk("IEND", new Uint8Array(0));
  const out = new Uint8Array(sig.length + c1.length + c2.length + c3.length);
  let o = 0;
  for (const part of [sig, c1, c2, c3]) {
    out.set(part, o);
    o += part.length;
  }
  return out;
}

function paethPredictor(a, b, c) {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

/**
 * Bit-exact decoder for non-interlaced 8-bit RGB or RGBA PNG files so browser
 * color-profile or canvas premultiplication never corrupts LSB stego bits.
 * Returns null if the input is not a standard 8-bit RGB/RGBA PNG.
 */
export async function decodePngToRgba(bytes, { maxPixels = STEGO_MAX_PIXELS, returnNullIfTooLarge = false } = {}) {
  if (bytes.length < 33) return null;
  const sig = [137, 80, 78, 71, 13, 10, 26, 10];
  for (let i = 0; i < 8; i += 1) {
    if (bytes[i] !== sig[i]) return null;
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let o = 8;
  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = 0;
  let interlace = 0;
  const idatParts = [];
  let idatTotal = 0;

  while (o + 12 <= bytes.length) {
    const len = view.getUint32(o, false);
    const type = String.fromCharCode(bytes[o + 4], bytes[o + 5], bytes[o + 6], bytes[o + 7]);
    const dataStart = o + 8;
    const dataEnd = dataStart + len;
    if (dataEnd + 4 > bytes.length) return null;
    if (type === "IHDR") {
      if (len !== 13) return null;
      width = view.getUint32(dataStart, false);
      height = view.getUint32(dataStart + 4, false);
      bitDepth = bytes[dataStart + 8];
      colorType = bytes[dataStart + 9];
      const compression = bytes[dataStart + 10];
      const filter = bytes[dataStart + 11];
      interlace = bytes[dataStart + 12];
      if (bitDepth !== 8 || compression !== 0 || filter !== 0 || interlace !== 0 || (colorType !== 2 && colorType !== 6)) {
        return null;
      }
    } else if (type === "IDAT") {
      const part = bytes.subarray(dataStart, dataEnd);
      idatParts.push(part);
      idatTotal += part.length;
    } else if (type === "IEND") {
      break;
    }
    o = dataEnd + 4;
  }

  if (!width || !height || !idatTotal) return null;
  if (width * height > maxPixels) {
    if (returnNullIfTooLarge) return null;
    throw new Error(`Image (${width}×${height}) exceeds ${maxPixels.toLocaleString()} pixel stego limit`);
  }
  const bpp = colorType === 6 ? 4 : 3;
  const stride = width * bpp;
  const expectedRaw = height * (1 + stride);
  const idat = new Uint8Array(idatTotal);
  let pos = 0;
  for (const part of idatParts) {
    idat.set(part, pos);
    pos += part.length;
  }
  const raw = await inflateZlib(idat, expectedRaw + 65536);
  if (raw.length < expectedRaw) return null;

  const prev = new Uint8Array(stride);
  const curr = new Uint8Array(stride);
  const rgba = new Uint8Array(width * height * 4);
  let hasTransparency = false;

  for (let y = 0; y < height; y += 1) {
    const rowOff = y * (1 + stride);
    const filterType = raw[rowOff];
    for (let i = 0; i < stride; i += 1) {
      const x = raw[rowOff + 1 + i];
      const a = i >= bpp ? curr[i - bpp] : 0;
      const b = prev[i];
      const c = i >= bpp ? prev[i - bpp] : 0;
      let val = x;
      if (filterType === 1) val = (x + a) & 0xff;
      else if (filterType === 2) val = (x + b) & 0xff;
      else if (filterType === 3) val = (x + ((a + b) >> 1)) & 0xff;
      else if (filterType === 4) val = (x + paethPredictor(a, b, c)) & 0xff;
      else if (filterType !== 0) return null;
      curr[i] = val;
    }
    const outRow = y * width * 4;
    if (bpp === 3) {
      for (let x = 0; x < width; x += 1) {
        const s = x * 3;
        const d = outRow + x * 4;
        rgba[d] = curr[s];
        rgba[d + 1] = curr[s + 1];
        rgba[d + 2] = curr[s + 2];
        rgba[d + 3] = 255;
      }
    } else {
      rgba.set(curr, outRow);
      if (!hasTransparency) {
        for (let x = 3; x < stride; x += 4) {
          if (curr[x] !== 255) {
            hasTransparency = true;
            break;
          }
        }
      }
    }
    prev.set(curr);
  }
  return { rgba, width, height, hasTransparency };
}

/**
 * Safe deterministic parser/rasterizer for QR SVG images generated by QRDrop or
 * standard <path>/<rect> QR SVGs. Never executes scripts or loads external URLs,
 * and works inside Web Workers without DOM.
 */
export function safeSvgToGray(svgText, maxEdge = 1800) {
  if (/<\s*(script|foreignObject|iframe|object|embed|use)\b|on[a-z]+\s*=|javascript:|vbscript:|data:text\/html/i.test(svgText)) {
    throw new Error("Rejected unsafe SVG containing active content");
  }
  const svgTag = svgText.match(/<svg\b([^>]*)>/i);
  if (!svgTag) throw new Error("Invalid SVG image");
  const attrs = svgTag[1];
  const vbMatch = attrs.match(/viewBox\s*=\s*["']\s*([\d.-]+)[\s,]+([\d.-]+)[\s,]+([\d.-]+)[\s,]+([\d.-]+)\s*["']/i);
  const wMatch = attrs.match(/\bwidth\s*=\s*["']\s*([\d.]+)/i);
  const hMatch = attrs.match(/\bheight\s*=\s*["']\s*([\d.]+)/i);

  let vbX = 0;
  let vbY = 0;
  let vbW = wMatch ? Number.parseFloat(wMatch[1]) : 0;
  let vbH = hMatch ? Number.parseFloat(hMatch[1]) : 0;
  if (vbMatch) {
    vbX = Number.parseFloat(vbMatch[1]);
    vbY = Number.parseFloat(vbMatch[2]);
    vbW = Number.parseFloat(vbMatch[3]);
    vbH = Number.parseFloat(vbMatch[4]);
  }
  if (!(vbW > 0 && vbH > 0 && vbW <= 20000 && vbH <= 20000)) {
    throw new Error("Unsupported SVG dimensions");
  }

  // Ensure crisp readable raster size for rqrr (~740..1800px)
  const scale = Math.min(maxEdge / Math.max(vbW, vbH), Math.max(1, 740 / Math.max(vbW, vbH)));
  const outW = Math.max(64, Math.min(maxEdge, Math.round(vbW * scale)));
  const outH = Math.max(64, Math.min(maxEdge, Math.round(vbH * scale)));
  const sx = outW / vbW;
  const sy = outH / vbH;

  const gray = new Uint8Array(outW * outH);
  gray.fill(255);

  let painted = 0;

  const fillRect = (rx, ry, rw, rh) => {
    const x0 = Math.max(0, Math.floor((rx - vbX) * sx));
    const y0 = Math.max(0, Math.floor((ry - vbY) * sy));
    const x1 = Math.min(outW, Math.ceil((rx + rw - vbX) * sx));
    const y1 = Math.min(outH, Math.ceil((ry + rh - vbY) * sy));
    for (let y = y0; y < y1; y += 1) {
      gray.fill(0, y * outW + x0, y * outW + x1);
    }
    painted += 1;
  };

  // Parse non-background <rect> elements
  const rectRe = /<rect\b([^>]*)\/?>/gi;
  let m;
  while ((m = rectRe.exec(svgText)) !== null) {
    const a = m[1];
    const fill = (a.match(/\bfill\s*=\s*["']([^"']+)["']/i)?.[1] || "").toLowerCase();
    if (fill === "#fff" || fill === "#ffffff" || fill === "white" || fill === "none") continue;
    if (/\bwidth\s*=\s*["']100%["']/i.test(a)) continue;
    const x = Number.parseFloat(a.match(/\bx\s*=\s*["']([\d.-]+)["']/i)?.[1] ?? "0");
    const y = Number.parseFloat(a.match(/\by\s*=\s*["']([\d.-]+)["']/i)?.[1] ?? "0");
    const w = Number.parseFloat(a.match(/\bwidth\s*=\s*["']([\d.]+)["']/i)?.[1] ?? "0");
    const h = Number.parseFloat(a.match(/\bheight\s*=\s*["']([\d.]+)["']/i)?.[1] ?? "0");
    if (w > 0 && h > 0 && w < vbW * 0.9 && h < vbH * 0.9) fillRect(x, y, w, h);
  }

  // Parse <path d="..."> with M/h/v/z/H/V commands (used by QR generators)
  const pathRe = /<path\b([^>]*)\/?>/gi;
  while ((m = pathRe.exec(svgText)) !== null) {
    const a = m[1];
    const fill = (a.match(/\bfill\s*=\s*["']([^"']+)["']/i)?.[1] || "").toLowerCase();
    if (fill === "#fff" || fill === "#ffffff" || fill === "white" || fill === "none") continue;
    const d = a.match(/\bd\s*=\s*["']([^"']+)["']/i)?.[1];
    if (!d) continue;
    // Fast-path for standard QR path commands: M x y h w v h ... z
    const tokRe = /([MmHhVvLlZz])|(-?\d+(?:\.\d+)?)/g;
    let cmd = "";
    const nums = [];
    let cx = 0;
    let cy = 0;
    let boxMinX = Infinity;
    let boxMinY = Infinity;
    let boxMaxX = -Infinity;
    let boxMaxY = -Infinity;

    const flushSubpath = () => {
      if (boxMaxX > boxMinX && boxMaxY > boxMinY) {
        fillRect(boxMinX, boxMinY, boxMaxX - boxMinX, boxMaxY - boxMinY);
      }
      boxMinX = Infinity;
      boxMinY = Infinity;
      boxMaxX = -Infinity;
      boxMaxY = -Infinity;
    };

    const extend = (px, py) => {
      if (px < boxMinX) boxMinX = px;
      if (py < boxMinY) boxMinY = py;
      if (px > boxMaxX) boxMaxX = px;
      if (py > boxMaxY) boxMaxY = py;
    };

    let t;
    while ((t = tokRe.exec(d)) !== null) {
      if (t[1]) {
        if (t[1] === "z" || t[1] === "Z") {
          flushSubpath();
          cmd = "";
          nums.length = 0;
        } else {
          cmd = t[1];
          nums.length = 0;
        }
      } else if (t[2] !== undefined) {
        nums.push(Number.parseFloat(t[2]));
        if (cmd === "M" && nums.length === 2) {
          flushSubpath();
          cx = nums[0];
          cy = nums[1];
          extend(cx, cy);
          nums.length = 0;
          cmd = "L";
        } else if (cmd === "m" && nums.length === 2) {
          flushSubpath();
          cx += nums[0];
          cy += nums[1];
          extend(cx, cy);
          nums.length = 0;
          cmd = "l";
        } else if (cmd === "L" && nums.length === 2) {
          cx = nums[0];
          cy = nums[1];
          extend(cx, cy);
          nums.length = 0;
        } else if (cmd === "l" && nums.length === 2) {
          cx += nums[0];
          cy += nums[1];
          extend(cx, cy);
          nums.length = 0;
        } else if (cmd === "h" && nums.length === 1) {
          cx += nums[0];
          extend(cx, cy);
          nums.length = 0;
        } else if (cmd === "H" && nums.length === 1) {
          cx = nums[0];
          extend(cx, cy);
          nums.length = 0;
        } else if (cmd === "v" && nums.length === 1) {
          cy += nums[0];
          extend(cx, cy);
          nums.length = 0;
        } else if (cmd === "V" && nums.length === 1) {
          cy = nums[0];
          extend(cx, cy);
          nums.length = 0;
        }
      }
    }
    flushSubpath();
  }

  if (painted === 0) return null;
  return { gray, width: outW, height: outH };
}

export function bitmapToGrayPixels(bitmap, width, height, maxEdge = 1800) {
  const ratio = Math.min(1, maxEdge / Math.max(width, height));
  const w = Math.max(1, Math.round(width * ratio));
  const h = Math.max(1, Math.round(height * ratio));
  let canvas;
  if (typeof OffscreenCanvas !== "undefined") {
    canvas = new OffscreenCanvas(w, h);
  } else if (typeof document !== "undefined") {
    canvas = document.createElement("canvas");
    canvas.width = w;
    canvas.height = h;
  } else {
    throw new Error("No canvas implementation available to decode raster image");
  }
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  // Composite onto white in case PNG/WebP has transparent quiet zones
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, w, h);
  ctx.drawImage(bitmap, 0, 0, w, h);
  const pixels = ctx.getImageData(0, 0, w, h).data;
  const gray = new Uint8Array(w * h);
  for (let i = 0, p = 0; i < pixels.length; i += 4, p += 1) {
    gray[p] = (pixels[i] * 0.299 + pixels[i + 1] * 0.587 + pixels[i + 2] * 0.114) | 0;
  }
  return { gray, width: w, height: h };
}
