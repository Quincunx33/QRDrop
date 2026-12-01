import { unpackModules } from "./core-client.js";
import { bitmapToSvg, crc32Fast } from "./qr-render.js";

export function crc32(bytes) {
  return crc32Fast(bytes);
}

export function zipStore(files) {
  const enc = new TextEncoder();
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const file of files) {
    const name = enc.encode(file.name.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 80) || "qr.bin");
    const crc = crc32(file.data);
    const local = new Uint8Array(30 + name.length + file.data.length);
    const lv = new DataView(local.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint32(14, crc, true);
    lv.setUint32(18, file.data.length, true);
    lv.setUint32(22, file.data.length, true);
    lv.setUint16(26, name.length, true);
    local.set(name, 30);
    local.set(file.data, 30 + name.length);
    locals.push(local);
    const central = new Uint8Array(46 + name.length);
    const cv = new DataView(central.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint32(16, crc, true);
    cv.setUint32(20, file.data.length, true);
    cv.setUint32(24, file.data.length, true);
    cv.setUint16(28, name.length, true);
    cv.setUint32(42, offset, true);
    central.set(name, 46);
    centrals.push(central);
    offset += local.length;
  }
  const centralSize = centrals.reduce((n, part) => n + part.length, 0);
  const end = new Uint8Array(22);
  const ev = new DataView(end.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, files.length, true);
  ev.setUint16(10, files.length, true);
  ev.setUint32(12, centralSize, true);
  ev.setUint32(16, offset, true);
  const out = new Uint8Array(offset + centralSize + end.length);
  let p = 0;
  for (const part of [...locals, ...centrals, end]) {
    out.set(part, p);
    p += part.length;
  }
  return out;
}

export function paint(canvas, rows, scale, fg, bg, quiet = 4) {
  const n = rows.length;
  const side = n + quiet * 2;
  canvas.width = side * scale;
  canvas.height = side * scale;
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = fg;
  for (let y = 0; y < n; y += 1) {
    for (let x = 0; x < n; x += 1) {
      if (rows[y][x]) ctx.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale);
    }
  }
  return ctx;
}

export function paintBitmap(canvas, bitmap, width, scale = 5, fg = "#111815", bg = "#ffffff", quiet = 4) {
  const side = width + quiet * 2;
  canvas.width = side * scale;
  canvas.height = side * scale;
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = fg;
  let i = 0;
  for (let y = 0; y < width; y += 1) {
    for (let x = 0; x < width; x += 1) {
      if ((bitmap[i >> 3] >> (7 - (i & 7))) & 1) {
        ctx.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale);
      }
      i += 1;
    }
  }
  return ctx;
}

export function chunkRows(chunk) {
  return unpackModules(chunk.bitmap, chunk.width);
}

export function toSvg(rows, fg, bg, scale = 8) {
  const quiet = 4;
  const n = rows.length;
  const side = (n + quiet * 2) * scale;
  let d = "";
  for (let y = 0; y < n; y += 1) {
    for (let x = 0; x < n; x += 1) {
      if (rows[y][x]) d += `M${(x + quiet) * scale} ${(y + quiet) * scale}h${scale}v${scale}h-${scale}z`;
    }
  }
  return `<?xml version="1.0" encoding="UTF-8"?>\n<svg xmlns="http://www.w3.org/2000/svg" width="${side}" height="${side}" viewBox="0 0 ${side} ${side}"><rect width="100%" height="100%" fill="${bg}"/><path fill="${fg}" d="${d}"/></svg>`;
}

export { bitmapToSvg };

export function canvasBlob(canvas, type = "image/png") {
  return new Promise((resolve, reject) => {
    canvas.toBlob((blob) => (blob ? resolve(blob) : reject(new Error("could not encode PNG"))), type);
  });
}

export async function zlibDeflate(bytes) {
  if (typeof CompressionStream === "undefined") {
    throw new Error("This browser cannot build a PDF (no CompressionStream). Use PNG or ZIP.");
  }
  const stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream("deflate"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

export async function buildPdf(pages) {
  const chunks = [];
  const offsets = [0];
  let cursor = 0;
  const pushStr = (text) => {
    const data = new TextEncoder().encode(text);
    chunks.push(data);
    cursor += data.length;
  };
  const pushBytes = (data) => {
    chunks.push(data);
    cursor += data.length;
  };
  const start = () => offsets.push(cursor);
  pushStr("%PDF-1.4\n");
  const kids = [];
  const pageCount = pages.length;
  const firstPageId = 3;
  for (let i = 0; i < pageCount; i += 1) kids.push(`${firstPageId + i * 3 + 2} 0 R`);
  start();
  pushStr("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
  start();
  pushStr(`2 0 obj\n<< /Type /Pages /Count ${pageCount} /Kids [${kids.join(" ")}] >>\nendobj\n`);
  for (let i = 0; i < pageCount; i += 1) {
    const imgId = firstPageId + i * 3;
    const contentId = imgId + 1;
    const pageId = imgId + 2;
    const compressed = await zlibDeflate(pages[i].rgb);
    start();
    pushStr(
      `${imgId} 0 obj\n<< /Type /XObject /Subtype /Image /Width ${pages[i].w} /Height ${pages[i].h} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length ${compressed.length} >>\nstream\n`,
    );
    pushBytes(compressed);
    pushStr("\nendstream\nendobj\n");
    const draw = "q 480 0 0 480 66 156 cm /Im0 Do Q\n";
    start();
    pushStr(`${contentId} 0 obj\n<< /Length ${draw.length} >>\nstream\n${draw}endstream\nendobj\n`);
    start();
    pushStr(
      `${pageId} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents ${contentId} 0 R /Resources << /XObject << /Im0 ${imgId} 0 R >> >> >>\nendobj\n`,
    );
  }
  const xrefAt = cursor;
  let xref = `xref\n0 ${offsets.length}\n0000000000 65535 f \n`;
  for (let i = 1; i < offsets.length; i += 1) xref += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  pushStr(xref);
  pushStr(`trailer\n<< /Size ${offsets.length} /Root 1 0 R >>\nstartxref\n${xrefAt}\n%%EOF`);
  const out = new Uint8Array(cursor);
  let p = 0;
  for (const part of chunks) {
    out.set(part, p);
    p += part.length;
  }
  return out;
}

export function canvasRgb(canvas) {
  const ctx = canvas.getContext("2d");
  const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
  const rgb = new Uint8Array(canvas.width * canvas.height * 3);
  for (let i = 0, j = 0; i < img.data.length; i += 4, j += 3) {
    rgb[j] = img.data[i];
    rgb[j + 1] = img.data[i + 1];
    rgb[j + 2] = img.data[i + 2];
  }
  return { rgb, w: canvas.width, h: canvas.height };
}

export function encodeBundle({ qrType, fileName, fileSize, qrCount, assets }) {
  const enc = new TextEncoder();
  const name = enc.encode(fileName);
  let size = 2 + 2 + name.length + 4 + 2 + 2;
  const encoded = assets.map((asset) => {
    const assetName = enc.encode(asset.name);
    size += 1 + 2 + assetName.length + 4 + asset.data.length;
    return { ...asset, assetName };
  });
  const out = new Uint8Array(size);
  const view = new DataView(out.buffer);
  let o = 0;
  out[o] = 1;
  o += 1;
  out[o] = qrType === "multi" ? 2 : 1;
  o += 1;
  view.setUint16(o, name.length, true);
  o += 2;
  out.set(name, o);
  o += name.length;
  view.setUint32(o, fileSize >>> 0, true);
  o += 4;
  view.setUint16(o, qrCount, true);
  o += 2;
  view.setUint16(o, encoded.length, true);
  o += 2;
  for (const asset of encoded) {
    out[o] = asset.kind;
    o += 1;
    view.setUint16(o, asset.assetName.length, true);
    o += 2;
    out.set(asset.assetName, o);
    o += asset.assetName.length;
    view.setUint32(o, asset.data.length, true);
    o += 4;
    out.set(asset.data, o);
    o += asset.data.length;
  }
  return out;
}

export function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

export function downloadBytes(bytes, filename, type) {
  downloadBlob(new Blob([bytes], { type }), filename);
}
