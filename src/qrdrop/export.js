import { zipStore } from "./zip.js";

export function unpackModules(bitmap, width) {
  const rows = [];
  let i = 0;
  for (let y = 0; y < width; y += 1) {
    const row = [];
    for (let x = 0; x < width; x += 1) {
      row.push((bitmap[i >> 3] >> (7 - (i & 7))) & 1);
      i += 1;
    }
    rows.push(row);
  }
  return rows;
}

export function hexColor(value, fallback) {
  return /^#[0-9a-fA-F]{6}$/.test(value || "") ? value : fallback;
}

export function contrastRatio(a, b) {
  const L = (hex) => {
    const n = parseInt(hex.slice(1), 16);
    const ch = [(n >> 16) & 255, (n >> 8) & 255, n & 255].map((v) => {
      const s = v / 255;
      return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2];
  };
  const l1 = L(a);
  const l2 = L(b);
  const hi = Math.max(l1, l2);
  const lo = Math.min(l1, l2);
  return (hi + 0.05) / (lo + 0.05);
}

export function drawModules(canvas, modules, scale, fg, bg, quiet = 4) {
  const n = modules.length;
  const side = (n + quiet * 2) * scale;
  canvas.width = side;
  canvas.height = side;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, side, side);
  ctx.fillStyle = fg;
  for (let y = 0; y < n; y += 1) {
    for (let x = 0; x < n; x += 1) {
      if (modules[y][x]) ctx.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale);
    }
  }
  return ctx;
}

export function modulesToSvg(modules, fg, bg, quiet = 4) {
  const n = modules.length;
  const side = n + quiet * 2;
  let d = "";
  for (let y = 0; y < n; y += 1) {
    for (let x = 0; x < n; x += 1) {
      if (modules[y][x]) d += `M${x + quiet} ${y + quiet}h1v1h-1z`;
    }
  }
  return `<?xml version="1.0" encoding="UTF-8"?>\n<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${side} ${side}" shape-rendering="crispEdges">\n<rect width="100%" height="100%" fill="${bg}"/>\n<path fill="${fg}" d="${d}"/>\n</svg>\n`;
}

export function canvasToGray(canvas) {
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
  const gray = new Uint8Array(canvas.width * canvas.height);
  const d = img.data;
  for (let i = 0, p = 0; i < d.length; i += 4, p += 1) {
    gray[p] = (d[i] * 0.299 + d[i + 1] * 0.587 + d[i + 2] * 0.114) | 0;
  }
  return { gray, width: canvas.width, height: canvas.height };
}

export function canvasPng(canvas) {
  return new Promise((resolve, reject) => {
    canvas.toBlob((blob) => {
      if (!blob) reject(new Error("PNG export failed"));
      else blob.arrayBuffer().then((buf) => resolve(new Uint8Array(buf)));
    }, "image/png");
  });
}

export async function deflateZlib(bytes) {
  if (typeof CompressionStream === "undefined") {
    throw new Error("This browser cannot build a PDF (no CompressionStream). Use PNG, SVG, or ZIP.");
  }
  const stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream("deflate"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

function pdfEscape(text) {
  return text.replace(/[()\\]/g, (c) => `\\${c}`);
}

export async function imagesToPdf(pages) {
  const objects = [];
  const add = (body) => {
    objects.push(body);
    return objects.length;
  };
  const pageIds = [];
  for (const page of pages) {
    const raw = page.rgb;
    const compressed = await deflateZlib(raw);
    const imgId = add(
      `<< /Type /XObject /Subtype /Image /Width ${page.width} /Height ${page.height} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length ${compressed.length} >>\nstream\n`,
    );
    objects[imgId - 1] = { text: objects[imgId - 1], stream: compressed };
    const content = `q ${page.drawW} 0 0 ${page.drawH} ${page.x} ${page.y} cm /Im0 Do Q\n`;
    const contentBytes = new TextEncoder().encode(content);
    const contentId = add(`<< /Length ${contentBytes.length} >>\nstream\n`);
    objects[contentId - 1] = { text: objects[contentId - 1], stream: contentBytes };
    const pageId = add(
      `<< /Type /Page /Parent PAGES 0 R /MediaBox [0 0 ${page.pageW} ${page.pageH}] /Contents ${contentId} 0 R /Resources << /XObject << /Im0 ${imgId} 0 R >> >> >>\n`,
    );
    pageIds.push(pageId);
  }
  const kids = pageIds.map((id) => `${id} 0 R`).join(" ");
  const pagesId = add(`<< /Type /Pages /Count ${pageIds.length} /Kids [${kids}] >>\n`);
  for (const id of pageIds) {
    const obj = objects[id - 1];
    if (typeof obj === "string") objects[id - 1] = obj.replace("PAGES 0 R", `${pagesId} 0 R`);
  }
  const catalogId = add(`<< /Type /Catalog /Pages ${pagesId} 0 R >>\n`);
  const chunks = [new TextEncoder().encode("%PDF-1.4\n")];
  const offsets = [0];
  let cursor = chunks[0].length;
  for (let i = 0; i < objects.length; i += 1) {
    offsets.push(cursor);
    const obj = objects[i];
    const head = new TextEncoder().encode(`${i + 1} 0 obj\n`);
    let body;
    let tail;
    if (typeof obj === "string") {
      body = new TextEncoder().encode(obj);
      tail = new TextEncoder().encode("endobj\n");
    } else {
      body = new Uint8Array(head.length + new TextEncoder().encode(obj.text).length + obj.stream.length + 16);
      // rebuilt below
      const text = new TextEncoder().encode(obj.text);
      const end = new TextEncoder().encode("\nendstream\nendobj\n");
      const parts = [head, text, obj.stream, end];
      const len = parts.reduce((n, p) => n + p.length, 0);
      body = new Uint8Array(len);
      let o = 0;
      for (const p of parts) {
        body.set(p, o);
        o += p.length;
      }
      tail = new Uint8Array(0);
    }
    chunks.push(typeof obj === "string" ? head : new Uint8Array(0), body, tail || new Uint8Array(0));
    cursor += (typeof obj === "string" ? head.length : 0) + body.length + (tail ? tail.length : 0);
  }
  // The loop above double-counts string objects. Rebuild cleanly.
  return buildPdf(pages);
}

async function buildPdf(pages) {
  const enc = new TextEncoder();
  const parts = [enc.encode("%PDF-1.4\n")];
  const offsets = [];
  const pushObj = (n, bytes) => {
    offsets[n] = parts.reduce((s, p) => s + p.length, 0);
    parts.push(enc.encode(`${n} 0 obj\n`), bytes, enc.encode("\nendobj\n"));
  };
  const prepared = [];
  for (const page of pages) {
    const stream = await deflateZlib(page.rgb);
    prepared.push({ ...page, stream });
  }
  let next = 1;
  const pageIds = [];
  const imgIds = [];
  const contentIds = [];
  for (const page of prepared) {
    imgIds.push(next);
    next += 1;
    contentIds.push(next);
    next += 1;
    pageIds.push(next);
    next += 1;
  }
  const pagesId = next;
  next += 1;
  const catalogId = next;
  for (let i = 0; i < prepared.length; i += 1) {
    const page = prepared[i];
    const dict = enc.encode(
      `<< /Type /XObject /Subtype /Image /Width ${page.width} /Height ${page.height} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length ${page.stream.length} >>\nstream\n`,
    );
    const end = enc.encode("\nendstream");
    const body = new Uint8Array(dict.length + page.stream.length + end.length);
    body.set(dict, 0);
    body.set(page.stream, dict.length);
    body.set(end, dict.length + page.stream.length);
    pushObj(imgIds[i], body);
    const content = enc.encode(
      `q ${page.drawW} 0 0 ${page.drawH} ${page.x} ${page.y} cm /Im0 Do Q`,
    );
    pushObj(contentIds[i], enc.encode(`<< /Length ${content.length} >>\nstream\n${new TextDecoder().decode(content)}\nendstream`));
    pushObj(
      pageIds[i],
      enc.encode(
        `<< /Type /Page /Parent ${pagesId} 0 R /MediaBox [0 0 612 792] /Contents ${contentIds[i]} 0 R /Resources << /XObject << /Im0 ${imgIds[i]} 0 R >> >> >>`,
      ),
    );
  }
  pushObj(pagesId, enc.encode(`<< /Type /Pages /Count ${prepared.length} /Kids [${pageIds.map((id) => `${id} 0 R`).join(" ")}] >>`));
  pushObj(catalogId, enc.encode(`<< /Type /Catalog /Pages ${pagesId} 0 R >>`));
  const startXref = parts.reduce((s, p) => s + p.length, 0);
  let xref = `xref\n0 ${catalogId + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i <= catalogId; i += 1) xref += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  xref += `trailer\n<< /Size ${catalogId + 1} /Root ${catalogId} 0 R >>\nstartxref\n${startXref}\n%%EOF`;
  parts.push(enc.encode(xref));
  const total = parts.reduce((s, p) => s + p.length, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export async function qrPngBytes(chunk, scale, fg, bg) {
  const canvas = document.createElement("canvas");
  drawModules(canvas, unpackModules(chunk.bitmap, chunk.width), scale, fg, bg);
  return canvasPng(canvas);
}

export function qrSvgText(chunk, fg, bg) {
  return modulesToSvg(unpackModules(chunk.bitmap, chunk.width), fg, bg);
}

export async function chunksToZip(chunks, scale, fg, bg, withSvg) {
  const files = [];
  for (const chunk of chunks) {
    const n = String(chunk.index).padStart(4, "0");
    const png = await qrPngBytes(chunk, scale, fg, bg);
    files.push({ name: `qrdrop-${n}.png`, data: png });
    if (withSvg) {
      files.push({ name: `qrdrop-${n}.svg`, data: new TextEncoder().encode(qrSvgText(chunk, fg, bg)) });
    }
  }
  return zipStore(files);
}

export async function chunksToPdf(chunks, scale, fg, bg) {
  const pages = [];
  for (const chunk of chunks) {
    const canvas = document.createElement("canvas");
    drawModules(canvas, unpackModules(chunk.bitmap, chunk.width), scale, fg, bg);
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const rgb = new Uint8Array(canvas.width * canvas.height * 3);
    const d = img.data;
    for (let i = 0, j = 0; i < d.length; i += 4) {
      rgb[j] = d[i];
      rgb[j + 1] = d[i + 1];
      rgb[j + 2] = d[i + 2];
      j += 3;
    }
    const max = 520;
    const draw = Math.min(max, canvas.width);
    pages.push({
      rgb,
      width: canvas.width,
      height: canvas.height,
      drawW: draw,
      drawH: draw,
      x: (612 - draw) / 2,
      y: (792 - draw) / 2,
    });
  }
  return buildPdf(pages);
}

export function downloadBlob(filename, bytes, type) {
  const blob = new Blob([bytes], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}
