import { loadCore, randomHex, unpackModules } from "./core-client.js";
import { chunkRows, downloadBytes, paint, toSvg, zipStore } from "./export.js";

const root = document.querySelector("#qrdrop-app");
if (!root) throw new Error("QRDrop mount point is missing.");

root.innerHTML = `
  <main class="app-shell">
    <header class="topbar">
      <a class="brand" href="/" aria-label="QRDrop home"><span class="brand-mark">Q</span><span>QRDrop</span></a>
      <div class="topbar-note"><span class="live-dot"></span><span id="engine-state">Starting local QR engine…</span></div>
      <span class="privacy-chip">PRIVATE BY DESIGN</span>
    </header>

    <section class="hero">
      <div class="hero-copy">
        <p class="eyebrow">MOVE FILES, NOT ACCOUNTS</p>
        <h1>Your file.<br><em>In a few scans.</em></h1>
        <p class="hero-text">Turn a file into a sequence of QR codes, then scan them back on another device. Your file is encoded in this browser.</p>
        <div class="hero-facts"><span>01 <b>No sign-up</b></span><span>02 <b>Works offline</b></span><span>03 <b>Up to 32 MB</b></span></div>
      </div>
      <div class="hero-stamp" aria-hidden="true"><div class="stamp-grid"><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i></div><span>LOCAL<br>FIRST</span></div>
    </section>

    <section class="workbench" aria-label="QRDrop file tools">
      <div class="workbench-head">
        <div><p class="eyebrow">QRDROP WORKSPACE</p><h2>What would you like to do?</h2></div>
        <div class="tabs" role="tablist" aria-label="File action">
          <button class="tab is-active" id="tab-create" type="button" role="tab" aria-selected="true" aria-controls="panel-create" data-tab="create"><span>01</span> Create codes</button>
          <button class="tab" id="tab-receive" type="button" role="tab" aria-selected="false" aria-controls="panel-receive" data-tab="receive"><span>02</span> Rebuild a file</button>
        </div>
      </div>

      <section class="tool-panel" id="panel-create" role="tabpanel" aria-labelledby="tab-create">
        <div class="create-grid">
          <div class="form-column">
            <label class="field-label" for="source-file">Choose a file</label>
            <input id="source-file" class="visually-hidden" type="file">
            <button class="dropzone" id="dropzone" type="button" aria-describedby="file-help">
              <span class="upload-symbol" aria-hidden="true">↑</span>
              <span class="drop-title" id="file-name">Drop a file here or browse</span>
              <span class="drop-help" id="file-help">The file stays in this browser. Maximum size: 32 MB.</span>
            </button>

            <div class="settings-row">
              <div class="field-group"><label class="field-label" for="mode">QR format</label><select id="mode"><option value="multi" selected>QR sequence — any file size</option><option value="single">Single QR — small files only</option></select></div>
              <div class="field-group"><label class="field-label" for="ecc">Scan tolerance</label><select id="ecc"><option value="M" selected>Balanced</option><option value="L">Compact</option><option value="Q">More resilient</option><option value="H">Most resilient</option></select></div>
            </div>

            <div class="parity-box"><div class="parity-head"><label class="field-label" for="parity">Recovery codes</label><output id="parity-value">10%</output></div><input id="parity" type="range" min="0" max="50" value="10"><p>Extra codes can help recover a sequence if a few are missed.</p></div>

            <details class="protect-details"><summary><span>＋</span> Add a passphrase</summary><div class="password-wrap"><label class="field-label" for="create-password">Encrypt this file</label><input id="create-password" type="password" autocomplete="new-password" placeholder="Optional passphrase"><p>Keep the passphrase safe. It is needed to rebuild the file.</p></div></details>
            <button class="primary-button" id="create-button" type="button" disabled><span>Create QR codes</span><span aria-hidden="true">↗</span></button>
            <p class="status-line" id="create-status" role="status" aria-live="polite">Choose a file to begin.</p>
          </div>

          <div class="preview-column" id="preview-column">
            <div class="preview-head"><div><p class="eyebrow">LIVE PREVIEW</p><h3>Your codes appear here</h3></div><span class="preview-number" id="preview-count">— / —</span></div>
            <div class="qr-stage" id="qr-stage"><div class="empty-mark" aria-hidden="true"><span></span><span></span><span></span><span></span><span></span><span></span><span></span><span></span><span></span></div><p>Select a file, then create your code sequence.</p><canvas id="qr-canvas" hidden aria-label="QR code preview"></canvas></div>
            <div class="preview-controls" id="preview-controls" hidden><button class="icon-button" id="prev-code" type="button" aria-label="Previous QR code">←</button><span id="code-label">Code 1</span><button class="icon-button" id="next-code" type="button" aria-label="Next QR code">→</button></div>
            <div class="output-actions" id="output-actions" hidden><button class="secondary-button" id="download-zip" type="button">Download all as ZIP <span>↓</span></button><button class="text-button" id="download-svg" type="button">Download this SVG</button></div>
            <div class="result-meta" id="result-meta" hidden></div>
          </div>
        </div>
      </section>

      <section class="tool-panel" id="panel-receive" role="tabpanel" aria-labelledby="tab-receive" hidden>
        <div class="receive-grid">
          <div><p class="eyebrow">PUT THE PIECES BACK TOGETHER</p><h3>Scan saved QR images</h3><p class="receive-intro">Choose one or more QR code images from a QRDrop sequence. We’ll find the codes, rebuild the file, and verify its integrity.</p><input class="visually-hidden" id="qr-images" type="file" accept="image/*" multiple><button class="secondary-button image-picker" id="pick-images" type="button">Choose QR images <span>＋</span></button><p class="status-line" id="receive-status" role="status" aria-live="polite">No images selected yet.</p><div class="receive-password"><label class="field-label" for="receive-password">Passphrase, if encrypted</label><input id="receive-password" type="password" autocomplete="current-password" placeholder="Leave blank if not encrypted"></div><button class="primary-button" id="rebuild-button" type="button" disabled><span>Rebuild file</span><span aria-hidden="true">↗</span></button></div>
          <aside class="receive-aside"><div class="aside-icon">↗</div><p class="eyebrow">HOW IT WORKS</p><ol><li><span>1</span>Select QR images in any order.</li><li><span>2</span>Missing codes? Recovery codes may fill the gaps.</li><li><span>3</span>Download the file after its integrity check passes.</li></ol><p class="small-note">The scanned data is processed locally in your browser.</p></aside>
        </div>
      </section>
    </section>

    <footer class="page-footer"><span>QRDrop <span id="year"></span></span><span>Files are processed locally. Nothing is uploaded by these tools.</span><a href="/" aria-label="Back to top">BACK TO TOP ↑</a></footer>
  </main>
`;

const $ = (selector) => root.querySelector(selector);
const engineState = $("#engine-state");
const createStatus = $("#create-status");
const receiveStatus = $("#receive-status");
const sourceInput = $("#source-file");
const createButton = $("#create-button");
const canvas = $("#qr-canvas");
const codeLabel = $("#code-label");
let sourceFile = null;
let packageResult = null;
let activeCode = 0;
let scanned = new Map();
let scannedInfo = null;
let enginePromise;

$("#year").textContent = String(new Date().getFullYear());

function engine() {
  enginePromise ??= loadCore().then((core) => {
    if (!core.selfTest()) throw new Error("QR engine self-check failed.");
    engineState.textContent = "QR engine ready";
    engineState.closest(".topbar-note")?.classList.add("is-ready");
    return core;
  }).catch((error) => {
    enginePromise = null;
    engineState.textContent = "QR engine unavailable";
    throw error;
  });
  return enginePromise;
}

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function setCreateStatus(text, kind = "") {
  createStatus.textContent = text;
  createStatus.className = `status-line${kind ? ` ${kind}` : ""}`;
}

function setReceiveStatus(text, kind = "") {
  receiveStatus.textContent = text;
  receiveStatus.className = `status-line${kind ? ` ${kind}` : ""}`;
}

function selectFile(file) {
  sourceFile = file || null;
  packageResult = null;
  $("#output-actions").hidden = true;
  $("#preview-controls").hidden = true;
  $("#result-meta").hidden = true;
  canvas.hidden = true;
  $("#preview-count").textContent = "— / —";
  if (!sourceFile) {
    $("#file-name").textContent = "Drop a file here or browse";
    $("#file-help").textContent = "The file stays in this browser. Maximum size: 32 MB.";
    createButton.disabled = true;
    setCreateStatus("Choose a file to begin.");
    return;
  }
  $("#file-name").textContent = sourceFile.name;
  $("#file-help").textContent = `${formatSize(sourceFile.size)} · Ready to process locally`;
  createButton.disabled = sourceFile.size === 0 || sourceFile.size > 32 * 1024 * 1024;
  if (sourceFile.size === 0) setCreateStatus("This file is empty.", "is-error");
  else if (sourceFile.size > 32 * 1024 * 1024) setCreateStatus("This build accepts files up to 32 MB.", "is-error");
  else setCreateStatus("Ready when you are.", "is-good");
}

$("#dropzone").addEventListener("click", () => sourceInput.click());
sourceInput.addEventListener("change", () => selectFile(sourceInput.files?.[0]));
const dropzone = $("#dropzone");
dropzone.addEventListener("dragover", (event) => { event.preventDefault(); dropzone.classList.add("is-dragging"); });
dropzone.addEventListener("dragleave", () => dropzone.classList.remove("is-dragging"));
dropzone.addEventListener("drop", (event) => {
  event.preventDefault();
  dropzone.classList.remove("is-dragging");
  selectFile(event.dataTransfer?.files?.[0]);
});

$("#parity").addEventListener("input", (event) => { $("#parity-value").textContent = `${event.target.value}%`; });

function showCode(index) {
  if (!packageResult?.chunks?.length) return;
  activeCode = (index + packageResult.chunks.length) % packageResult.chunks.length;
  const chunk = packageResult.chunks[activeCode];
  paint(canvas, unpackModules(chunk.bitmap, chunk.width), 5, "#111815", "#ffffff", 4);
  canvas.hidden = false;
  $(".empty-mark").hidden = true;
  $(".qr-stage > p").hidden = true;
  $("#preview-count").textContent = `${String(activeCode + 1).padStart(2, "0")} / ${String(packageResult.chunks.length).padStart(2, "0")}`;
  codeLabel.textContent = `Code ${activeCode + 1} of ${packageResult.chunks.length}`;
}

$("#create-button").addEventListener("click", async () => {
  if (!sourceFile || createButton.disabled) return;
  createButton.disabled = true;
  createButton.classList.add("is-loading");
  setCreateStatus("Preparing your file and generating QR codes…");
  try {
    const core = await engine();
    const password = $("#create-password").value;
    const options = {
      name: sourceFile.name,
      mode: $("#mode").value,
      ecc: $("#ecc").value,
      version: 15,
      versionMax: 40,
      versionLock: false,
      compress: "auto",
      password,
      parityPermille: Number($("#parity").value) * 10,
      transferIdHex: randomHex(16),
      saltHex: password ? randomHex(16) : "",
    };
    packageResult = core.packageFile(options, new Uint8Array(await sourceFile.arrayBuffer()));
    activeCode = 0;
    showCode(0);
    $("#preview-controls").hidden = false;
    $("#output-actions").hidden = false;
    const meta = packageResult.meta;
    $("#result-meta").textContent = `${meta.totalShards} QR codes · ${meta.dataShards} data · ${meta.parityPermille / 10}% recovery · ${options.ecc} correction${password ? " · encrypted" : ""}`;
    $("#result-meta").hidden = false;
    setCreateStatus("Your QR sequence is ready. Keep all codes together to rebuild the file.", "is-good");
  } catch (error) {
    setCreateStatus(error instanceof Error ? error.message : "Could not create QR codes.", "is-error");
  } finally {
    createButton.classList.remove("is-loading");
    createButton.disabled = !sourceFile || sourceFile.size === 0 || sourceFile.size > 32 * 1024 * 1024;
  }
});

$("#prev-code").addEventListener("click", () => showCode(activeCode - 1));
$("#next-code").addEventListener("click", () => showCode(activeCode + 1));

$("#download-zip").addEventListener("click", async () => {
  if (!packageResult) return;
  const button = $("#download-zip");
  button.disabled = true;
  try {
    const files = packageResult.chunks.map((chunk, index) => ({
      name: `qrdrop-${String(index + 1).padStart(4, "0")}.svg`,
      data: new TextEncoder().encode(toSvg(chunkRows(chunk), "#111815", "#ffffff", 5)),
    }));
    const bytes = zipStore(files);
    const stem = (sourceFile?.name || "qrdrop").replace(/\.[^.]+$/, "").replace(/[^A-Za-z0-9._-]/g, "_") || "qrdrop";
    downloadBytes(bytes, `${stem}-qrdrop-codes.zip`, "application/zip");
    setCreateStatus("ZIP downloaded. Print or display the codes in order.", "is-good");
  } catch (error) {
    setCreateStatus(error instanceof Error ? error.message : "Could not create the ZIP.", "is-error");
  } finally { button.disabled = false; }
});

$("#download-svg").addEventListener("click", () => {
  if (!packageResult) return;
  const chunk = packageResult.chunks[activeCode];
  const svg = toSvg(chunkRows(chunk), "#111815", "#ffffff", 5);
  downloadBytes(new TextEncoder().encode(svg), `qrdrop-${String(activeCode + 1).padStart(4, "0")}.svg`, "image/svg+xml");
});

root.querySelectorAll("[data-tab]").forEach((button) => button.addEventListener("click", () => {
  const tab = button.dataset.tab;
  root.querySelectorAll("[data-tab]").forEach((item) => {
    const active = item.dataset.tab === tab;
    item.classList.toggle("is-active", active);
    item.setAttribute("aria-selected", String(active));
  });
  $("#panel-create").hidden = tab !== "create";
  $("#panel-receive").hidden = tab !== "receive";
}));

const imageInput = $("#qr-images");
$("#pick-images").addEventListener("click", () => imageInput.click());
imageInput.addEventListener("change", () => {
  scanned = new Map();
  scannedInfo = null;
  const files = [...(imageInput.files || [])];
  $("#rebuild-button").disabled = files.length === 0;
  if (files.length) setReceiveStatus(`${files.length} image${files.length === 1 ? "" : "s"} selected. Ready to scan.`, "is-good");
  else setReceiveStatus("No images selected yet.");
});

async function payloadsFromImage(file, core) {
  const bitmap = await createImageBitmap(file);
  const maxEdge = 1800;
  const ratio = Math.min(1, maxEdge / Math.max(bitmap.width, bitmap.height));
  const width = Math.max(1, Math.round(bitmap.width * ratio));
  const height = Math.max(1, Math.round(bitmap.height * ratio));
  const work = document.createElement("canvas");
  work.width = width;
  work.height = height;
  const context = work.getContext("2d", { willReadFrequently: true });
  context.drawImage(bitmap, 0, 0, width, height);
  bitmap.close();
  const pixels = context.getImageData(0, 0, width, height).data;
  const gray = new Uint8Array(width * height);
  for (let i = 0, p = 0; i < pixels.length; i += 4, p += 1) gray[p] = (pixels[i] * 0.299 + pixels[i + 1] * 0.587 + pixels[i + 2] * 0.114) | 0;
  return core.decodeGray(gray, width, height);
}

$("#rebuild-button").addEventListener("click", async () => {
  const files = [...(imageInput.files || [])];
  if (!files.length) return;
  const button = $("#rebuild-button");
  button.disabled = true;
  button.classList.add("is-loading");
  scanned = new Map();
  scannedInfo = null;
  let badImages = 0;
  try {
    const core = await engine();
    for (let i = 0; i < files.length; i += 1) {
      setReceiveStatus(`Scanning image ${i + 1} of ${files.length}…`);
      try {
        const payloads = await payloadsFromImage(files[i], core);
        for (const payload of payloads) {
          const checked = core.inspect(payload);
          if (!checked.ok) { badImages += 1; continue; }
          const info = checked.info;
          if (scannedInfo && info.transferId !== scannedInfo.transferId) { badImages += 1; continue; }
          scannedInfo ||= info;
          scanned.set(info.index, payload);
        }
      } catch { badImages += 1; }
    }
    if (!scannedInfo || !scanned.size) throw new Error("No valid QRDrop codes were found in those images.");
    setReceiveStatus(`${scanned.size} of ${scannedInfo.totalShards} codes found${badImages ? ` · ${badImages} image(s) had no matching code` : ""}. Rebuilding…`);
    const result = core.assemble($("#receive-password").value, [...scanned.entries()].sort((a, b) => a[0] - b[0]).map((item) => item[1]));
    if (result.status === "file") {
      downloadBytes(result.bytes, result.name, "application/octet-stream");
      setReceiveStatus(`File rebuilt and integrity-checked: ${result.name} (${formatSize(result.bytes.length)}).`, "is-good");
    } else if (result.status === "need") {
      setReceiveStatus(`Not enough codes yet. ${result.missing.length} more needed; add the remaining QR images and try again.`, "is-error");
      button.disabled = false;
    } else {
      setReceiveStatus(result.message || "Could not rebuild the file.", "is-error");
      button.disabled = false;
    }
  } catch (error) {
    setReceiveStatus(error instanceof Error ? error.message : "Could not scan these images.", "is-error");
    button.disabled = false;
  } finally { button.classList.remove("is-loading"); }
});

engine().catch((error) => {
  console.error("[QRDrop] QR engine could not start:", error);
});
