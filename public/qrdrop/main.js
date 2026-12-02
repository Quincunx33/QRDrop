import { randomHex } from "./core-client.js";
import { downloadBlob, downloadBytes, paintBitmap } from "./export.js";
import {
  PauseGate,
  WorkerPool,
  computeCoverage,
  computeStegoPlan,
  exportStegoPackage,
  exportV2Zip64,
  extractStegoSources,
  importReceiveFiles,
  inspectStegoSources,
  prepareV2Transfer,
  rebuildTransferStream,
  renderSingleShardPreview,
} from "./pipeline.js";
import { bitmapToPng1Bit } from "./qr-render.js";
import {
  clearAllTransfers,
  deleteTransfer,
  estimateStorage,
  listTransfers,
  loadChunkIndices,
  openTempReader,
} from "./storage.js";

const MAX_OFFLINE_BYTES = 4 * 1024 * 1024 * 1024;
const MAX_SHARE_ASSETS = 2000;
const MAX_SHARE_BYTES = 128 * 1024 * 1024;

export function mountQrDrop(root = document.querySelector("#qrdrop-app")) {
  if (!root) throw new Error("QRDrop mount point is missing.");
  let disposed = false;

  root.innerHTML = `
  <main class="app-shell">
    <header class="topbar">
      <a class="brand" href="/" aria-label="QRDrop home"><span class="brand-mark">Q</span><span>QRDrop</span></a>
      <div class="topbar-note"><span class="live-dot"></span><span id="engine-state">Starting worker engine…</span></div>
      <span class="privacy-chip">LOCAL FIRST · V2</span>
    </header>

    <section class="hero">
      <div class="hero-copy">
        <p class="eyebrow">MOVE FILES, NOT ACCOUNTS</p>
        <h1>Your file.<br><em>In a few scans.</em></h1>
        <p class="hero-text">Turn any file into a recoverable sequence of QR codes, export as ZIP64, and rebuild offline in another browser. Streaming workers & OPFS support transfers over 500 MiB.</p>
        <div class="hero-facts"><span>01 <b>No sign-up</b></span><span>02 <b>Works offline</b></span><span>03 <b>500+ MiB local</b></span></div>
      </div>
      <div class="hero-stamp" aria-hidden="true"><div class="stamp-grid"><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i></div><span>LOCAL<br>FIRST</span></div>
    </section>

    <section class="shared-view-panel" id="shared-view-panel" hidden aria-label="Temporary shared QR bundle">
      <div class="shared-head">
        <div>
          <p class="eyebrow">TEMPORARY ONLINE SHARE (1-HOUR EXPIRY)</p>
          <h2 id="shared-title">Loading share…</h2>
          <p class="result-meta" id="shared-meta"></p>
        </div>
        <div class="output-actions">
          <a class="secondary-button" id="shared-download-bundle" href="#" download>Download ZIP bundle <span>↓</span></a>
          <button class="ghost-button" id="shared-import-rebuild" type="button">Import into Rebuild</button>
        </div>
      </div>
      <p class="status-line" id="shared-status" role="status" aria-live="polite"></p>
      <div class="shared-assets-grid" id="shared-assets-grid"></div>
    </section>

    <section class="workbench" aria-label="QRDrop file tools">
      <div class="workbench-head">
        <div><p class="eyebrow">QRDROP WORKSPACE</p><h2>What would you like to do?</h2></div>
        <div class="tabs" role="tablist" aria-label="File action">
          <button class="tab is-active" id="tab-create" type="button" role="tab" aria-selected="true" aria-controls="panel-create" data-tab="create"><span>01</span> Create codes</button>
          <button class="tab" id="tab-receive" type="button" role="tab" aria-selected="false" aria-controls="panel-receive" data-tab="receive"><span>02</span> Rebuild a file</button>
          <button class="tab" id="tab-stego" type="button" role="tab" aria-selected="false" aria-controls="panel-stego" data-tab="stego"><span>03</span> Hide in image</button>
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
              <span class="drop-help" id="file-help">Processed locally in Web Workers + OPFS. Supports 500+ MiB offline.</span>
            </button>

            <div class="settings-row">
              <div class="field-group"><label class="field-label" for="mode">QR format</label><select id="mode"><option value="multi" selected>QR sequence (V2 streaming)</option><option value="single">Single QR (tiny files)</option></select></div>
              <div class="field-group"><label class="field-label" for="ecc">Scan tolerance</label><select id="ecc"><option value="M" selected>Balanced (M)</option><option value="L">Compact (L · fewest QRs)</option><option value="Q">Resilient (Q)</option><option value="H">Max resilience (H)</option></select></div>
            </div>

            <div class="settings-row">
              <div class="field-group"><label class="field-label" for="version-select">QR density</label><select id="version-select"><option value="0" selected>Auto (scales to v40)</option><option value="40">Version 40 (Max density)</option><option value="25">Version 25 (Medium)</option><option value="15">Version 15 (Compact)</option></select></div>
              <div class="field-group"><label class="field-label" for="export-format">ZIP64 image format</label><select id="export-format"><option value="svg" selected>SVG (vector + deflate)</option><option value="png">PNG (1-bit compact)</option></select></div>
            </div>

            <div class="parity-box"><div class="parity-head"><label class="field-label" for="parity">Recovery codes</label><output id="parity-value">10%</output></div><input id="parity" type="range" min="0" max="50" value="10"><p>Reed-Solomon parity allows recovery when shards are missed or out of order.</p></div>

            <details class="protect-details"><summary><span>＋</span> Add a passphrase (Argon2id + XChaCha20-Poly1305)</summary><div class="password-wrap"><label class="field-label" for="create-password">Encrypt this file</label><input id="create-password" type="password" autocomplete="new-password" placeholder="Optional passphrase"><p>Derives key with Argon2id + unique salt &amp; per-chunk authenticated nonces.</p></div></details>

            <div class="estimate-box" id="create-estimate" hidden>
              <div class="estimate-grid">
                <span>Original: <b id="est-size">—</b></span>
                <span>Est. QRs: <b id="est-qrs">—</b></span>
                <span>Layout: <b id="est-layout">—</b></span>
                <span>Local temp need: <b id="est-storage">—</b></span>
              </div>
              <div class="warn-banner" id="create-warning" hidden></div>
            </div>

            <div class="action-row">
              <button class="primary-button" id="create-button" type="button" disabled><span>Create QR sequence</span><span aria-hidden="true">↗</span></button>
              <button class="ghost-button" id="create-pause" type="button" hidden>Pause</button>
              <button class="ghost-button is-danger" id="create-cancel" type="button" hidden>Cancel</button>
            </div>

            <div class="progress-card" id="create-progress" hidden>
              <div class="progress-top"><span id="create-stage">Preparing…</span><span id="create-pct">0%</span></div>
              <div class="progress-bar-track"><div class="progress-bar-fill" id="create-bar"></div></div>
              <div class="progress-sub" id="create-progress-sub"></div>
            </div>

            <p class="status-line" id="create-status" role="status" aria-live="polite">Choose a file to begin.</p>
          </div>

          <div class="preview-column" id="preview-column">
            <div class="preview-head"><div><p class="eyebrow">LIVE PREVIEW</p><h3>Your codes appear here</h3></div><span class="preview-number" id="preview-count">— / —</span></div>
            <div class="qr-stage" id="qr-stage"><div class="empty-mark" aria-hidden="true"><span></span><span></span><span></span><span></span><span></span><span></span><span></span><span></span><span></span></div><p>Select a file, then prepare your sequence.</p><canvas id="qr-canvas" hidden aria-label="QR code preview"></canvas></div>
            <div class="preview-controls" id="preview-controls" hidden>
              <button class="icon-button" id="prev-code" type="button" aria-label="Previous QR code">←</button>
              <span id="code-label">Code 1</span>
              <input class="jump-input" id="jump-code" type="number" min="1" value="1" aria-label="Jump to shard number">
              <button class="icon-button" id="next-code" type="button" aria-label="Next QR code">→</button>
            </div>
            <div class="output-actions" id="output-actions" hidden>
              <button class="secondary-button" id="download-zip" type="button">Export ZIP64 <span>↓</span></button>
              <button class="ghost-button" id="share-online" type="button">Share online (1h link)</button>
              <button class="text-button" id="download-single" type="button">Download this code</button>
            </div>
            <div class="share-box" id="share-result-box" hidden>
              <div>Temporary 1-hour online share link (QR assets expire automatically):</div>
              <div class="share-link-row">
                <input id="share-link-input" type="text" readonly aria-label="Share URL">
                <button class="ghost-button" id="copy-share-link" type="button">Copy</button>
                <a class="ghost-button" id="open-share-link" href="#">Open</a>
              </div>
              <div class="progress-sub" id="share-link-meta"></div>
            </div>
            <div class="result-meta" id="result-meta" hidden></div>
          </div>
        </div>
      </section>

      <section class="tool-panel" id="panel-receive" role="tabpanel" aria-labelledby="tab-receive" hidden>
        <div class="receive-grid">
          <div>
            <p class="eyebrow">PUT THE PIECES BACK TOGETHER</p>
            <h3>Import ZIP64 archive or QR images</h3>
            <p class="receive-intro">Select a QRDrop ZIP / ZIP64 archive or individual QR images (SVG, PNG, JPG, WebP) in any order. Both V1 and V2 codes are supported.</p>
            <input class="visually-hidden" id="qr-images" type="file" accept=".zip,application/zip,image/*" multiple>
            <div class="picker-row">
              <button class="secondary-button" id="pick-images" type="button">Choose ZIP or QR images <span>＋</span></button>
              <button class="ghost-button" id="receive-pause" type="button" hidden>Pause</button>
              <button class="ghost-button is-danger" id="receive-cancel" type="button" hidden>Cancel</button>
            </div>

            <div class="progress-card" id="receive-progress" hidden>
              <div class="progress-top"><span id="receive-stage">Scanning…</span><span id="receive-pct">0%</span></div>
              <div class="progress-bar-track"><div class="progress-bar-fill" id="receive-bar"></div></div>
              <div class="progress-sub" id="receive-progress-sub"></div>
            </div>

            <div class="coverage-box" id="receive-coverage" hidden></div>

            <p class="status-line" id="receive-status" role="status" aria-live="polite">No archive or images selected yet.</p>

            <div class="receive-password">
              <label class="field-label" for="receive-password">Passphrase, if encrypted</label>
              <input id="receive-password" type="password" autocomplete="current-password" placeholder="Leave blank if not encrypted">
            </div>
            <div class="action-row">
              <button class="primary-button" id="rebuild-button" type="button" disabled><span>Rebuild &amp; verify file</span><span aria-hidden="true">↗</span></button>
            </div>
          </div>
          <aside class="receive-aside">
            <div class="aside-icon">↗</div>
            <p class="eyebrow">HOW IT WORKS</p>
            <ol>
              <li><span>1</span>Drop a QRDrop ZIP64 archive or any set of QR images.</li>
              <li><span>2</span>Progress persists in IndexedDB so scans can resume after a reload.</li>
              <li><span>3</span>Reed-Solomon repairs missing shards; BLAKE3 verifies every reconstructed byte.</li>
            </ol>
            <p class="small-note">Offline transfers stay 100% local. SVG images are rasterized without script execution.</p>
          </aside>
        </div>
      </section>

      <section class="tool-panel" id="panel-stego" role="tabpanel" aria-labelledby="tab-stego" hidden>
        <div class="create-grid">
          <div class="form-column">
            <label class="field-label" for="stego-cover-file">1. Cover image (PNG, JPG, WebP)</label>
            <input id="stego-cover-file" class="visually-hidden" type="file" accept="image/png,image/jpeg,image/webp,image/bmp,image/*">
            <button class="dropzone" id="stego-cover-drop" type="button">
              <span class="upload-symbol" aria-hidden="true">▣</span>
              <span class="drop-title" id="stego-cover-name">Drop cover image or browse</span>
              <span class="drop-help" id="stego-cover-help">Your secret file will be hidden inside its RGB pixels (saved as lossless PNG).</span>
            </button>
            <div class="stego-cover-row">
              <button class="text-button" id="stego-gen-cover" type="button">Generate sample 1280×800 cover PNG</button>
            </div>

            <div class="stego-secret-block">
              <label class="field-label" for="stego-secret-file">2. Secret file to hide</label>
              <input id="stego-secret-file" class="visually-hidden" type="file">
              <div class="picker-row stego-picker-row">
                <button class="ghost-button" id="stego-secret-pick" type="button">Choose secret file…</button>
                <span class="progress-sub stego-secret-meta" id="stego-secret-meta">No file chosen</span>
              </div>
            </div>

            <div class="settings-row">
              <div class="field-group">
                <label class="field-label" for="stego-bpc">Pixel bit density</label>
                <select id="stego-bpc">
                  <option value="0" selected>Auto (1→2 bit/ch)</option>
                  <option value="1">Stealth (1 bit/channel)</option>
                  <option value="2">High capacity (2 bits/ch)</option>
                </select>
              </div>
              <div class="field-group">
                <label class="field-label" for="stego-compress">Zstd compression</label>
                <select id="stego-compress">
                  <option value="auto" selected>Auto (shrink if smaller)</option>
                  <option value="off">Off (raw bytes)</option>
                </select>
              </div>
            </div>

            <div class="field-group">
              <label class="field-label" for="stego-cover-fit">Cover scaling &amp; multi-PNG packing</label>
              <select id="stego-cover-fit">
                <option value="auto" selected>Auto-fit (scale small/huge cover cleanly; multi-PNG ZIP64 if larger)</option>
                <option value="exact">Keep exact cover dimensions (split into N PNGs if needed)</option>
              </select>
            </div>

            <details class="protect-details">
              <summary><span>＋</span> Lock hidden payload (Argon2id + XChaCha20-Poly1305)</summary>
              <div class="password-wrap">
                <label class="field-label" for="stego-embed-password">Passphrase</label>
                <input id="stego-embed-password" type="password" autocomplete="new-password" placeholder="Optional passphrase">
                <p>Encrypts &amp; authenticates hidden file + filename inside Rust WASM.</p>
              </div>
            </details>

            <div class="estimate-box" id="stego-estimate" hidden>
              <div class="estimate-grid">
                <span>Cover: <b id="stego-est-dims">—</b></span>
                <span>Secret: <b id="stego-est-secret">—</b></span>
                <span>1 bit/ch max: <b id="stego-est-cap1">—</b></span>
                <span>2 bits/ch max: <b id="stego-est-cap2">—</b></span>
                <span>Output plan: <b id="stego-est-plan">—</b></span>
              </div>
              <div class="warn-banner" id="stego-warning" hidden></div>
            </div>

            <div class="action-row">
              <button class="primary-button" id="stego-embed-button" type="button" disabled><span>Hide file in image (PNG)</span><span aria-hidden="true">↗</span></button>
              <button class="ghost-button" id="stego-pause" type="button" hidden>Pause</button>
              <button class="ghost-button is-danger" id="stego-cancel" type="button" hidden>Cancel</button>
            </div>

            <div class="progress-card" id="stego-progress" hidden>
              <div class="progress-top"><span id="stego-stage">Preparing…</span><span id="stego-pct">0%</span></div>
              <div class="progress-bar-track"><div class="progress-bar-fill" id="stego-bar"></div></div>
              <div class="progress-sub" id="stego-progress-sub"></div>
            </div>

            <p class="status-line" id="stego-embed-status" role="status" aria-live="polite">Choose a cover image and secret file to embed locally in Rust WASM.</p>
          </div>

          <div class="preview-column">
            <div class="preview-head">
              <div><p class="eyebrow">PREVIEW &amp; EXTRACT</p><h3>Reveal hidden file from PNG or ZIP64</h3></div>
              <span class="preview-number" id="stego-preview-badge">—</span>
            </div>

            <div class="stego-stage" id="stego-stage-box">
              <div class="empty-mark" id="stego-empty-mark" aria-hidden="true"><span></span><span></span><span></span><span></span><span></span><span></span><span></span><span></span><span></span></div>
              <p id="stego-stage-hint">Cover or stego PNG preview appears here.</p>
              <img id="stego-preview-img" hidden alt="Steganography image preview">
            </div>

            <div class="output-actions" id="stego-output-actions" hidden>
              <button class="secondary-button" id="stego-download-png" type="button">Download stego PNG <span>↓</span></button>
              <button class="ghost-button" id="stego-test-extract" type="button">Load into Reveal</button>
            </div>
            <div class="result-meta" id="stego-result-meta" hidden></div>

            <div class="stego-extract-box">
              <label class="field-label" for="stego-extract-file">Extract hidden file from a stego PNG, PNG parts, or ZIP64 pack</label>
              <input id="stego-extract-file" class="visually-hidden" type="file" accept=".zip,application/zip,image/png,image/*" multiple>
              <div class="picker-row stego-picker-row">
                <button class="secondary-button" id="stego-extract-pick" type="button">Choose PNG or ZIP64 pack <span>＋</span></button>
                <span class="progress-sub" id="stego-extract-file-name">Single PNG, multi-PNG parts, or ZIP64</span>
              </div>
              <div class="progress-card" id="stego-extract-progress" hidden>
                <div class="progress-top"><span id="stego-extract-stage">Inspecting…</span><span id="stego-extract-pct">0%</span></div>
                <div class="progress-bar-track"><div class="progress-bar-fill" id="stego-extract-bar"></div></div>
                <div class="progress-sub" id="stego-extract-progress-sub"></div>
              </div>
              <div class="coverage-box" id="stego-detected-box" hidden></div>
              <div class="receive-password stego-extract-pass">
                <label class="field-label" for="stego-extract-password">Passphrase, if encrypted</label>
                <input id="stego-extract-password" type="password" autocomplete="current-password" placeholder="Leave blank if unencrypted">
              </div>
              <div class="action-row">
                <button class="primary-button" id="stego-extract-button" type="button" disabled><span>Extract &amp; verify file</span><span aria-hidden="true">↗</span></button>
              </div>
              <p class="status-line" id="stego-extract-status" role="status" aria-live="polite">Select a stego PNG image or ZIP64 pack to inspect for hidden files.</p>
            </div>
          </div>
        </div>
      </section>
    </section>

    <section class="history-panel" id="history-panel" aria-label="Saved local transfers">
      <div class="history-head">
        <div>
          <p class="eyebrow">LOCAL RESUME &amp; HISTORY</p>
          <h3>Browser storage (<span id="storage-quota-note">checking…</span>)</h3>
        </div>
        <button class="ghost-button is-danger" id="clear-history" type="button">Clear local storage</button>
      </div>
      <div class="history-list" id="history-list">
        <p class="small-note">No saved offline transfers yet.</p>
      </div>
    </section>

    <footer class="page-footer"><span>QRDrop <span id="year"></span></span><span>Offline QR creation &amp; ZIP64 rebuild run 100% locally. Only explicit “Share online” uses temporary 1h storage.</span><a href="/" aria-label="Back to top">BACK TO TOP ↑</a></footer>
  </main>
`;

const $ = (sel) => root.querySelector(sel);
const engineState = $("#engine-state");
const createStatus = $("#create-status");
const receiveStatus = $("#receive-status");
const sourceInput = $("#source-file");
const createButton = $("#create-button");
const canvas = $("#qr-canvas");
const codeLabel = $("#code-label");
const jumpInput = $("#jump-code");

const pool = new WorkerPool();
let sourceFile = null;
let prepared = null; // { spec, estimate, headroom, streamKey }
let activeCode = 0;
let activePreviewData = null; // { index, width, bitmap, svgText }
let createAbort = null;
let createPauseGate = null;

let receiveState = null; // state from importReceiveFiles / IDB hydrate
let receiveAbort = null;
let receivePauseGate = null;

$("#year").textContent = String(new Date().getFullYear());

function formatSize(bytes) {
  if (!Number.isFinite(bytes) || bytes < 1024) return `${bytes || 0} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

function setStatus(el, text, kind = "") {
  el.textContent = text;
  el.className = `status-line${kind ? ` ${kind}` : ""}`;
}

function switchTab(tab) {
  root.querySelectorAll("[data-tab]").forEach((item) => {
    const active = item.dataset.tab === tab;
    item.classList.toggle("is-active", active);
    item.setAttribute("aria-selected", String(active));
  });
  $("#panel-create").hidden = tab !== "create";
  $("#panel-receive").hidden = tab !== "receive";
  $("#panel-stego").hidden = tab !== "stego";
}

root.querySelectorAll("[data-tab]").forEach((btn) =>
  btn.addEventListener("click", () => switchTab(btn.dataset.tab)),
);

async function bootEngine() {
  try {
    const res = await pool.call({ type: "ping" }, [], { workerIndex: 0 });
    if (disposed) return;
    if (!res.ok) throw new Error("Self-test failed");
    engineState.textContent = `QR engine ready · ${pool.size} worker${pool.size === 1 ? "" : "s"}`;
    engineState.closest(".topbar-note")?.classList.add("is-ready");
  } catch (err) {
    if (disposed) return;
    engineState.textContent = "QR engine unavailable";
    console.error("[QRDrop] Worker engine boot failed:", err);
  }
}

async function refreshStorageAndHistory() {
  const est = await estimateStorage();
  if (disposed) return;
  $("#storage-quota-note").textContent = est.supported
    ? `${formatSize(est.usage)} used · ${formatSize(est.available)} free (${est.opfsSupported ? "OPFS + IDB" : "IDB"})`
    : "IndexedDB ready";

  const rows = await listTransfers().catch(() => []);
  if (disposed) return;
  const listEl = $("#history-list");
  if (!rows.length) {
    listEl.innerHTML = `<p class="small-note">No saved offline transfers yet.</p>`;
    return;
  }
  listEl.innerHTML = "";
  for (const row of rows.slice(0, 20)) {
    const item = document.createElement("div");
    item.className = "history-row";
    const left = document.createElement("div");
    const title = document.createElement("div");
    title.textContent = `${row.direction === "create" ? "CREATE" : "RECEIVE"} · ${row.name || row.id}`;
    const meta = document.createElement("div");
    meta.className = "history-meta";
    meta.textContent = `${formatSize(row.originalSize || 0)} · v${row.protoVersion || 1} · ${row.receivedCount ?? row.totalShards ?? 0}/${row.totalShards || "?"} shards${row.encrypted ? " · encrypted" : ""} · ${row.status || "saved"}`;
    left.append(title, meta);

    const actions = document.createElement("div");
    actions.className = "history-actions";
    if (row.direction === "create" && row.spec && row.streamKey) {
      const resumeBtn = document.createElement("button");
      resumeBtn.type = "button";
      resumeBtn.className = "ghost-button";
      resumeBtn.textContent = "Load & export";
      resumeBtn.addEventListener("click", () => restoreCreateTransfer(row));
      actions.append(resumeBtn);
    } else if (row.direction === "receive") {
      const resumeBtn = document.createElement("button");
      resumeBtn.type = "button";
      resumeBtn.className = "ghost-button";
      resumeBtn.textContent = "Resume rebuild";
      resumeBtn.addEventListener("click", () => restoreReceiveTransfer(row));
      actions.append(resumeBtn);
    }
    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "ghost-button is-danger";
    delBtn.textContent = "Delete";
    delBtn.addEventListener("click", async () => {
      await deleteTransfer(row.id);
      await refreshStorageAndHistory();
    });
    actions.append(delBtn);
    item.append(left, actions);
    listEl.append(item);
  }
}

async function restoreCreateTransfer(row) {
  switchTab("create");
  prepared = { spec: row.spec, streamKey: row.streamKey };
  activeCode = 0;
  await showCode(0);
  $("#preview-controls").hidden = false;
  $("#output-actions").hidden = false;
  $("#result-meta").hidden = false;
  $("#result-meta").textContent =
    `${row.spec.totalShards} QRs · v${row.spec.qrVersion} ${row.spec.ecc} · ${row.spec.dataShards} data · ${row.spec.parityPermille / 10}% parity`;
  setStatus(createStatus, `Loaded saved sequence for ${row.name}. Export ZIP64 or browse codes.`, "is-good");
}

async function restoreReceiveTransfer(row) {
  switchTab("receive");
  const indices = await loadChunkIndices(row.id);
  const bitset = new Uint8Array(Math.ceil((row.totalShards || 1) / 8));
  for (const idx of indices) bitset[idx >> 3] |= 1 << (idx & 7);
  receiveState = {
    transferId: row.id,
    meta: {
      protoVersion: row.protoVersion || 1,
      transferId: row.id,
      name: row.name,
      originalSize: row.originalSize,
      storedSize: row.storedSize,
      totalShards: row.totalShards,
      dataShards: row.dataShards,
      shardLen: row.shardLen,
      groupCap: row.groupCap || (row.protoVersion === 2 ? 64 : 32),
      parityPermille: row.parityPermille || 0,
      encrypted: Boolean(row.encrypted),
      fileBlake3: row.fileBlake3,
    },
    bitset,
    received: indices.length,
    duplicates: 0,
    rejected: 0,
    foreign: 0,
    lastError: "",
  };
  updateCoverageUI();
  setStatus(
    receiveStatus,
    `Restored ${indices.length} of ${row.totalShards} shards for ${row.name}. Add missing images or rebuild now.`,
    "is-good",
  );
}

$("#clear-history").addEventListener("click", async () => {
  await clearAllTransfers();
  await refreshStorageAndHistory();
});

// ── Create Tab ──────────────────────────────────────────────────────────────

function buildMetaOptions() {
  const password = $("#create-password").value;
  const reqVersion = Number($("#version-select").value || 0);
  return {
    name: sourceFile?.name || "file.bin",
    mode: $("#mode").value,
    ecc: $("#ecc").value,
    version: reqVersion,
    versionMax: 40,
    versionLock: reqVersion > 0,
    compress: "auto",
    password,
    parityPermille: Number($("#parity").value) * 10,
    transferIdHex: randomHex(16),
    saltHex: password ? randomHex(16) : "",
    blockSize: 256 * 1024,
    groupCap: 64,
  };
}

async function updatePlanEstimate() {
  if (!sourceFile || sourceFile.size === 0 || sourceFile.size > MAX_OFFLINE_BYTES) {
    $("#create-estimate").hidden = true;
    return;
  }
  try {
    const meta = buildMetaOptions();
    const est = await pool.call(
      { type: "plan", meta: { ...meta, originalSize: sourceFile.size } },
      [],
      { workerIndex: 0 },
    );
    const storageInfo = await estimateStorage();
    $("#create-estimate").hidden = false;
    $("#est-size").textContent = formatSize(est.originalSize);
    $("#est-qrs").textContent = `${est.estimatedTotalShards.toLocaleString()} (${est.estimatedDataShards.toLocaleString()} data)`;
    $("#est-layout").textContent = `v${est.qrVersion} ECC-${est.ecc} · ${est.shardLen} B/shard`;
    $("#est-storage").textContent = `${formatSize(est.worstCaseStoredSize)} temp`;

    const warnLines = [...(est.warnings || [])];
    if (storageInfo.supported && storageInfo.available < est.worstCaseStoredSize) {
      warnLines.push(
        `Low browser storage: need ~${formatSize(est.worstCaseStoredSize)} temp space, only ${formatSize(storageInfo.available)} reported free.`,
      );
    }
    if (est.estimatedTotalShards > MAX_SHARE_ASSETS) {
      warnLines.push(
        `Local ZIP64 export supports all ${est.estimatedTotalShards.toLocaleString()} codes. Temporary 1-hour online links cap at ${MAX_SHARE_ASSETS.toLocaleString()} codes.`,
      );
    }
    const warnEl = $("#create-warning");
    if (warnLines.length) {
      warnEl.textContent = warnLines.join(" ");
      warnEl.hidden = false;
    } else {
      warnEl.hidden = true;
    }
  } catch (err) {
    $("#create-estimate").hidden = false;
    $("#create-warning").hidden = false;
    $("#create-warning").textContent = err instanceof Error ? err.message : "Could not estimate plan";
  }
}

function selectFile(file) {
  sourceFile = file || null;
  prepared = null;
  activePreviewData = null;
  $("#output-actions").hidden = true;
  $("#preview-controls").hidden = true;
  $("#result-meta").hidden = true;
  $("#share-result-box").hidden = true;
  $("#create-progress").hidden = true;
  canvas.hidden = true;
  $(".empty-mark").hidden = false;
  $(".qr-stage > p").hidden = false;
  $("#preview-count").textContent = "— / —";
  if (!sourceFile) {
    $("#file-name").textContent = "Drop a file here or browse";
    $("#file-help").textContent = "Processed locally in Web Workers + OPFS. Supports 500+ MiB offline.";
    createButton.disabled = true;
    $("#create-estimate").hidden = true;
    setStatus(createStatus, "Choose a file to begin.");
    return;
  }
  $("#file-name").textContent = sourceFile.name;
  $("#file-help").textContent = `${formatSize(sourceFile.size)} · Ready to process locally`;
  createButton.disabled = sourceFile.size === 0 || sourceFile.size > MAX_OFFLINE_BYTES;
  if (sourceFile.size === 0) setStatus(createStatus, "This file is empty.", "is-error");
  else if (sourceFile.size > MAX_OFFLINE_BYTES) {
    setStatus(createStatus, "File exceeds 4 GiB V2 protocol limit.", "is-error");
  } else {
    setStatus(createStatus, "Plan ready. Click Create QR sequence to prepare locally.", "is-good");
    void updatePlanEstimate();
  }
}

$("#dropzone").addEventListener("click", () => sourceInput.click());
sourceInput.addEventListener("change", () => selectFile(sourceInput.files?.[0]));
const dropzone = $("#dropzone");
dropzone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropzone.classList.add("is-dragging");
});
dropzone.addEventListener("dragleave", () => dropzone.classList.remove("is-dragging"));
dropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropzone.classList.remove("is-dragging");
  selectFile(e.dataTransfer?.files?.[0]);
});

$("#parity").addEventListener("input", (e) => {
  $("#parity-value").textContent = `${e.target.value}%`;
  void updatePlanEstimate();
});
["#mode", "#ecc", "#version-select", "#create-password"].forEach((sel) =>
  $(sel).addEventListener("change", () => void updatePlanEstimate()),
);

async function showCode(index) {
  if (!prepared?.spec) return;
  const total = prepared.spec.totalShards;
  activeCode = ((index % total) + total) % total;
  codeLabel.textContent = `Loading #${activeCode + 1}…`;
  try {
    const rendered = await renderSingleShardPreview(pool, prepared.spec, prepared.streamKey, activeCode);
    activePreviewData = rendered;
    const scale = rendered.width > 120 ? 3 : 5;
    paintBitmap(canvas, rendered.bitmap, rendered.width, scale, "#111815", "#ffffff", 4);
    canvas.hidden = false;
    $(".empty-mark").hidden = true;
    $(".qr-stage > p").hidden = true;
    const pad = String(total).length;
    $("#preview-count").textContent = `${String(activeCode + 1).padStart(pad, "0")} / ${total}`;
    codeLabel.textContent = `Code ${activeCode + 1} of ${total}`;
    jumpInput.max = String(total);
    jumpInput.value = String(activeCode + 1);
  } catch (err) {
    setStatus(createStatus, err instanceof Error ? err.message : "Could not render preview", "is-error");
  }
}

$("#prev-code").addEventListener("click", () => void showCode(activeCode - 1));
$("#next-code").addEventListener("click", () => void showCode(activeCode + 1));
jumpInput.addEventListener("change", () => {
  const n = Number.parseInt(jumpInput.value, 10);
  if (Number.isFinite(n) && n >= 1) void showCode(n - 1);
});

function setCreateBusy(busy, stageText = "") {
  createButton.disabled = busy || !sourceFile || sourceFile.size === 0;
  createButton.classList.toggle("is-loading", busy);
  $("#create-pause").hidden = !busy;
  $("#create-cancel").hidden = !busy;
  $("#create-progress").hidden = !busy && $("#create-bar").style.width === "0%";
  if (stageText) $("#create-stage").textContent = stageText;
}

$("#create-pause").addEventListener("click", () => {
  if (!createPauseGate) return;
  if (createPauseGate.paused) {
    createPauseGate.resume();
    $("#create-pause").textContent = "Pause";
    $("#create-stage").textContent = "Resumed…";
  } else {
    createPauseGate.pause();
    $("#create-pause").textContent = "Resume";
    $("#create-stage").textContent = "Paused";
  }
});

$("#create-cancel").addEventListener("click", () => {
  createAbort?.abort();
  pool.terminateAll();
  setCreateBusy(false);
  $("#create-progress").hidden = true;
  setStatus(createStatus, "Operation cancelled.", "is-error");
});

createButton.addEventListener("click", async () => {
  if (!sourceFile || createButton.disabled) return;
  createAbort = new AbortController();
  createPauseGate = new PauseGate();
  $("#create-pause").textContent = "Pause";
  $("#create-bar").style.width = "0%";
  $("#create-pct").textContent = "0%";
  $("#create-progress-sub").textContent = "Hashing (BLAKE3), compressing (Zstd), and encrypting to OPFS…";
  $("#share-result-box").hidden = true;
  setCreateBusy(true, "Stage 1: Streaming prepare");
  setStatus(createStatus, "Streaming file slices through worker into local OPFS storage…");

  try {
    const meta = buildMetaOptions();
    prepared = await prepareV2Transfer(pool, sourceFile, meta, {
      signal: createAbort.signal,
      onProgress: (p) => {
        $("#create-bar").style.width = `${p.percent}%`;
        $("#create-pct").textContent = `${p.percent}%`;
        $("#create-progress-sub").textContent =
          `${formatSize(p.bytesProcessed)} / ${formatSize(p.bytesTotal)}`;
      },
    });
    const spec = prepared.spec;
    $("#create-bar").style.width = "100%";
    $("#create-pct").textContent = "100%";
    $("#create-stage").textContent = "Sequence prepared";
    $("#create-progress-sub").textContent =
      `Exact total: ${spec.totalShards.toLocaleString()} QR shards · v${spec.qrVersion} ${spec.ecc}`;

    $("#preview-controls").hidden = false;
    $("#output-actions").hidden = false;
    $("#share-online").hidden = spec.totalShards > MAX_SHARE_ASSETS || spec.storedSize > MAX_SHARE_BYTES;
    $("#result-meta").hidden = false;
    $("#result-meta").textContent =
      `${spec.totalShards.toLocaleString()} QR codes · ${spec.dataShards.toLocaleString()} data · ${spec.parityPermille / 10}% RS parity · v${spec.qrVersion} ${spec.ecc}${spec.compressed ? " · Zstd" : ""}${spec.encrypted ? " · Argon2id+XChaCha20" : ""}`;

    await showCode(0);
    await refreshStorageAndHistory();
    setStatus(createStatus, "Prepared in OPFS. Export ZIP64 or preview any shard on demand.", "is-good");
  } catch (err) {
    if (err?.name !== "AbortError") {
      setStatus(createStatus, err instanceof Error ? err.message : "Could not prepare QR sequence.", "is-error");
    }
  } finally {
    setCreateBusy(false);
    createAbort = null;
    createPauseGate = null;
  }
});

$("#download-zip").addEventListener("click", async () => {
  if (!prepared?.spec) return;
  const spec = prepared.spec;
  const format = $("#export-format").value === "png" ? "png" : "svg";
  const btn = $("#download-zip");
  btn.disabled = true;

  let writableStream = null;
  const stem = (spec.name || "qrdrop").replace(/\.[^.]+$/, "").replace(/[^A-Za-z0-9._-]/g, "_") || "qrdrop";
  const suggestedName = `${stem}-qrdrop-codes.zip`;

  if (typeof window.showSaveFilePicker === "function" && !navigator.webdriver) {
    try {
      const handle = await window.showSaveFilePicker({
        suggestedName,
        types: [{ description: "ZIP64 archive", accept: { "application/zip": [".zip"] } }],
      });
      writableStream = await handle.createWritable();
    } catch (pickerErr) {
      if (pickerErr?.name === "AbortError") {
        btn.disabled = false;
        return;
      }
      // Fall through cleanly to OPFS-backed streaming archive
      writableStream = null;
    }
  }

  createAbort = new AbortController();
  createPauseGate = new PauseGate();
  $("#create-pause").textContent = "Pause";
  $("#create-progress").hidden = false;
  $("#create-bar").style.width = "0%";
  $("#create-pct").textContent = "0%";
  setCreateBusy(true, `Stage 2: Streaming ZIP64 (${format.toUpperCase()})`);
  setStatus(createStatus, `Rendering ${spec.totalShards.toLocaleString()} QR codes into streaming ZIP64…`);

  try {
    const out = await exportV2Zip64(pool, spec, prepared.streamKey, {
      format,
      writableStream,
      signal: createAbort.signal,
      pauseGate: createPauseGate,
      onProgress: (p) => {
        $("#create-bar").style.width = `${p.percent}%`;
        $("#create-pct").textContent = `${p.percent}%`;
        $("#create-progress-sub").textContent =
          `${p.generatedShards.toLocaleString()} / ${p.totalShards.toLocaleString()} QR codes written`;
      },
    });
    if (!out.streamedDirect && out.file) {
      downloadBlob(out.file, out.filename);
    }
    setStatus(
      createStatus,
      `ZIP64 exported (${out.entryCount.toLocaleString()} entries, ${formatSize(out.totalBytes)}).`,
      "is-good",
    );
  } catch (err) {
    if (err?.name !== "AbortError") {
      setStatus(createStatus, err instanceof Error ? err.message : "ZIP64 export failed.", "is-error");
    }
  } finally {
    btn.disabled = false;
    setCreateBusy(false);
    createAbort = null;
    createPauseGate = null;
  }
});

$("#download-single").addEventListener("click", async () => {
  if (!activePreviewData) return;
  const idxLabel = String(activeCode + 1).padStart(4, "0");
  if ($("#export-format").value === "png") {
    const png = await bitmapToPng1Bit(activePreviewData.bitmap, activePreviewData.width, 4, 4);
    downloadBytes(png, `qrdrop-${idxLabel}.png`, "image/png");
  } else {
    downloadBytes(new TextEncoder().encode(activePreviewData.svgText), `qrdrop-${idxLabel}.svg`, "image/svg+xml");
  }
});

// ── Explicit Temporary 1-Hour Online Share Upload ────────────────────────────

$("#share-online").addEventListener("click", async () => {
  if (!prepared?.spec) return;
  const spec = prepared.spec;
  if (spec.totalShards > MAX_SHARE_ASSETS || spec.storedSize > MAX_SHARE_BYTES) {
    setStatus(
      createStatus,
      `Online temporary shares cap at ${MAX_SHARE_ASSETS} codes / 128 MB. Use local ZIP64 export for larger transfers.`,
      "is-error",
    );
    return;
  }

  const shareBtn = $("#share-online");
  shareBtn.disabled = true;
  setCreateBusy(true, "Uploading 1-hour temporary online share");
  setStatus(createStatus, "Rendering PNG codes and uploading to temporary 1-hour share…");

  try {
    const reader = await openTempReader(prepared.streamKey);
    const enc = new TextEncoder();
    const manifest = {
      format: "qrdrop-archive",
      protocolVersion: 2,
      transferId: spec.transferIdHex,
      fileName: spec.name,
      originalSize: spec.originalSize,
      storedSize: spec.storedSize,
      dataShards: spec.dataShards,
      totalShards: spec.totalShards,
      encrypted: spec.encrypted,
      fileBlake3: spec.fileBlake3Hex,
    };

    const initRes = await fetch("/api/shares/init", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        qrType: spec.mode === "single" ? "single" : "multi",
        fileName: spec.name,
        fileSize: spec.originalSize,
        qrCount: spec.totalShards,
        protocolVersion: 2,
        totalAssets: spec.totalShards,
        manifest,
      }),
    });
    const initData = await initRes.json();
    if (!initRes.ok) throw new Error(initData.error || "Could not initialize online share");

    let cursor = 0;
    let dataCursor = 0;
    let uploaded = 0;

    try {
      for (const [d, p] of spec.plan) {
        const slice = await reader.readSlice(dataCursor, d * spec.shardLen);
        dataCursor += d * spec.shardLen;
        const shards = await pool.call(
          {
            type: "rs-encode-group",
            spec,
            gdata: d,
            gparity: p,
            startIndex: cursor,
            dataBytes: slice.buffer,
            renderBitmaps: false,
          },
          [slice.buffer],
          { workerIndex: 0 },
        );
        cursor += d + p;

        const rendered = await pool.call(
          {
            type: "render-batch",
            format: "png",
            items: shards.map((s) => ({
              index: s.index,
              version: s.version,
              ecc: s.ecc,
              payload: s.payload,
            })),
          },
          shards.map((s) => s.payload),
          { workerIndex: 0 },
        );

        // Send in <= 6 MB HTTP chunks using binary chunk framing
        let batch = [];
        let batchBytes = 5;
        const flushChunk = async () => {
          if (!batch.length) return;
          const buf = new Uint8Array(batchBytes);
          const v = new DataView(buf.buffer);
          buf[0] = 1;
          v.setUint32(1, batch.length, true);
          let o = 5;
          for (const it of batch) {
            v.setUint32(o, it.seq, true);
            buf[o + 4] = 1; // PNG
            v.setUint16(o + 5, it.nameBytes.length, true);
            buf.set(it.nameBytes, o + 7);
            o += 7 + it.nameBytes.length;
            v.setUint32(o, it.bytes.length, true);
            buf.set(it.bytes, o + 4);
            o += 4 + it.bytes.length;
          }
          const res = await fetch(initData.chunkEndpoint, {
            method: "POST",
            headers: { "content-type": "application/octet-stream" },
            body: buf,
          });
          if (!res.ok) {
            const errJson = await res.json().catch(() => ({}));
            throw new Error(errJson.error || "Chunk upload failed");
          }
          uploaded += batch.length;
          const pct = Math.round((uploaded / spec.totalShards) * 100);
          $("#create-bar").style.width = `${pct}%`;
          $("#create-pct").textContent = `${pct}%`;
          $("#create-progress-sub").textContent = `${uploaded} / ${spec.totalShards} assets uploaded`;
          batch = [];
          batchBytes = 5;
        };

        for (const item of rendered) {
          const bytes = new Uint8Array(item.bytes);
          const nameBytes = enc.encode(`qr-${String(item.index + 1).padStart(4, "0")}.png`);
          const recLen = 4 + 1 + 2 + nameBytes.length + 4 + bytes.length;
          if (batch.length >= 64 || batchBytes + recLen > 6 * 1024 * 1024) {
            await flushChunk();
          }
          batch.push({ seq: item.index, nameBytes, bytes });
          batchBytes += recLen;
        }
        await flushChunk();
      }
    } finally {
      await reader.close();
    }

    const finRes = await fetch(initData.finalizeEndpoint, { method: "POST" });
    const finData = await finRes.json();
    if (!finRes.ok) throw new Error(finData.error || "Could not finalize share");

    const fullUrl = new URL(finData.path, window.location.origin).href;
    $("#share-result-box").hidden = false;
    $("#share-link-input").value = fullUrl;
    $("#open-share-link").href = finData.path;
    $("#share-link-meta").textContent =
      `${finData.assetCount} codes uploaded · expires ${new Date(finData.expiresAt).toLocaleTimeString()}`;
    setStatus(createStatus, "1-hour temporary share link ready.", "is-good");
  } catch (err) {
    setStatus(createStatus, err instanceof Error ? err.message : "Share upload failed.", "is-error");
  } finally {
    shareBtn.disabled = false;
    setCreateBusy(false);
  }
});

$("#copy-share-link").addEventListener("click", async () => {
  const val = $("#share-link-input").value;
  if (!val) return;
  await navigator.clipboard?.writeText(val).catch(() => undefined);
  $("#copy-share-link").textContent = "Copied";
  setTimeout(() => {
    $("#copy-share-link").textContent = "Copy";
  }, 1800);
});

// ── Receive Tab ─────────────────────────────────────────────────────────────

const imageInput = $("#qr-images");
$("#pick-images").addEventListener("click", () => imageInput.click());

function updateCoverageUI() {
  const covBox = $("#receive-coverage");
  if (!receiveState?.meta) {
    covBox.hidden = true;
    $("#rebuild-button").disabled = true;
    return;
  }
  const cov = computeCoverage(receiveState);
  covBox.hidden = false;
  const missingNote =
    cov.missingGroups === 0
      ? cov.missingCount > 0
        ? `Missing ${cov.missingCount} shard(s), recoverable via RS parity.`
        : "Complete — zero missing shards."
      : `${cov.missingGroups} RS group(s) still missing shards (sample: ${cov.missingSample.map((n) => n + 1).join(", ")}${cov.missingCount > cov.missingSample.length ? "…" : ""}).`;

  covBox.textContent =
    `${receiveState.meta.name} (${formatSize(receiveState.meta.originalSize)}) · v${receiveState.meta.protoVersion || 1}\n` +
    `Received ${cov.received}/${cov.totalShards} shards (${cov.dataShards} data needed) · Duplicates: ${receiveState.duplicates} · Rejected: ${receiveState.rejected}\n` +
    missingNote;

  $("#rebuild-button").disabled = !cov.ready;
}

function setReceiveBusy(busy, stageText = "") {
  $("#pick-images").disabled = busy;
  $("#receive-pause").hidden = !busy;
  $("#receive-cancel").hidden = !busy;
  $("#receive-progress").hidden = !busy && $("#receive-bar").style.width === "0%";
  if (stageText) $("#receive-stage").textContent = stageText;
}

$("#receive-pause").addEventListener("click", () => {
  if (!receivePauseGate) return;
  if (receivePauseGate.paused) {
    receivePauseGate.resume();
    $("#receive-pause").textContent = "Pause";
    $("#receive-stage").textContent = "Resumed scanning…";
  } else {
    receivePauseGate.pause();
    $("#receive-pause").textContent = "Resume";
    $("#receive-stage").textContent = "Paused";
  }
});

$("#receive-cancel").addEventListener("click", () => {
  receiveAbort?.abort();
  pool.terminateAll();
  setReceiveBusy(false);
  setStatus(receiveStatus, "Scanning cancelled. Scanned shards remain saved in IndexedDB.", "is-error");
});

async function handleReceiveInputFiles(files, keepExistingState = false) {
  if (!files?.length) return;
  receiveAbort = new AbortController();
  receivePauseGate = new PauseGate();
  $("#receive-pause").textContent = "Pause";
  $("#receive-bar").style.width = "0%";
  $("#receive-pct").textContent = "0%";
  setReceiveBusy(true, "Importing & decoding QR codes");
  setStatus(receiveStatus, `Processing ${files.length} selected file(s) in Web Workers…`);

  try {
    const out = await importReceiveFiles(pool, files, {
      resumeState: keepExistingState ? receiveState : null,
      signal: receiveAbort.signal,
      pauseGate: receivePauseGate,
      onProgress: (p) => {
        $("#receive-bar").style.width = `${p.percent}%`;
        $("#receive-pct").textContent = `${p.percent}%`;
        $("#receive-progress-sub").textContent =
          `Decoded ${p.processedImages}/${p.totalImages} images · ${p.received} shards stored (${p.duplicates} dupes, ${p.rejected} skipped)`;
      },
    });
    receiveState = out.state;
    updateCoverageUI();
    await refreshStorageAndHistory();
    if (!receiveState.meta) {
      setStatus(receiveStatus, receiveState.lastError || "No valid QRDrop codes found.", "is-error");
    } else if (out.coverage.ready) {
      setStatus(
        receiveStatus,
        `Ready to rebuild ${receiveState.meta.name} (${out.coverage.received}/${out.coverage.totalShards} shards).`,
        "is-good",
      );
    } else {
      setStatus(
        receiveStatus,
        `Stored ${out.coverage.received} shards; more shards needed for ${out.coverage.missingGroups} RS group(s).`,
        "is-error",
      );
    }
  } catch (err) {
    if (err?.name !== "AbortError") {
      setStatus(receiveStatus, err instanceof Error ? err.message : "Could not read files.", "is-error");
    }
  } finally {
    setReceiveBusy(false);
    receiveAbort = null;
    receivePauseGate = null;
  }
}

imageInput.addEventListener("change", () => {
  const files = [...(imageInput.files || [])];
  if (files.length) void handleReceiveInputFiles(files, Boolean(receiveState));
});

$("#rebuild-button").addEventListener("click", async () => {
  if (!receiveState?.meta) return;
  const btn = $("#rebuild-button");
  btn.disabled = true;
  btn.classList.add("is-loading");
  setReceiveBusy(true, "Reconstructing & verifying BLAKE3");
  receiveAbort = new AbortController();
  $("#receive-bar").style.width = "0%";
  $("#receive-pct").textContent = "0%";

  try {
    const res = await rebuildTransferStream(pool, receiveState.meta, $("#receive-password").value, {
      signal: receiveAbort.signal,
      onProgress: (p) => {
        $("#receive-bar").style.width = `${p.percent}%`;
        $("#receive-pct").textContent = `${p.percent}%`;
        $("#receive-progress-sub").textContent = `Reconstructed group ${p.groupsDone} / ${p.groupsTotal}`;
      },
    });
    if (res.status === "file" && res.file) {
      downloadBlob(res.file, res.name);
      setStatus(
        receiveStatus,
        `File rebuilt & BLAKE3-verified: ${res.name} (${formatSize(res.size)} · hash ${res.blake3.slice(0, 12)}…).`,
        "is-good",
      );
    } else if (res.status === "need") {
      setStatus(
        receiveStatus,
        `Need more shards (${res.missing?.length || "some"} missing). Add remaining QR images.`,
        "is-error",
      );
    } else {
      setStatus(receiveStatus, res.message || "Could not rebuild file.", "is-error");
    }
  } catch (err) {
    setStatus(receiveStatus, err instanceof Error ? err.message : "Rebuild failed.", "is-error");
    btn.disabled = false;
  } finally {
    btn.classList.remove("is-loading");
    setReceiveBusy(false);
    receiveAbort = null;
    updateCoverageUI();
  }
});

// ── /s/:token Temporary Share Viewer ────────────────────────────────────────

async function initSharedRouteIfPresent() {
  const match = window.location.pathname.match(/^\/s\/([A-Za-z0-9_-]{43})$/);
  if (!match) return;
  const token = match[1];
  const panel = $("#shared-view-panel");
  panel.hidden = false;
  const bundleUrl = `/api/shares/${token}/bundle`;
  $("#shared-download-bundle").href = bundleUrl;

  try {
    const res = await fetch(`/api/shares/${token}`);
    const data = await res.json();
    if (!res.ok) {
      $("#shared-title").textContent = res.status === 410 ? "This temporary share has expired" : "Share unavailable";
      setStatus($("#shared-status"), data.error || "Not found", "is-error");
      $("#shared-download-bundle").hidden = true;
      $("#shared-import-rebuild").hidden = true;
      return;
    }

    $("#shared-title").textContent = `${data.fileName} (${formatSize(data.fileSize)})`;
    $("#shared-meta").textContent =
      `Protocol v${data.protocolVersion || 1} · ${data.qrCount} QR codes · expires ${new Date(data.expiresAt).toLocaleTimeString()}`;

    const grid = $("#shared-assets-grid");
    grid.innerHTML = "";
    for (const asset of (data.assets || []).slice(0, 60)) {
      const card = document.createElement("div");
      card.className = "shared-asset-card";
      if (asset.ext === "png" || asset.ext === "svg") {
        const img = document.createElement("img");
        img.loading = "lazy";
        img.alt = `QR code #${asset.sequence + 1}`;
        img.src = `/api/shares/${token}/assets/${asset.sequence}?inline=1`;
        card.append(img);
      }
      const cap = document.createElement("span");
      cap.textContent = `#${asset.sequence + 1}`;
      card.append(cap);
      grid.append(card);
    }
    if ((data.assets?.length || 0) > 60) {
      setStatus($("#shared-status"), `Showing first 60 previews; download ZIP bundle for all ${data.assets.length} codes.`);
    }

    $("#shared-import-rebuild").addEventListener("click", async () => {
      try {
        setStatus($("#shared-status"), "Downloading bundle into local Rebuild tool…");
        const bundleRes = await fetch(bundleUrl);
        if (!bundleRes.ok) throw new Error("Could not download bundle");
        const blob = await bundleRes.blob();
        const file = new File([blob], `${data.fileName}-qrs.zip`, { type: "application/zip" });
        switchTab("receive");
        receiveState = null;
        await handleReceiveInputFiles([file], false);
      } catch (err) {
        setStatus($("#shared-status"), err instanceof Error ? err.message : "Import failed", "is-error");
      }
    });
  } catch (err) {
    setStatus($("#shared-status"), err instanceof Error ? err.message : "Could not load share", "is-error");
  }
}

// ── Steganography Tab (Rust WASM QST1 Single PNG + QST2 Multi-PNG ZIP64) ─

let stegoCoverFile = null;
let stegoCoverInfo = null;
let stegoSecretFile = null;
let stegoOutputBlob = null;
let stegoOutputName = "qrdrop-stego.png";
let stegoPreviewUrl = null;
let stegoInspectResult = null;
let stegoEmbedAbort = null;
let stegoEmbedPauseGate = null;
let stegoExtractAbort = null;

function setStegoPreview(blob, badgeText) {
  if (stegoPreviewUrl) {
    URL.revokeObjectURL(stegoPreviewUrl);
    stegoPreviewUrl = null;
  }
  const img = $("#stego-preview-img");
  if (!blob) {
    img.hidden = true;
    img.removeAttribute("src");
    $("#stego-empty-mark").hidden = false;
    $("#stego-stage-hint").hidden = false;
    $("#stego-preview-badge").textContent = "—";
    return;
  }
  stegoPreviewUrl = URL.createObjectURL(blob);
  img.src = stegoPreviewUrl;
  img.hidden = false;
  $("#stego-empty-mark").hidden = true;
  $("#stego-stage-hint").hidden = true;
  $("#stego-preview-badge").textContent = badgeText || "PNG";
}

function getCurrentStegoPlan() {
  if (!stegoCoverInfo) return null;
  return computeStegoPlan(stegoCoverInfo, stegoSecretFile, {
    password: $("#stego-embed-password").value,
    bpc: Number($("#stego-bpc").value || 0),
    compress: $("#stego-compress").value,
    coverFit: $("#stego-cover-fit").value,
  });
}

function setStegoEmbedBusy(busy, stageText = "") {
  $("#stego-embed-button").disabled = busy;
  $("#stego-pause").hidden = !busy;
  $("#stego-cancel").hidden = !busy;
  $("#stego-progress").hidden = !busy && $("#stego-bar").style.width === "0%";
  if (stageText) $("#stego-stage").textContent = stageText;
}

function updateStegoFitUI() {
  const estBox = $("#stego-estimate");
  const warnEl = $("#stego-warning");
  const btn = $("#stego-embed-button");
  const btnLabel = btn.querySelector("span");
  if (!stegoCoverInfo) {
    estBox.hidden = true;
    btn.disabled = true;
    if (btnLabel) btnLabel.textContent = "Hide file in image (PNG)";
    return;
  }

  const plan = getCurrentStegoPlan();
  estBox.hidden = false;
  const origDims = `${stegoCoverInfo.origWidth}×${stegoCoverInfo.origHeight}`;
  const targetDims = `${plan.targetWidth}×${plan.targetHeight}`;
  $("#stego-est-dims").textContent = plan.scaled ? `${origDims} → ${targetDims}` : targetDims;
  $("#stego-est-secret").textContent = stegoSecretFile ? formatSize(stegoSecretFile.size) : "—";

  const showCap1 = plan.coverFit === "auto" && plan.mode === "single" ? plan.maxSingleCap1 : plan.baseCap1;
  const showCap2 = plan.coverFit === "auto" && plan.mode === "single" ? plan.maxSingleCap2 : plan.baseCap2;
  $("#stego-est-cap1").textContent =
    plan.coverFit === "auto" ? `${formatSize(plan.baseCap1)} (up to ${formatSize(plan.maxSingleCap1)} auto)` : formatSize(showCap1);
  $("#stego-est-cap2").textContent =
    plan.coverFit === "auto" ? `${formatSize(plan.baseCap2)} (up to ${formatSize(plan.maxSingleCap2)}/PNG)` : formatSize(showCap2);
  $("#stego-est-plan").textContent = !stegoSecretFile
    ? "Choose a secret file"
    : plan.mode === "pack"
      ? `${plan.totalParts.toLocaleString()} lossless PNGs in ZIP64 (QST2)`
      : "1 lossless PNG (QST1)";

  if (btnLabel) {
    btnLabel.textContent = plan.mode === "pack" ? "Hide in multi-PNG ZIP64 pack" : "Hide file in image (PNG)";
  }

  const warnings = [];
  if (stegoCoverInfo.hasTransparency) {
    warnings.push("Transparent cover pixels detected: alpha will be flattened to opaque RGB24 PNG so browser PNG writers never destroy LSBs.");
  }
  const origPx = (stegoCoverInfo.origWidth || stegoCoverInfo.width) * (stegoCoverInfo.origHeight || stegoCoverInfo.height);
  if (origPx > 16_000_000) {
    warnings.push(
      `Ultra-high-res cover (${(origPx / 1_000_000).toFixed(1)} MP) auto-scaled to ${targetDims} cleanly so memory stays bounded.`,
    );
  }
  if (stegoSecretFile) {
    if (stegoSecretFile.size === 0) {
      warnings.push("Secret file is empty.");
    } else if (plan.blockedReason) {
      warnings.push(plan.blockedReason);
    }
  }
  if (warnings.length) {
    warnEl.textContent = warnings.join(" ");
    warnEl.hidden = false;
  } else {
    warnEl.hidden = true;
  }
  btn.disabled = !stegoCoverFile || !stegoSecretFile || stegoSecretFile.size === 0 || Boolean(plan.blockedReason);
}

async function loadStegoCover(file) {
  stegoCoverFile = file || null;
  stegoCoverInfo = null;
  stegoOutputBlob = null;
  $("#stego-output-actions").hidden = true;
  $("#stego-result-meta").hidden = true;
  $("#stego-bar").style.width = "0%";
  $("#stego-progress").hidden = true;

  if (!file) {
    $("#stego-cover-name").textContent = "Drop cover image or browse";
    setStegoPreview(null);
    updateStegoFitUI();
    return;
  }
  $("#stego-cover-name").textContent = `${file.name} (${formatSize(file.size)})`;
  setStatus($("#stego-embed-status"), "Measuring lossless RGB capacity in Rust WASM…");
  setStegoPreview(file, "COVER");

  try {
    const res = await pool.call(
      {
        type: "stego-probe-cover",
        coverFile: file,
        coverMime: file.type || "image/png",
        coverName: file.name || "",
        nameLen: new TextEncoder().encode(stegoSecretFile?.name || "secret.bin").length,
        encrypted: Boolean($("#stego-embed-password").value),
      },
      [],
      { workerIndex: 0 },
    );
    if (disposed) return;
    stegoCoverInfo = res;
    updateStegoFitUI();
    const plan = getCurrentStegoPlan();
    const origLabel = `${res.origWidth}×${res.origHeight}`;
    const note =
      res.origWidth !== res.width || res.origHeight !== res.height
        ? `Cover ${origLabel} prepared as ${res.width}×${res.height}`
        : `Cover ${origLabel}`;
    setStatus(
      $("#stego-embed-status"),
      `${note} — fits up to ${formatSize(plan.maxSingleCap2)} in 1 PNG, or any size via multi-PNG ZIP64 pack.`,
      "is-good",
    );
  } catch (err) {
    if (disposed) return;
    setStatus($("#stego-embed-status"), err instanceof Error ? err.message : "Could not read cover image.", "is-error");
    updateStegoFitUI();
  }
}

$("#stego-cover-drop").addEventListener("click", () => $("#stego-cover-file").click());
$("#stego-cover-file").addEventListener("change", () => void loadStegoCover($("#stego-cover-file").files?.[0]));
const stegoCoverDrop = $("#stego-cover-drop");
stegoCoverDrop.addEventListener("dragover", (e) => {
  e.preventDefault();
  stegoCoverDrop.classList.add("is-dragging");
});
stegoCoverDrop.addEventListener("dragleave", () => stegoCoverDrop.classList.remove("is-dragging"));
stegoCoverDrop.addEventListener("drop", (e) => {
  e.preventDefault();
  stegoCoverDrop.classList.remove("is-dragging");
  void loadStegoCover(e.dataTransfer?.files?.[0]);
});

$("#stego-gen-cover").addEventListener("click", async () => {
  const w = 1280;
  const h = 800;
  const c = document.createElement("canvas");
  c.width = w;
  c.height = h;
  const ctx = c.getContext("2d");
  const grad = ctx.createLinearGradient(0, 0, w, h);
  grad.addColorStop(0, "#14222b");
  grad.addColorStop(0.5, "#1f3c38");
  grad.addColorStop(1, "#2a4a2b");
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, w, h);
  for (let i = 0; i < 42; i += 1) {
    ctx.beginPath();
    ctx.strokeStyle = i % 3 === 0 ? "rgba(194,249,112,0.16)" : "rgba(231,226,214,0.09)";
    ctx.lineWidth = (i % 4) + 1;
    ctx.arc(w * (0.2 + ((i * 19) % 70) / 100), h * (0.15 + ((i * 23) % 75) / 100), 40 + i * 11, 0, Math.PI * 2);
    ctx.stroke();
  }
  const blob = await new Promise((resolve) => c.toBlob(resolve, "image/png"));
  if (!blob) return;
  const coverFile = new File([blob], "qrdrop-cover-1280x800.png", { type: "image/png" });
  await loadStegoCover(coverFile);
});

$("#stego-secret-pick").addEventListener("click", () => $("#stego-secret-file").click());
$("#stego-secret-file").addEventListener("change", () => {
  stegoSecretFile = $("#stego-secret-file").files?.[0] || null;
  $("#stego-secret-meta").textContent = stegoSecretFile
    ? `${stegoSecretFile.name} (${formatSize(stegoSecretFile.size)})`
    : "No file chosen";
  updateStegoFitUI();
});

["#stego-bpc", "#stego-compress", "#stego-cover-fit"].forEach((sel) =>
  $(sel).addEventListener("change", () => updateStegoFitUI()),
);
$("#stego-embed-password").addEventListener("input", () => updateStegoFitUI());

$("#stego-pause").addEventListener("click", () => {
  if (!stegoEmbedPauseGate) return;
  if (stegoEmbedPauseGate.paused) {
    stegoEmbedPauseGate.resume();
    $("#stego-pause").textContent = "Pause";
    $("#stego-stage").textContent = "Resumed stego encoding…";
  } else {
    stegoEmbedPauseGate.pause();
    $("#stego-pause").textContent = "Resume";
    $("#stego-stage").textContent = "Paused";
  }
});

$("#stego-cancel").addEventListener("click", () => {
  stegoEmbedAbort?.abort();
  pool.terminateAll();
  setStegoEmbedBusy(false);
  setStatus($("#stego-embed-status"), "Stego generation cancelled.", "is-error");
});

$("#stego-embed-button").addEventListener("click", async () => {
  if (!stegoCoverFile || !stegoSecretFile || !stegoCoverInfo) return;
  const btn = $("#stego-embed-button");
  btn.classList.add("is-loading");
  stegoEmbedAbort = new AbortController();
  stegoEmbedPauseGate = new PauseGate();
  $("#stego-pause").textContent = "Pause";
  $("#stego-bar").style.width = "0%";
  $("#stego-pct").textContent = "0%";
  $("#stego-progress-sub").textContent = "";
  setStegoEmbedBusy(true, "Preparing stego output");
  setStatus($("#stego-embed-status"), "Encoding payload across lossless RGB LSB channels in Rust WASM…");

  try {
    const out = await exportStegoPackage(
      pool,
      stegoCoverFile,
      stegoSecretFile,
      {
        password: $("#stego-embed-password").value,
        compress: $("#stego-compress").value,
        bpc: Number($("#stego-bpc").value || 0),
        coverFit: $("#stego-cover-fit").value,
        coverInfo: stegoCoverInfo,
      },
      {
        signal: stegoEmbedAbort.signal,
        pauseGate: stegoEmbedPauseGate,
        onProgress: (p) => {
          $("#stego-bar").style.width = `${p.percent || 0}%`;
          $("#stego-pct").textContent = `${p.percent || 0}%`;
          if (p.detail) $("#stego-progress-sub").textContent = p.detail;
        },
      },
    );
    if (disposed) return;

    stegoOutputBlob = out.blob;
    stegoOutputName = out.fileName;
    $("#stego-output-actions").hidden = false;
    $("#stego-result-meta").hidden = false;

    if (out.kind === "single") {
      setStegoPreview(out.blob, `${out.info.bpc} BPC`);
      $("#stego-download-png").innerHTML = 'Download stego PNG <span>↓</span>';
      $("#stego-result-meta").textContent =
        `Hidden ${out.info.name} (${formatSize(out.info.originalSize)}) → ${out.info.width}×${out.info.height} RGB24 PNG · ${out.info.bpc} bit/ch (${out.info.utilizationPct}% used)${out.info.compressed ? " · Zstd" : ""}${out.info.encrypted ? " · Argon2id+XChaCha20" : ""} · BLAKE3 ${out.info.fileBlake3Hex.slice(0, 12)}…`;
      downloadBlob(out.blob, out.fileName);
      setStatus(
        $("#stego-embed-status"),
        `Hidden & exported ${out.fileName} (${formatSize(out.blob.size)}). Share as lossless PNG (avoid lossy JPEG re-save).`,
        "is-good",
      );
    } else {
      setStegoPreview(stegoCoverFile, `${out.totalParts} PNGs`);
      $("#stego-download-png").innerHTML = 'Download ZIP64 pack <span>↓</span>';
      $("#stego-result-meta").textContent =
        `Hidden ${out.name} (${formatSize(out.originalSize)}) → ${out.totalParts.toLocaleString()} lossless ${out.width}×${out.height} PNGs in ZIP64 · ${out.bpc} bit/ch${out.compressed ? " · Zstd" : ""}${out.encrypted ? " · Argon2id+XChaCha20" : ""} · BLAKE3 ${out.fileBlake3Hex.slice(0, 12)}…`;
      downloadBlob(out.blob, out.fileName);
      setStatus(
        $("#stego-embed-status"),
        `Hidden across ${out.totalParts.toLocaleString()} PNGs in ${out.fileName} (${formatSize(out.blob.size)}).`,
        "is-good",
      );
    }
  } catch (err) {
    if (disposed) return;
    if (err?.name !== "AbortError") {
      setStatus($("#stego-embed-status"), err instanceof Error ? err.message : "Stego embed failed.", "is-error");
    }
  } finally {
    btn.classList.remove("is-loading");
    setStegoEmbedBusy(false);
    stegoEmbedAbort = null;
    stegoEmbedPauseGate = null;
    updateStegoFitUI();
  }
});

$("#stego-download-png").addEventListener("click", () => {
  if (stegoOutputBlob) downloadBlob(stegoOutputBlob, stegoOutputName);
});

async function inspectStegoFiles(fileList, displayLabel) {
  const files = Array.from(fileList || []).filter(Boolean);
  stegoInspectResult = null;
  const detBox = $("#stego-detected-box");
  const extractBtn = $("#stego-extract-button");
  const progCard = $("#stego-extract-progress");
  detBox.hidden = true;
  extractBtn.disabled = true;

  if (!files.length) {
    $("#stego-extract-file-name").textContent = "Single PNG, multi-PNG parts, or ZIP64";
    progCard.hidden = true;
    return;
  }
  const label = displayLabel || (files.length === 1 ? `${files[0].name} (${formatSize(files[0].size)})` : `${files.length} files selected`);
  $("#stego-extract-file-name").textContent = label;
  $("#stego-extract-bar").style.width = "0%";
  $("#stego-extract-pct").textContent = "0%";
  $("#stego-extract-stage").textContent = "Inspecting stego images";
  $("#stego-extract-progress-sub").textContent = "";
  progCard.hidden = files.length === 1 && !/\.zip$/i.test(files[0].name || "");
  setStatus($("#stego-extract-status"), "Inspecting lossless RGB LSB channels for QRDrop QST1 / QST2 payload…");

  if (files.length === 1 && !/\.zip$/i.test(files[0].name || "") && files[0].type !== "application/zip") {
    setStegoPreview(files[0], "INSPECT");
  }

  stegoExtractAbort?.abort();
  stegoExtractAbort = new AbortController();

  try {
    const inspected = await inspectStegoSources(pool, files, {
      signal: stegoExtractAbort.signal,
      onProgress: (p) => {
        progCard.hidden = false;
        $("#stego-extract-bar").style.width = `${p.percent || 0}%`;
        $("#stego-extract-pct").textContent = `${p.percent || 0}%`;
        $("#stego-extract-progress-sub").textContent = `Inspected ${p.done} / ${p.total} PNG(s)…`;
      },
    });
    if (disposed) return;

    stegoInspectResult = inspected;
    if (inspected.previewBlob) {
      setStegoPreview(inspected.previewBlob, inspected.kind === "pack" ? `${inspected.totalParts} PNGs` : "INSPECT");
    }

    const info = inspected.info;
    detBox.hidden = false;
    if (inspected.kind === "single") {
      detBox.textContent =
        `Detected hidden file (QST1): ${info.name} (${formatSize(info.originalSize)})\n` +
        `${info.width}×${info.height} · ${info.bpc} bit/ch${info.compressed ? " · Zstd" : ""}${info.encrypted ? " · Passphrase locked (Argon2id)" : " · Unencrypted"} · BLAKE3 ${info.fileBlake3Hex.slice(0, 12)}…`;
      extractBtn.disabled = false;
      setStatus(
        $("#stego-extract-status"),
        info.encrypted
          ? `Found encrypted file "${info.name}". Enter passphrase and click Extract.`
          : `Ready to extract "${info.name}" (${formatSize(info.originalSize)}).`,
        "is-good",
      );
    } else {
      const missingText = inspected.ready
        ? "All parts present."
        : `Missing ${inspected.missingIndices.length} part(s): #${inspected.missingIndices
            .slice(0, 10)
            .map((n) => n + 1)
            .join(", ")}${inspected.missingIndices.length > 10 ? "…" : ""}`;
      detBox.textContent =
        `Detected QST2 stego pack: ${info.name} (${formatSize(info.originalSize)})\n` +
        `Parts: ${inspected.foundParts}/${inspected.totalParts} (${info.width}×${info.height}, ${info.bpc} bit/ch)${info.encrypted ? " · Argon2id locked" : " · Unencrypted"} · BLAKE3 ${info.fileBlake3Hex.slice(0, 12)}…\n` +
        missingText;
      extractBtn.disabled = !inspected.ready;
      setStatus(
        $("#stego-extract-status"),
        inspected.ready
          ? info.encrypted
            ? `All ${inspected.totalParts} parts loaded. Enter passphrase and click Extract.`
            : `All ${inspected.totalParts} parts ready to rebuild "${info.name}" (${formatSize(info.originalSize)}).`
          : `Found ${inspected.foundParts}/${inspected.totalParts} parts; provide the complete ZIP64 pack or all PNG parts.`,
        inspected.ready ? "is-good" : "is-error",
      );
    }
  } catch (err) {
    if (disposed) return;
    if (err?.name !== "AbortError") {
      setStatus($("#stego-extract-status"), err instanceof Error ? err.message : "No hidden file found.", "is-error");
    }
  } finally {
    progCard.hidden = true;
    stegoExtractAbort = null;
  }
}

$("#stego-test-extract").addEventListener("click", () => {
  if (!stegoOutputBlob) return;
  const f = new File([stegoOutputBlob], stegoOutputName, {
    type: stegoOutputBlob.type || (stegoOutputName.endsWith(".zip") ? "application/zip" : "image/png"),
  });
  void inspectStegoFiles([f], `${stegoOutputName} (${formatSize(f.size)})`);
});

$("#stego-extract-pick").addEventListener("click", () => $("#stego-extract-file").click());
$("#stego-extract-file").addEventListener("change", () => {
  const files = [...($("#stego-extract-file").files || [])];
  if (files.length) void inspectStegoFiles(files);
});

$("#stego-extract-button").addEventListener("click", async () => {
  if (!stegoInspectResult) return;
  const btn = $("#stego-extract-button");
  const progCard = $("#stego-extract-progress");
  btn.disabled = true;
  btn.classList.add("is-loading");
  stegoExtractAbort = new AbortController();
  $("#stego-extract-bar").style.width = "0%";
  $("#stego-extract-pct").textContent = "0%";
  $("#stego-extract-stage").textContent = "Extracting & verifying";
  $("#stego-extract-progress-sub").textContent = "";
  if (stegoInspectResult.kind === "pack") progCard.hidden = false;
  setStatus($("#stego-extract-status"), "Decoding, decrypting & verifying BLAKE3 in Rust WASM…");

  try {
    const res = await extractStegoSources(pool, stegoInspectResult, $("#stego-extract-password").value, {
      signal: stegoExtractAbort.signal,
      onProgress: (p) => {
        progCard.hidden = false;
        $("#stego-extract-bar").style.width = `${p.percent || 0}%`;
        $("#stego-extract-pct").textContent = `${p.percent || 0}%`;
        if (p.detail) $("#stego-extract-progress-sub").textContent = p.detail;
      },
    });
    if (disposed) return;
    downloadBlob(res.file, res.name);
    setStatus(
      $("#stego-extract-status"),
      `Extracted & BLAKE3-verified: ${res.name} (${formatSize(res.originalSize)} · hash ${res.blake3.slice(0, 12)}…).`,
      "is-good",
    );
  } catch (err) {
    if (disposed) return;
    if (err?.name !== "AbortError") {
      setStatus($("#stego-extract-status"), err instanceof Error ? err.message : "Extraction failed.", "is-error");
    }
  } finally {
    btn.classList.remove("is-loading");
    progCard.hidden = true;
    btn.disabled = !stegoInspectResult?.ready;
    stegoExtractAbort = null;
  }
});

  void bootEngine();
  void refreshStorageAndHistory();
  void initSharedRouteIfPresent();

  return () => {
    disposed = true;
    createAbort?.abort();
    receiveAbort?.abort();
    stegoEmbedAbort?.abort();
    stegoExtractAbort?.abort();
    if (stegoPreviewUrl) URL.revokeObjectURL(stegoPreviewUrl);
    pool.terminateAll();
  };
}

if (typeof window !== "undefined") {
  window.__QRDROP_MOUNT__ = mountQrDrop;
  if (!window.__QRDROP_HOST_MANAGED__) {
    mountQrDrop();
  } else {
    window.dispatchEvent(new CustomEvent("qrdrop:module-ready"));
  }
}
