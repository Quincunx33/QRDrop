#!/usr/bin/env node
/**
 * End-to-End Playwright browser test suite for QRDrop V2.
 * Runs against a live QRDrop dev/preview server (default http://127.0.0.1:3000).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium } from "playwright";

const BASE_URL = process.env.QRDROP_E2E_URL || "http://127.0.0.1:3000";
const DEFAULT_HEADLESS_SHELL = "/ms-playwright/chrome-headless-shell-linux64/chrome-headless-shell";

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

async function run() {
  const workDir = mkdtempSync(join(tmpdir(), "qrdrop-e2e-"));
  const executablePath =
    process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ||
    (existsSync(DEFAULT_HEADLESS_SHELL) ? DEFAULT_HEADLESS_SHELL : undefined);
  const browser = await chromium.launch({ headless: true, executablePath });
  const errors = [];

  try {
    const context = await browser.newContext({ acceptDownloads: true, viewport: { width: 1280, height: 900 } });
    const page = await context.newPage();
    page.on("pageerror", (err) => errors.push(`pageerror: ${err.message}`));
    page.on("console", (msg) => {
      if (msg.type() === "error") errors.push(`console.error: ${msg.text()}`);
    });

    await page.goto(BASE_URL, { waitUntil: "networkidle" });
    await page.waitForFunction(
      () => document.querySelector("#engine-state")?.textContent?.includes("QR engine ready"),
      null,
      { timeout: 15_000 },
    );
    console.log("[E2E] Worker engine booted cleanly.");

    // Create 96 KB pseudo-random binary file (triggers multi-shard V2)
    const raw1 = Buffer.alloc(96 * 1024);
    for (let i = 0; i < raw1.length; i += 1) raw1[i] = ((i * 131 + 17) ^ (i >> 5)) & 0xff;
    const f1Path = join(workDir, "sample-96k.bin");
    writeFileSync(f1Path, raw1);

    await page.setInputFiles("#source-file", f1Path);
    await page.waitForSelector("#create-estimate:not([hidden])");
    await page.selectOption("#export-format", "svg");
    await page.click("#create-button");
    await page.waitForSelector("#output-actions:not([hidden])", { timeout: 20_000 });

    const nextDisabled = await page.isDisabled("#next-code");
    assert.equal(nextDisabled, false);
    await page.click("#next-code");
    await page.waitForFunction(() => document.querySelector("#code-label")?.textContent?.includes("Code 2 of"));

    const [zipDl] = await Promise.all([
      page.waitForEvent("download", { timeout: 30_000 }),
      page.click("#download-zip"),
    ]);
    const zip1Path = join(workDir, "export-svg.zip");
    await zipDl.saveAs(zip1Path);
    console.log("[E2E] Exported SVG ZIP64:", zipDl.suggestedFilename());

    // Switch to Rebuild and import ZIP64
    await page.click("#tab-receive");
    await page.setInputFiles("#qr-images", zip1Path);
    await page.waitForFunction(
      () => !document.querySelector("#rebuild-button")?.hasAttribute("disabled"),
      null,
      { timeout: 30_000 },
    );

    const [rebuiltDl] = await Promise.all([
      page.waitForEvent("download", { timeout: 20_000 }),
      page.click("#rebuild-button"),
    ]);
    const out1Path = join(workDir, "rebuilt-1.bin");
    await rebuiltDl.saveAs(out1Path);
    assert.equal(sha256(readFileSync(out1Path)), sha256(raw1));
    console.log("[E2E] Unencrypted SVG ZIP64 roundtrip SHA-256 matched!");

    // Test 2: Encrypted PNG ZIP64 + Page Reload IDB Resume + Wrong Password Rejection
    await page.click("#tab-create");
    const raw2 = Buffer.from("QRDrop V2 Encrypted Integrity Test Data\n".repeat(1200));
    const f2Path = join(workDir, "secret-notes.txt");
    writeFileSync(f2Path, raw2);

    await page.setInputFiles("#source-file", f2Path);
    await page.selectOption("#export-format", "png");
    await page.click(".protect-details summary");
    await page.fill("#create-password", "correct-horse-battery-staple");
    await page.click("#create-button");
    await page.waitForSelector("#output-actions:not([hidden])", { timeout: 20_000 });

    const [pngZipDl] = await Promise.all([
      page.waitForEvent("download", { timeout: 30_000 }),
      page.click("#download-zip"),
    ]);
    const zip2Path = join(workDir, "export-png.zip");
    await pngZipDl.saveAs(zip2Path);

    // Clear receive state by reloading and importing encrypted PNG zip
    await page.reload({ waitUntil: "networkidle" });
    await page.waitForFunction(() => document.querySelector("#engine-state")?.textContent?.includes("ready"));
    await page.click("#tab-receive");
    await page.setInputFiles("#qr-images", zip2Path);
    await page.waitForFunction(
      () => !document.querySelector("#rebuild-button")?.hasAttribute("disabled"),
      null,
      { timeout: 30_000 },
    );

    // Reload AFTER scanning shards to verify IndexedDB persistence + Resume rebuild!
    await page.reload({ waitUntil: "networkidle" });
    await page.waitForFunction(() => document.querySelector("#engine-state")?.textContent?.includes("ready"));
    await page.waitForSelector('#history-list button:has-text("Resume rebuild")');
    await page.click('#history-list button:has-text("Resume rebuild")');
    await page.waitForFunction(() => !document.querySelector("#rebuild-button")?.hasAttribute("disabled"));

    // Wrong password must fail cleanly
    await page.fill("#receive-password", "wrong-password");
    await page.click("#rebuild-button");
    await page.waitForFunction(() => {
      const s = document.querySelector("#receive-status");
      return s && s.classList.contains("is-error");
    }, null, { timeout: 15_000 });
    console.log("[E2E] Wrong passphrase rejected cleanly after IDB resume.");

    // Correct password succeeds
    await page.fill("#receive-password", "correct-horse-battery-staple");
    const [rebuilt2Dl] = await Promise.all([
      page.waitForEvent("download", { timeout: 20_000 }),
      page.click("#rebuild-button"),
    ]);
    const out2Path = join(workDir, "rebuilt-2.txt");
    await rebuilt2Dl.saveAs(out2Path);
    assert.equal(sha256(readFileSync(out2Path)), sha256(raw2));
    console.log("[E2E] Encrypted PNG ZIP64 + IDB reload resume SHA-256 matched!");

    // Test 3: Temporary 1-hour online Share + /s/:token viewer
    await page.click("#tab-create");
    const f3Path = join(workDir, "share-small.txt");
    const raw3 = Buffer.from("Temporary online share payload ".repeat(180));
    writeFileSync(f3Path, raw3);
    await page.setInputFiles("#source-file", f3Path);
    await page.evaluate(() => {
      const el = document.querySelector("#parity");
      if (el) {
        el.value = "0";
        el.dispatchEvent(new Event("input", { bubbles: true }));
      }
    });
    await page.click("#create-button");
    await page.waitForSelector("#share-online:not([hidden])", { timeout: 15_000 });
    await page.click("#share-online");
    await page.waitForSelector("#share-result-box:not([hidden])", { timeout: 20_000 });
    const sharePath = await page.getAttribute("#open-share-link", "href");
    assert.ok(sharePath && sharePath.startsWith("/s/"));

    const sharePage = await context.newPage();
    sharePage.on("pageerror", (err) => errors.push(`share pageerror: ${err.message}`));
    await sharePage.goto(new URL(sharePath, BASE_URL).href, { waitUntil: "networkidle" });
    await sharePage.waitForSelector("#shared-view-panel:not([hidden])");
    await sharePage.waitForSelector("#shared-assets-grid img", { timeout: 10_000 });
    await sharePage.click("#shared-import-rebuild");
    await sharePage.waitForFunction(
      () => !document.querySelector("#rebuild-button")?.hasAttribute("disabled"),
      null,
      { timeout: 15_000 },
    );
    const [sharedRebuiltDl] = await Promise.all([
      sharePage.waitForEvent("download", { timeout: 15_000 }),
      sharePage.click("#rebuild-button"),
    ]);
    const out3Path = join(workDir, "rebuilt-3.txt");
    await sharedRebuiltDl.saveAs(out3Path);
    assert.equal(sha256(readFileSync(out3Path)), sha256(raw3));
    console.log("[E2E] 1-hour online share (/s/:token) view + bundle import SHA-256 matched!");

    // Test 4: Rust/WASM Image Steganography (cover PNG + encrypted embed + inspect + wrong passphrase + extract)
    await page.click("#tab-stego");
    await page.click("#stego-gen-cover");
    await page.waitForSelector("#stego-estimate:not([hidden])", { timeout: 15_000 });

    const secretStego = Buffer.from("QRDrop Steganography Hidden Payload Verification\n".repeat(420));
    const secretStegoPath = join(workDir, "hidden-doc.txt");
    writeFileSync(secretStegoPath, secretStego);
    await page.setInputFiles("#stego-secret-file", secretStegoPath);
    await page.click("#panel-stego .protect-details summary");
    await page.fill("#stego-embed-password", "stego-secret-pass");

    const [stegoPngDl] = await Promise.all([
      page.waitForEvent("download", { timeout: 25_000 }),
      page.click("#stego-embed-button"),
    ]);
    const stegoPngPath = join(workDir, "stego-out.png");
    await stegoPngDl.saveAs(stegoPngPath);
    await page.waitForSelector("#stego-output-actions:not([hidden])");

    // Inspect & extract on a fresh reload to prove the exported PNG is 100% self-contained
    await page.reload({ waitUntil: "networkidle" });
    await page.waitForFunction(() => document.querySelector("#engine-state")?.textContent?.includes("ready"));
    await page.click("#tab-stego");
    await page.setInputFiles("#stego-extract-file", stegoPngPath);
    await page.waitForSelector("#stego-detected-box:not([hidden])", { timeout: 15_000 });
    await page.waitForFunction(() => !document.querySelector("#stego-extract-button")?.hasAttribute("disabled"));

    // Wrong passphrase must reject cleanly
    await page.fill("#stego-extract-password", "wrong-passphrase");
    await page.click("#stego-extract-button");
    await page.waitForFunction(
      () => document.querySelector("#stego-extract-status")?.classList.contains("is-error"),
      null,
      { timeout: 15_000 },
    );

    // Correct passphrase extracts exact original bytes
    await page.fill("#stego-extract-password", "stego-secret-pass");
    const [extractedDl] = await Promise.all([
      page.waitForEvent("download", { timeout: 20_000 }),
      page.click("#stego-extract-button"),
    ]);
    const outStegoPath = join(workDir, "extracted-doc.txt");
    await extractedDl.saveAs(outStegoPath);
    assert.equal(sha256(readFileSync(outStegoPath)), sha256(secretStego));
    console.log("[E2E] Rust/WASM Image Steganography encrypted PNG roundtrip SHA-256 matched!");

    // Test 4b: JPEG & WebP cover compatibility -> Lossless PNG -> Extract
    for (const [ext, mime] of [
      ["jpg", "image/jpeg"],
      ["webp", "image/webp"],
    ]) {
      const coverBytes = await page.evaluate(async (m) => {
        const c = document.createElement("canvas");
        c.width = 640;
        c.height = 480;
        const ctx = c.getContext("2d");
        const g = ctx.createLinearGradient(0, 0, 640, 480);
        g.addColorStop(0, "#1d3557");
        g.addColorStop(1, "#457b9d");
        ctx.fillStyle = g;
        ctx.fillRect(0, 0, 640, 480);
        const blob = await new Promise((res) => c.toBlob(res, m, 0.92));
        return Array.from(new Uint8Array(await blob.arrayBuffer()));
      }, mime);
      const cPath = join(workDir, `cover.${ext}`);
      writeFileSync(cPath, Buffer.from(coverBytes));
      await page.setInputFiles("#stego-cover-file", cPath);
      await page.waitForFunction(
        () => document.querySelector("#stego-est-dims")?.textContent?.includes("640×480"),
        null,
        { timeout: 15_000 },
      );

      const smallSecret = Buffer.from(`Hidden inside ${ext} cover -> lossless PNG\n`.repeat(40));
      const smallPath = join(workDir, `secret-${ext}.txt`);
      writeFileSync(smallPath, smallSecret);
      await page.setInputFiles("#stego-secret-file", smallPath);
      const [dl] = await Promise.all([
        page.waitForEvent("download", { timeout: 20_000 }),
        page.click("#stego-embed-button"),
      ]);
      const hiddenPng = join(workDir, `from-${ext}.png`);
      await dl.saveAs(hiddenPng);

      await page.setInputFiles("#stego-extract-file", hiddenPng);
      await page.fill("#stego-extract-password", "");
      await page.waitForFunction(() => !document.querySelector("#stego-extract-button")?.hasAttribute("disabled"));
      const [exDl] = await Promise.all([
        page.waitForEvent("download", { timeout: 20_000 }),
        page.click("#stego-extract-button"),
      ]);
      const exPath = join(workDir, `extracted-from-${ext}.txt`);
      await exDl.saveAs(exPath);
      assert.equal(sha256(readFileSync(exPath)), sha256(smallSecret));
      console.log(`[E2E] ${ext.toUpperCase()} cover -> lossless PNG -> extract SHA-256 matched!`);
    }

    // Test 4c: SVG cover rejected cleanly, and lossy JPEG / resized PNG recompression fails safely
    const svgPath = join(workDir, "bad-cover.svg");
    writeFileSync(svgPath, '<svg xmlns="http://www.w3.org/2000/svg" width="200" height="200"><rect width="200" height="200" fill="#000"/></svg>');
    await page.setInputFiles("#stego-cover-file", svgPath);
    await page.waitForFunction(
      () => document.querySelector("#stego-embed-status")?.classList.contains("is-error"),
      null,
      { timeout: 10_000 },
    );

    const pngB64 = readFileSync(stegoPngPath).toString("base64");
    const [recompressedJpg, resizedPng] = await page.evaluate(async (b64) => {
      const bin = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
      const bmp = await createImageBitmap(new Blob([bin], { type: "image/png" }));
      const c1 = document.createElement("canvas");
      c1.width = bmp.width;
      c1.height = bmp.height;
      c1.getContext("2d").drawImage(bmp, 0, 0);
      const jpgBlob = await new Promise((res) => c1.toBlob(res, "image/jpeg", 0.98));

      const c2 = document.createElement("canvas");
      c2.width = Math.floor(bmp.width / 2);
      c2.height = Math.floor(bmp.height / 2);
      c2.getContext("2d").drawImage(bmp, 0, 0, c2.width, c2.height);
      const resBlob = await new Promise((res) => c2.toBlob(res, "image/png"));
      bmp.close();
      return [
        Array.from(new Uint8Array(await jpgBlob.arrayBuffer())),
        Array.from(new Uint8Array(await resBlob.arrayBuffer())),
      ];
    }, pngB64);

    for (const [label, buf] of [
      ["recompressed.jpg", recompressedJpg],
      ["resized.png", resizedPng],
    ]) {
      const p = join(workDir, label);
      writeFileSync(p, Buffer.from(buf));
      await page.setInputFiles("#stego-extract-file", p);
      await page.waitForFunction(
        () => document.querySelector("#stego-extract-status")?.classList.contains("is-error"),
        null,
        { timeout: 15_000 },
      );
      assert.equal(await page.isDisabled("#stego-extract-button"), true);
    }
    console.log("[E2E] SVG cover, JPEG recompression, and PNG resize all rejected cleanly.");

    // Test 4d: Tiny 24x24 cover auto-scaling, huge 18MP cover downscaling, and QST2 multi-PNG ZIP64 pack
    // 4d-1: Tiny 24x24 cover + 60 KB secret -> auto-scales -> 1 QST1 PNG -> extracts exact SHA-256
    const tinyCoverBytes = await page.evaluate(async () => {
      const c = document.createElement("canvas");
      c.width = 24;
      c.height = 24;
      const ctx = c.getContext("2d");
      ctx.fillStyle = "#264653";
      ctx.fillRect(0, 0, 24, 24);
      const blob = await new Promise((res) => c.toBlob(res, "image/png"));
      return Array.from(new Uint8Array(await blob.arrayBuffer()));
    });
    const tinyCoverPath = join(workDir, "tiny-24x24.png");
    writeFileSync(tinyCoverPath, Buffer.from(tinyCoverBytes));
    await page.setInputFiles("#stego-cover-file", tinyCoverPath);
    await page.waitForSelector("#stego-estimate:not([hidden])", { timeout: 15_000 });

    const tinySecret = Buffer.alloc(60 * 1024);
    for (let i = 0; i < tinySecret.length; i += 1) tinySecret[i] = (i * 131 + 17) & 0xff;
    const tinySecretPath = join(workDir, "tiny-cover-payload.bin");
    writeFileSync(tinySecretPath, tinySecret);
    await page.setInputFiles("#stego-secret-file", tinySecretPath);
    await page.selectOption("#stego-cover-fit", "auto");
    await page.selectOption("#stego-compress", "off");
    const [tinyOutDl] = await Promise.all([
      page.waitForEvent("download", { timeout: 25_000 }),
      page.click("#stego-embed-button"),
    ]);
    const tinyOutPath = join(workDir, "tiny-scaled-out.png");
    await tinyOutDl.saveAs(tinyOutPath);

    await page.setInputFiles("#stego-extract-file", tinyOutPath);
    await page.fill("#stego-extract-password", "");
    await page.waitForFunction(() => !document.querySelector("#stego-extract-button")?.hasAttribute("disabled"));
    const [tinyExDl] = await Promise.all([
      page.waitForEvent("download", { timeout: 20_000 }),
      page.click("#stego-extract-button"),
    ]);
    const tinyExPath = join(workDir, "tiny-extracted.bin");
    await tinyExDl.saveAs(tinyExPath);
    assert.equal(sha256(readFileSync(tinyExPath)), sha256(tinySecret));
    console.log("[E2E] Tiny 24x24 cover auto-scaled -> 60 KB QST1 PNG roundtrip SHA-256 matched!");

    // 4d-2: Oversized 18 MP (5000x3600) cover -> downscaled cleanly without OOM -> extracts exact SHA-256
    const hugeCoverBytes = await page.evaluate(async () => {
      const c = document.createElement("canvas");
      c.width = 5000;
      c.height = 3600;
      const ctx = c.getContext("2d");
      ctx.fillStyle = "#1b3a4b";
      ctx.fillRect(0, 0, 5000, 3600);
      const blob = await new Promise((res) => c.toBlob(res, "image/png"));
      return Array.from(new Uint8Array(await blob.arrayBuffer()));
    });
    const hugeCoverPath = join(workDir, "huge-5000x3600.png");
    writeFileSync(hugeCoverPath, Buffer.from(hugeCoverBytes));
    await page.setInputFiles("#stego-cover-file", hugeCoverPath);
    await page.waitForFunction(
      () => document.querySelector("#stego-est-dims")?.textContent?.includes("5000×3600"),
      null,
      { timeout: 25_000 },
    );
    const [hugeOutDl] = await Promise.all([
      page.waitForEvent("download", { timeout: 45_000 }),
      page.click("#stego-embed-button"),
    ]);
    const hugeOutPath = join(workDir, "huge-downscaled-out.png");
    await hugeOutDl.saveAs(hugeOutPath);
    await page.setInputFiles("#stego-extract-file", hugeOutPath);
    await page.waitForFunction(() => !document.querySelector("#stego-extract-button")?.hasAttribute("disabled"));
    const [hugeExDl] = await Promise.all([
      page.waitForEvent("download", { timeout: 30_000 }),
      page.click("#stego-extract-button"),
    ]);
    const hugeExPath = join(workDir, "huge-extracted.bin");
    await hugeExDl.saveAs(hugeExPath);
    assert.equal(sha256(readFileSync(hugeExPath)), sha256(tinySecret));
    console.log("[E2E] Oversized 18 MP cover downscaled safely without OOM -> SHA-256 matched!");

    // 4d-3: QST2 multi-PNG ZIP64 pack (160x160 exact cover + 110 KB encrypted payload -> ~7 PNGs in ZIP64)
    const packCoverBytes = await page.evaluate(async () => {
      const c = document.createElement("canvas");
      c.width = 160;
      c.height = 160;
      const ctx = c.getContext("2d");
      const g = ctx.createLinearGradient(0, 0, 160, 160);
      g.addColorStop(0, "#102a43");
      g.addColorStop(1, "#334e68");
      ctx.fillStyle = g;
      ctx.fillRect(0, 0, 160, 160);
      const blob = await new Promise((res) => c.toBlob(res, "image/png"));
      return Array.from(new Uint8Array(await blob.arrayBuffer()));
    });
    const packCoverPath = join(workDir, "pack-160x160.png");
    writeFileSync(packCoverPath, Buffer.from(packCoverBytes));
    await page.setInputFiles("#stego-cover-file", packCoverPath);
    await page.waitForFunction(
      () => document.querySelector("#stego-est-dims")?.textContent?.includes("160×160"),
      null,
      { timeout: 15_000 },
    );
    const packSecret = Buffer.alloc(110 * 1024);
    for (let i = 0; i < packSecret.length; i += 1) packSecret[i] = ((i * 197) ^ (i >> 5)) & 0xff;
    const packSecretPath = join(workDir, "pack-secret.bin");
    writeFileSync(packSecretPath, packSecret);
    await page.setInputFiles("#stego-secret-file", packSecretPath);
    await page.selectOption("#stego-cover-fit", "exact");
    await page.evaluate(() => {
      const d = document.querySelector("#panel-stego .protect-details");
      if (d && !d.open) d.open = true;
    });
    await page.fill("#stego-embed-password", "pack-passphrase-99");
    await page.waitForFunction(
      () => document.querySelector("#stego-est-plan")?.textContent?.includes("QST2"),
      null,
      { timeout: 10_000 },
    );

    const [packZipDl] = await Promise.all([
      page.waitForEvent("download", { timeout: 30_000 }),
      page.click("#stego-embed-button"),
    ]);
    const packZipPath = join(workDir, "stego-pack.zip");
    await packZipDl.saveAs(packZipPath);

    await page.setInputFiles("#stego-extract-file", packZipPath);
    await page.waitForFunction(
      () => document.querySelector("#stego-detected-box")?.textContent?.includes("QST2"),
      null,
      { timeout: 20_000 },
    );
    await page.fill("#stego-extract-password", "wrong-pack-pass");
    await page.click("#stego-extract-button");
    await page.waitForFunction(
      () => document.querySelector("#stego-extract-status")?.classList.contains("is-error"),
      null,
      { timeout: 15_000 },
    );

    await page.fill("#stego-extract-password", "pack-passphrase-99");
    const [packOutDl] = await Promise.all([
      page.waitForEvent("download", { timeout: 30_000 }),
      page.click("#stego-extract-button"),
    ]);
    const packOutPath = join(workDir, "pack-extracted.bin");
    await packOutDl.saveAs(packOutPath);
    assert.equal(sha256(readFileSync(packOutPath)), sha256(packSecret));
    console.log("[E2E] Encrypted QST2 multi-PNG ZIP64 pack roundtrip SHA-256 matched!");

    // Test 5: Mobile viewport layout responsiveness (zero horizontal overflow)
    await page.setViewportSize({ width: 390, height: 844 });
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
    assert.equal(overflow, false, "Mobile viewport has horizontal overflow");
    console.log("[E2E] Mobile viewport 390x844 has zero horizontal overflow.");

    // Check /api/auth/get-session returns clean JSON null
    const authRes = await page.request.get(`${BASE_URL}/api/auth/get-session`);
    assert.equal(authRes.status(), 200);
    assert.equal(await authRes.json(), null);
    console.log("[E2E] /api/auth/get-session returns clean null when auth disabled.");

    assert.equal(errors.length, 0, `Unexpected browser errors:\n${errors.join("\n")}`);
    console.log("[E2E] ALL BROWSER E2E TESTS PASSED WITH ZERO ERRORS.");
  } finally {
    await browser.close();
    rmSync(workDir, { recursive: true, force: true });
  }
}

run().catch((err) => {
  console.error("[E2E] FAILED:", err);
  process.exit(1);
});
