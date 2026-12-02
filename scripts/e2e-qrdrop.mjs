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
