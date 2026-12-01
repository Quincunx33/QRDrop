#!/usr/bin/env node
/**
 * Cloudflare Pages preflight check for QRDrop.
 * Verifies wrangler.jsonc, Vite cloudflare:workers externalization,
 * migrations/*.sql, .app-env.json, built dist/_worker.js output,
 * and reports whether Hyperdrive ID is configured or still external.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(fileURLToPath(new URL("..", import.meta.url)));
let failures = 0;

function check(cond, msg) {
  if (!cond) {
    console.error(`[FAIL] ${msg}`);
    failures += 1;
  } else {
    console.log(`[OK]   ${msg}`);
  }
}

const wranglerPath = join(root, "wrangler.jsonc");
check(existsSync(wranglerPath), "wrangler.jsonc exists");
let wranglerRaw = "";
if (existsSync(wranglerPath)) {
  wranglerRaw = readFileSync(wranglerPath, "utf8");
  check(wranglerRaw.includes("nodejs_compat"), "wrangler.jsonc enables nodejs_compat");
  check(wranglerRaw.includes("QRDROP_CLOUDFLARE_RUNTIME"), "wrangler.jsonc sets QRDROP_CLOUDFLARE_RUNTIME");
  const hasRealHyperdrive =
    /"hyperdrive"\s*:\s*\[\s*\{[^}]*"id"\s*:\s*"(?!<)[A-Za-z0-9_-]{16,}"/.test(wranglerRaw);
  if (hasRealHyperdrive) {
    console.log("[OK]   wrangler.jsonc has a configured Hyperdrive binding ID");
  } else {
    console.log(
      "[WARN] wrangler.jsonc does not have a provisioned HYPERDRIVE config ID yet (external Cloudflare setup step; deploy requires Hyperdrive or DATABASE_URL secret).",
    );
  }
}

const viteCfg = readFileSync(join(root, "vite.config.ts"), "utf8");
check(viteCfg.includes('external: ["cloudflare:workers"]'), "vite.config.ts externalizes cloudflare:workers");

const migrationsDir = join(root, "migrations");
const sqlFiles = existsSync(migrationsDir)
  ? readdirSync(migrationsDir).filter((f) => /^\d+_.+\.sql$/.test(f)).sort()
  : [];
check(sqlFiles.length >= 2, `migrations/*.sql present (${sqlFiles.join(", ")})`);

check(existsSync(join(root, ".app-env.json")), ".app-env.json exists");

const workerDir = join(root, "dist/_worker.js");
const workerIndex = join(root, "dist/_worker.js/index.js");
const hasWorker =
  (existsSync(workerDir) && statSync(workerDir).isFile() && statSync(workerDir).size > 0) ||
  (existsSync(workerIndex) && statSync(workerIndex).size > 0);
check(hasWorker, "Cloudflare Pages worker bundle exists at dist/_worker.js (run npm run build:pages first)");
check(existsSync(join(root, "dist/core/qrdrop.wasm")), "dist/core/qrdrop.wasm copied to Pages output");

if (failures > 0) {
  console.error(`\n[preflight:pages] ${failures} check(s) failed.`);
  process.exit(1);
}
console.log("\n[preflight:pages] All structural Cloudflare Pages checks passed.");
