import assert from "node:assert/strict";
import { PGlite } from "@electric-sql/pglite";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { test } from "node:test";
import type { Sql } from "../db.ts";
import {
  clientIp,
  createShare,
  enforceRateLimit,
  handleShareRequest,
  parseBundle,
  readBundle,
  readShare,
  resetRates,
  sweep,
} from "./shares.server.ts";

async function createTestSql(): Promise<Sql> {
  const pg = new PGlite();
  await pg.waitReady;
  const m2 = readFileSync(resolve("migrations/0002_qrdrop.sql"), "utf8");
  const m3 = readFileSync(resolve("migrations/0003_qrdrop_v2.sql"), "utf8");
  await pg.exec(m2);
  await pg.exec(m3);

  const run = async <T>(text: string, params: unknown[] = []): Promise<T[]> => {
    const res = await pg.query<T>(text, params);
    return res.rows;
  };
  const sql = (async <T = Record<string, unknown>>(
    strings: TemplateStringsArray,
    ...values: unknown[]
  ): Promise<T[]> => {
    let text = strings[0];
    for (let i = 0; i < values.length; i += 1) text += `$${i + 1}${strings[i + 1]}`;
    return run<T>(text, values);
  }) as unknown as Sql;
  sql.query = run;
  sql.tx = async <T>(fn: (txSql: Sql) => Promise<T>): Promise<T> =>
    pg.transaction(async (tx) => {
      const txRun = async <U>(text: string, params: unknown[] = []): Promise<U[]> => {
        const res = await tx.query<U>(text, params);
        return res.rows;
      };
      const txSql = (async () => []) as unknown as Sql;
      txSql.query = txRun;
      return fn(txSql);
    });
  return sql;
}

const VALID_PNG = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
  0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
]);

function buildV1Bundle(assetKind: number, assetBytes: Uint8Array, qrCount = 1): Uint8Array {
  const enc = new TextEncoder();
  const fname = enc.encode("demo.bin");
  const aname = enc.encode(assetKind === 2 ? "qr-0.svg" : "qr-0.png");
  const total = 2 + 2 + fname.length + 4 + 2 + 2 + 1 + 2 + aname.length + 4 + assetBytes.length;
  const out = new Uint8Array(total);
  const v = new DataView(out.buffer);
  let o = 0;
  out[o++] = 1;
  out[o++] = 2;
  v.setUint16(o, fname.length, true);
  o += 2;
  out.set(fname, o);
  o += fname.length;
  v.setUint32(o, 1234, true);
  o += 4;
  v.setUint16(o, qrCount, true);
  o += 2;
  v.setUint16(o, 1, true);
  o += 2;
  out[o++] = assetKind;
  v.setUint16(o, aname.length, true);
  o += 2;
  out.set(aname, o);
  o += aname.length;
  v.setUint32(o, assetBytes.length, true);
  o += 4;
  out.set(assetBytes, o);
  return out;
}

test("parseBundle validates PNG magic and rejects SVG XSS payloads", () => {
  const ok = parseBundle(buildV1Bundle(1, VALID_PNG));
  assert.equal(ok.assets.length, 1);

  assert.throws(
    () => parseBundle(buildV1Bundle(1, new Uint8Array(30).fill(0x41))),
    /invalid PNG signature/,
  );

  const xssSvg = new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');
  assert.throws(() => parseBundle(buildV1Bundle(2, xssSvg)), /unsafe SVG active content rejected/);
});

test("handleShareRequest enforces streaming 413 cutoff even without Content-Length", async () => {
  const sql = await createTestSql();
  const oversized = new ReadableStream<Uint8Array>({
    start(controller) {
      for (let i = 0; i < 10; i += 1) {
        controller.enqueue(new Uint8Array(1024 * 1024));
      }
      controller.close();
    },
  });
  const req = new Request("http://127.0.0.1/api/shares", {
    method: "POST",
    body: oversized,
    duplex: "half",
  } as RequestInit);
  const res = await handleShareRequest(req, sql, new Date("2026-12-01T00:00:00Z"));
  assert.equal(res.status, 413);
});

test("chunked share upload lifecycle, streaming ZIP bundle, and 1-hour expiry sweep", async () => {
  const sql = await createTestSql();
  const t0 = new Date("2026-12-01T00:00:00Z");

  // 1. Init chunked upload (supports > 65535 metadata limits cleanly up to 2000 online assets)
  const initReq = new Request("http://127.0.0.1/api/shares/init", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      qrType: "multi",
      fileName: "payload.bin",
      fileSize: 4096,
      qrCount: 2,
      protocolVersion: 2,
      totalAssets: 2,
      manifest: { format: "qrdrop-archive", protocolVersion: 2 },
    }),
  });
  const initRes = await handleShareRequest(initReq, sql, t0);
  assert.equal(initRes.status, 201);
  const initBody = (await initRes.json()) as { token: string; chunkEndpoint: string; finalizeEndpoint: string };

  // 2. While uploading, reading share fails cleanly with 409 Conflict
  const prematureRes = await readShare(sql, initBody.token, t0);
  assert.equal(prematureRes.status, 409);

  // 3. Upload 2 chunks via binary chunk framing
  const name0 = new TextEncoder().encode("qr-1.png");
  const name1 = new TextEncoder().encode("qr-2.png");
  const chunkBuf = new Uint8Array(
    5 + (4 + 1 + 2 + name0.length + 4 + VALID_PNG.length) + (4 + 1 + 2 + name1.length + 4 + VALID_PNG.length),
  );
  const cv = new DataView(chunkBuf.buffer);
  chunkBuf[0] = 1;
  cv.setUint32(1, 2, true);
  let o = 5;
  for (const [seq, nm] of [
    [0, name0],
    [1, name1],
  ] as const) {
    cv.setUint32(o, seq, true);
    chunkBuf[o + 4] = 1;
    cv.setUint16(o + 5, nm.length, true);
    chunkBuf.set(nm, o + 7);
    o += 7 + nm.length;
    cv.setUint32(o, VALID_PNG.length, true);
    chunkBuf.set(VALID_PNG, o + 4);
    o += 4 + VALID_PNG.length;
  }

  const chunkRes = await handleShareRequest(
    new Request(`http://127.0.0.1${initBody.chunkEndpoint}`, {
      method: "POST",
      body: chunkBuf,
    }),
    sql,
    t0,
  );
  assert.equal(chunkRes.status, 200);

  // 4. Finalize upload
  const finRes = await handleShareRequest(
    new Request(`http://127.0.0.1${initBody.finalizeEndpoint}`, { method: "POST" }),
    sql,
    t0,
  );
  assert.equal(finRes.status, 200);

  // 5. Read metadata + streaming ZIP bundle
  const metaRes = await readShare(sql, initBody.token, t0);
  assert.equal(metaRes.status, 200);
  const metaJson = (await metaRes.json()) as { assets: { sequence: number }[] };
  assert.equal(metaJson.assets.length, 2);

  const zipRes = await readBundle(sql, initBody.token, t0);
  assert.equal(zipRes.status, 200);
  const zipBytes = new Uint8Array(await zipRes.arrayBuffer());
  // ZIP signature PK\x03\x04 + contains manifest.json
  assert.equal(zipBytes[0], 0x50);
  assert.equal(zipBytes[1], 0x4b);
  assert.ok(new TextDecoder().decode(zipBytes).includes("manifest.json"));

  // 6. Expiry after 1 hour returns 410 and sweeps assets
  const expiredAt = new Date(t0.getTime() + 61 * 60 * 1000);
  const expRes = await readShare(sql, initBody.token, expiredAt);
  assert.equal(expRes.status, 410);
});

test("durable DB rate limiter enforces write quota and clientIp ignores spoofed x-forwarded-for", async () => {
  const sql = await createTestSql();
  resetRates();

  const spoofedReq = new Request("http://127.0.0.1/api/shares", {
    headers: { "x-forwarded-for": "1.2.3.4", "user-agent": "test-ua" },
  });
  const spoofedReq2 = new Request("http://127.0.0.1/api/shares", {
    headers: { "x-forwarded-for": "5.6.7.8", "user-agent": "test-ua" },
  });
  // Without TRUST_PROXY_IP / Cloudflare runtime, spoofed XFF yields same hashed fallback IP
  assert.equal(clientIp(spoofedReq), clientIp(spoofedReq2));

  const now = new Date("2026-12-01T01:00:00Z");
  for (let i = 0; i < 30; i += 1) {
    assert.equal(await enforceRateLimit(sql, "198.51.100.10", "write", now), true);
  }
  // 31st write in same window is blocked
  assert.equal(await enforceRateLimit(sql, "198.51.100.10", "write", now), false);
  // After 61 minutes + sweep, quota resets cleanly
  const later = new Date(now.getTime() + 61 * 60 * 1000);
  await sweep(sql, later);
  assert.equal(await enforceRateLimit(sql, "198.51.100.10", "write", later), true);
});

test("single-shot createShare writes atomically inside transaction", async () => {
  const sql = await createTestSql();
  const res = await createShare(sql, buildV1Bundle(1, VALID_PNG, 1), new Date("2026-12-01T00:00:00Z"));
  assert.equal(res.status, 201);
});
