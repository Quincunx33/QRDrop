import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import type { Sql } from "../db.ts";

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;
export const MAX_BODY = 8 * 1024 * 1024; // 8 MiB per HTTP request (single or chunk)
export const MAX_SHARE_TOTAL_BYTES = 128 * 1024 * 1024; // 128 MiB cumulative 1h online share cap
export const MAX_SINGLE_UPLOAD_ASSETS = 256;
export const MAX_TOTAL_SHARE_ASSETS = 2_000;
export const MAX_ASSET = 4 * 1024 * 1024;
const MAX_JSON_INIT_BYTES = 64 * 1024;

const KIND_EXT: Record<number, string> = { 1: "png", 2: "svg", 3: "pdf", 4: "zip" };
const UNSAFE_SVG_RE =
  /<\s*(script|foreignObject|iframe|object|embed|use)\b|on[a-z]+\s*=|javascript:|vbscript:|data:text\/html/i;

export type AssetIn = { seq?: number; kind: number; name: string; data: Uint8Array };
export type Bundle = {
  protocolVersion: 1 | 2;
  qrType: "single" | "multi";
  fileName: string;
  fileSize: number;
  qrCount: number;
  manifestJson?: string | null;
  assets: AssetIn[];
};

type ShareRow = {
  id: number;
  token_hash: string;
  qr_type: string;
  file_name: string;
  file_size: number;
  qr_count: number;
  protocol_version?: number;
  upload_status?: string;
  total_assets?: number;
  manifest_json?: string | null;
  created_at: string | Date;
  expires_at: string | Date;
  status: string;
};

type Bucket = { reset: number; count: number };
const buckets = new Map<string, Bucket>();

export function resetRates(): void {
  buckets.clear();
}

export function safeName(name: string): string {
  const base = name.split(/[/\\]/).pop() ?? "file";
  const clean = base.replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "").slice(0, 80);
  return clean || "file";
}

function readU16(buf: Uint8Array, o: number): number {
  return buf[o] | (buf[o + 1] << 8);
}

function readU32(buf: Uint8Array, o: number): number {
  return (buf[o] | (buf[o + 1] << 8) | (buf[o + 2] << 16) | (buf[o + 3] << 24)) >>> 0;
}

function readU64(buf: Uint8Array, o: number): number {
  const view = new DataView(buf.buffer, buf.byteOffset + o, 8);
  const big = view.getBigUint64(0, true);
  if (big > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("file size exceeds safe range");
  return Number(big);
}

export function validateAssetContent(kind: number, data: Uint8Array): void {
  if (data.length === 0 || data.length > MAX_ASSET) {
    throw new Error("asset is empty or exceeds size limit");
  }
  if (kind === 1) {
    // PNG magic bytes: 89 50 4E 47 0D 0A 1A 0A
    const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
    if (data.length < 24 || !sig.every((b, idx) => data[idx] === b)) {
      throw new Error("invalid PNG signature");
    }
    return;
  }
  if (kind === 2) {
    // SVG XML check without DOM execution
    const text = new TextDecoder("utf-8", { fatal: true }).decode(data);
    const head = text.slice(0, 512).trimStart();
    if (!head.startsWith("<svg") && !head.startsWith("<?xml")) {
      throw new Error("invalid SVG document");
    }
    if (!text.includes("<svg") || UNSAFE_SVG_RE.test(text)) {
      throw new Error("unsafe SVG active content rejected");
    }
    return;
  }
  if (kind === 3) {
    if (
      data.length < 8 ||
      data[0] !== 0x25 ||
      data[1] !== 0x50 ||
      data[2] !== 0x44 ||
      data[3] !== 0x46 ||
      data[4] !== 0x2d
    ) {
      throw new Error("invalid PDF signature");
    }
    return;
  }
  if (kind === 4) {
    const pk = data.length >= 22 && data[0] === 0x50 && data[1] === 0x4b;
    const validSub = (data[2] === 0x03 && data[3] === 0x04) || (data[2] === 0x05 && data[3] === 0x06);
    if (!pk || !validSub) {
      throw new Error("invalid ZIP signature");
    }
    return;
  }
  throw new Error("unsupported asset kind");
}

export function parseBundle(buf: Uint8Array): Bundle {
  if (buf.length < 12) throw new Error("share bundle is truncated");
  const ver = buf[0];
  if (ver !== 1 && ver !== 2) throw new Error("unsupported share bundle");
  const qrType = buf[1] === 1 ? "single" : buf[1] === 2 ? "multi" : null;
  if (!qrType) throw new Error("qr type must be single or multi");

  let o = 2;
  const nameLen = readU16(buf, o);
  o += 2;
  if (nameLen < 1 || nameLen > 128 || o + nameLen + (ver === 1 ? 8 : 20) > buf.length) {
    throw new Error("invalid file name");
  }
  const rawName = new TextDecoder().decode(buf.subarray(o, o + nameLen));
  o += nameLen;
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f]/.test(rawName)) throw new Error("invalid file name");

  let fileSize: number;
  let qrCount: number;
  let assetCount: number;
  let manifestJson: string | null = null;

  if (ver === 1) {
    fileSize = readU32(buf, o);
    o += 4;
    qrCount = readU16(buf, o);
    o += 2;
    assetCount = readU16(buf, o);
    o += 2;
  } else {
    fileSize = readU64(buf, o);
    o += 8;
    qrCount = readU32(buf, o);
    o += 4;
    assetCount = readU32(buf, o);
    o += 4;
    const manifestLen = readU32(buf, o);
    o += 4;
    if (manifestLen > 32 * 1024 || o + manifestLen > buf.length) {
      throw new Error("invalid bundle manifest");
    }
    if (manifestLen > 0) {
      manifestJson = new TextDecoder("utf-8", { fatal: true }).decode(buf.subarray(o, o + manifestLen));
      JSON.parse(manifestJson);
      o += manifestLen;
    }
  }

  if (assetCount < 1 || assetCount > MAX_SINGLE_UPLOAD_ASSETS) {
    throw new Error(`asset count must be 1..${MAX_SINGLE_UPLOAD_ASSETS}`);
  }
  if (qrCount < 1 || qrCount > 500_000) throw new Error("invalid qr count");

  const assets: AssetIn[] = [];
  for (let i = 0; i < assetCount; i += 1) {
    if (o + 7 > buf.length) throw new Error("truncated asset");
    const kind = buf[o];
    o += 1;
    if (!(kind in KIND_EXT)) throw new Error("asset type must be png, svg, pdf, or zip");
    const nlen = readU16(buf, o);
    o += 2;
    if (nlen > 128 || o + nlen + 4 > buf.length) throw new Error("invalid asset name");
    const rawAsset = nlen ? new TextDecoder().decode(buf.subarray(o, o + nlen)) : "";
    o += nlen;
    const dlen = readU32(buf, o);
    o += 4;
    if (dlen < 1 || dlen > MAX_ASSET || o + dlen > buf.length) {
      throw new Error("asset is empty, too large, or truncated");
    }
    const data = buf.slice(o, o + dlen);
    validateAssetContent(kind, data);
    assets.push({
      seq: i,
      kind,
      name: safeName(rawAsset || `qr-${i}.${KIND_EXT[kind]}`),
      data,
    });
    o += dlen;
  }
  if (o !== buf.length) throw new Error("bundle has trailing bytes");
  return {
    protocolVersion: ver,
    qrType,
    fileName: safeName(rawName),
    fileSize,
    qrCount,
    manifestJson,
    assets,
  };
}

export function parseChunkPayload(buf: Uint8Array): AssetIn[] {
  if (buf.length < 5) throw new Error("chunk payload truncated");
  if (buf[0] !== 1) throw new Error("unsupported chunk payload version");
  const count = readU32(buf, 1);
  if (count < 1 || count > MAX_SINGLE_UPLOAD_ASSETS) {
    throw new Error(`chunk asset count must be 1..${MAX_SINGLE_UPLOAD_ASSETS}`);
  }
  let o = 5;
  const assets: AssetIn[] = [];
  for (let i = 0; i < count; i += 1) {
    if (o + 11 > buf.length) throw new Error("truncated chunk asset");
    const seq = readU32(buf, o);
    o += 4;
    const kind = buf[o];
    o += 1;
    if (!(kind in KIND_EXT)) throw new Error("unsupported asset kind");
    const nlen = readU16(buf, o);
    o += 2;
    if (nlen > 128 || o + nlen + 4 > buf.length) throw new Error("invalid asset name");
    const rawAsset = nlen ? new TextDecoder().decode(buf.subarray(o, o + nlen)) : "";
    o += nlen;
    const dlen = readU32(buf, o);
    o += 4;
    if (dlen < 1 || dlen > MAX_ASSET || o + dlen > buf.length) {
      throw new Error("chunk asset empty, too large, or truncated");
    }
    const data = buf.slice(o, o + dlen);
    validateAssetContent(kind, data);
    assets.push({
      seq,
      kind,
      name: safeName(rawAsset || `qr-${seq}.${KIND_EXT[kind]}`),
      data,
    });
    o += dlen;
  }
  if (o !== buf.length) throw new Error("chunk payload has trailing bytes");
  return assets;
}

export async function readBodyWithLimit(request: Request, maxBytes: number): Promise<Uint8Array> {
  const contentLength = request.headers.get("content-length");
  if (contentLength !== null) {
    const parsed = Number(contentLength);
    if (!Number.isFinite(parsed) || parsed < 0) throw new BodyTooLargeError("invalid content-length", 400);
    if (parsed > maxBytes) throw new BodyTooLargeError("upload is too large", 413);
  }
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new BodyTooLargeError("upload is too large", 413);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

class BodyTooLargeError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

export function newToken(): string {
  return randomBytes(32).toString("base64url");
}

export function allowRate(ip: string, kind: "write" | "read", nowMs: number, store = buckets): boolean {
  const windowMs = kind === "write" ? 60 * 60 * 1000 : 60 * 1000;
  const limit = kind === "write" ? 30 : 180;
  const key = `${kind}:${ip}`;
  const row = store.get(key);
  if (!row || nowMs >= row.reset) {
    store.set(key, { reset: nowMs + windowMs, count: 1 });
    return true;
  }
  if (row.count >= limit) return false;
  row.count += 1;
  return true;
}

export async function enforceRateLimit(
  sql: Sql,
  ip: string,
  kind: "write" | "read",
  now: Date,
): Promise<boolean> {
  const windowMs = kind === "write" ? HOUR_MS : 60 * 1000;
  const limit = kind === "write" ? 30 : 180;
  const key = `${kind}:${createHash("sha256").update(ip).digest("hex").slice(0, 32)}`;
  const nowIso = now.toISOString();
  const nextEndIso = new Date(now.getTime() + windowMs).toISOString();
  try {
    const rows = await sql.query<{ hit_count: number }>(
      `insert into share_rate_limits (bucket_key, window_start, window_end, hit_count)
       values ($1, $2::timestamptz, $3::timestamptz, 1)
       on conflict (bucket_key) do update set
         hit_count = case when share_rate_limits.window_end <= $2::timestamptz then 1 else share_rate_limits.hit_count + 1 end,
         window_start = case when share_rate_limits.window_end <= $2::timestamptz then $2::timestamptz else share_rate_limits.window_start end,
         window_end = case when share_rate_limits.window_end <= $2::timestamptz then $3::timestamptz else share_rate_limits.window_end end
       returning hit_count`,
      [key, nowIso, nextEndIso],
    );
    const hits = Number(rows[0]?.hit_count ?? 1);
    return hits <= limit;
  } catch {
    // Graceful fallback only if running against a minimal test stub without migration 0003
    return allowRate(ip, kind, now.getTime());
  }
}

export function clientIp(request: Request): string {
  // Only trust cf-connecting-ip when running inside Cloudflare runtime
  if (process.env.QRDROP_CLOUDFLARE_RUNTIME === "true") {
    const cf = request.headers.get("cf-connecting-ip")?.trim() ?? "";
    if (/^[0-9a-fA-F:.]{3,64}$/.test(cf)) return cf;
  }
  const realIp = request.headers.get("x-real-ip")?.trim() ?? "";
  if (/^[0-9a-fA-F:.]{3,64}$/.test(realIp)) return realIp;
  if (process.env.TRUST_PROXY_IP === "true") {
    const fwd = request.headers.get("x-forwarded-for");
    if (fwd) {
      const parts = fwd.split(",").map((s) => s.trim()).filter(Boolean);
      const rightmost = parts[parts.length - 1] ?? "";
      if (/^[0-9a-fA-F:.]{3,64}$/.test(rightmost)) return rightmost;
    }
  }
  const ua = request.headers.get("user-agent") ?? "";
  return `local:${createHash("sha256").update(ua).digest("hex").slice(0, 12)}`;
}

async function withTx<T>(sql: Sql, fn: (txSql: Sql) => Promise<T>): Promise<T> {
  if (typeof sql.tx === "function") return sql.tx(fn);
  return fn(sql);
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "cache-control": "no-store",
      "x-frame-options": "DENY",
    },
  });
}

function bin(bytes: Uint8Array | ReadableStream<Uint8Array>, mime: string, filename: string, inline: boolean): Response {
  const headers = new Headers();
  headers.set("content-type", mime);
  const cleanName = safeName(filename);
  if (!inline) headers.set("content-disposition", `attachment; filename="${cleanName}"`);
  headers.set("x-content-type-options", "nosniff");
  headers.set("referrer-policy", "no-referrer");
  headers.set("cache-control", inline ? "private, max-age=60" : "no-store");
  headers.set("content-security-policy", "default-src 'none'; sandbox");
  return new Response(bytes as unknown as BodyInit, { status: 200, headers });
}

export async function sweep(sql: Sql, now: Date): Promise<void> {
  const iso = now.toISOString();
  const staleUploadIso = new Date(now.getTime() - HOUR_MS).toISOString();
  const logCutoffIso = new Date(now.getTime() - DAY_MS).toISOString();
  await withTx(sql, async (tx) => {
    await tx.query(
      `delete from qr_assets where share_id in (select id from shares where expires_at <= $1::timestamptz)`,
      [iso],
    );
    await tx.query(
      `update shares set status = 'expired' where expires_at <= $1::timestamptz and status <> 'expired'`,
      [iso],
    );
    await tx.query(`delete from shares where expires_at <= $1::timestamptz`, [logCutoffIso]);
    await tx
      .query(
        `delete from shares where upload_status = 'uploading' and created_at <= $1::timestamptz`,
        [staleUploadIso],
      )
      .catch(() => undefined);
    await tx.query(`delete from share_access_logs where accessed_at <= $1::timestamptz`, [logCutoffIso]);
    await tx
      .query(`delete from share_rate_limits where window_end <= $1::timestamptz`, [iso])
      .catch(() => undefined);
  });
}

function checksum(data: Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

function checksumEqual(aHex: string, bHex: string): boolean {
  if (aHex.length !== bHex.length) return false;
  return timingSafeEqual(Buffer.from(aHex, "utf8"), Buffer.from(bHex, "utf8"));
}

function isoOf(v: string | Date): string {
  if (v instanceof Date) return v.toISOString();
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? String(v) : d.toISOString();
}

async function logAccess(sql: Sql, shareId: number, status: string, now: Date): Promise<void> {
  await sql.query(
    `insert into share_access_logs (share_id, accessed_at, access_status) values ($1, $2::timestamptz, $3)`,
    [shareId, now.toISOString(), status],
  );
}

export async function createShare(sql: Sql, body: Uint8Array, now: Date): Promise<Response> {
  if (body.byteLength > MAX_BODY) return json({ error: "upload is too large" }, 413);
  let bundle: Bundle;
  try {
    bundle = parseBundle(body);
  } catch (err) {
    return json({ error: err instanceof Error ? err.message : "invalid bundle" }, 400);
  }
  await sweep(sql, now);
  const token = newToken();
  const tokenHash = hashToken(token);
  const expires = new Date(now.getTime() + HOUR_MS);

  const id = await withTx(sql, async (tx) => {
    const rows = await tx.query<{ id: number }>(
      `insert into shares (token_hash, qr_type, file_name, file_size, qr_count, protocol_version, upload_status, total_assets, manifest_json, created_at, expires_at, status)
       values ($1, $2, $3, $4, $5, $6, 'complete', $7, $8, $9::timestamptz, $10::timestamptz, 'active')
       returning id`,
      [
        tokenHash,
        bundle.qrType,
        bundle.fileName,
        bundle.fileSize,
        bundle.qrCount,
        bundle.protocolVersion,
        bundle.assets.length,
        bundle.manifestJson ?? null,
        now.toISOString(),
        expires.toISOString(),
      ],
    );
    const shareId = Number(rows[0]?.id);
    if (!shareId) return 0;
    for (let i = 0; i < bundle.assets.length; i += 1) {
      const asset = bundle.assets[i];
      const logical = `shares/${shareId}/${i}.${KIND_EXT[asset.kind]}`;
      await tx.query(
        `insert into qr_assets (share_id, asset_path, sequence_number, checksum, content) values ($1, $2, $3, $4, $5)`,
        [shareId, logical, i, checksum(asset.data), asset.data],
      );
    }
    return shareId;
  });

  if (!id) return json({ error: "could not store share" }, 500);
  return json(
    {
      token,
      path: `/s/${token}`,
      expiresAt: expires.toISOString(),
      qrCount: bundle.qrCount,
      assetCount: bundle.assets.length,
      protocolVersion: bundle.protocolVersion,
    },
    201,
  );
}

export async function initChunkedShare(sql: Sql, rawJson: Uint8Array, now: Date): Promise<Response> {
  if (rawJson.byteLength > MAX_JSON_INIT_BYTES) return json({ error: "init payload too large" }, 413);
  let input: Record<string, unknown>;
  try {
    input = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(rawJson));
  } catch {
    return json({ error: "invalid JSON" }, 400);
  }
  const qrType = input.qrType === "single" ? "single" : input.qrType === "multi" ? "multi" : null;
  if (!qrType) return json({ error: "qrType must be single or multi" }, 400);
  const fileName = safeName(String(input.fileName ?? "file"));
  const fileSize = Number(input.fileSize ?? 0);
  const qrCount = Number(input.qrCount ?? 0);
  const totalAssets = Number(input.totalAssets ?? qrCount);
  const protocolVersion = Number(input.protocolVersion ?? 2) === 1 ? 1 : 2;
  const manifestJson =
    input.manifest && typeof input.manifest === "object" ? JSON.stringify(input.manifest) : null;

  if (!Number.isFinite(fileSize) || fileSize < 1 || fileSize > MAX_SHARE_TOTAL_BYTES) {
    return json({ error: `online share supports 1..${MAX_SHARE_TOTAL_BYTES} byte files` }, 400);
  }
  if (!Number.isInteger(qrCount) || qrCount < 1 || qrCount > MAX_TOTAL_SHARE_ASSETS) {
    return json({ error: `online share supports 1..${MAX_TOTAL_SHARE_ASSETS} QR codes` }, 400);
  }
  if (!Number.isInteger(totalAssets) || totalAssets < 1 || totalAssets > MAX_TOTAL_SHARE_ASSETS) {
    return json({ error: `totalAssets must be 1..${MAX_TOTAL_SHARE_ASSETS}` }, 400);
  }
  if (manifestJson && manifestJson.length > 32 * 1024) {
    return json({ error: "manifest exceeds 32 KB limit" }, 400);
  }

  await sweep(sql, now);
  const token = newToken();
  const tokenHash = hashToken(token);
  const expires = new Date(now.getTime() + HOUR_MS);

  const rows = await sql.query<{ id: number }>(
    `insert into shares (token_hash, qr_type, file_name, file_size, qr_count, protocol_version, upload_status, total_assets, manifest_json, created_at, expires_at, status)
     values ($1, $2, $3, $4, $5, $6, 'uploading', $7, $8, $9::timestamptz, $10::timestamptz, 'active')
     returning id`,
    [
      tokenHash,
      qrType,
      fileName,
      fileSize,
      qrCount,
      protocolVersion,
      totalAssets,
      manifestJson,
      now.toISOString(),
      expires.toISOString(),
    ],
  );
  if (!rows[0]?.id) return json({ error: "could not create upload session" }, 500);

  return json(
    {
      token,
      path: `/s/${token}`,
      chunkEndpoint: `/api/shares/${token}/chunks`,
      finalizeEndpoint: `/api/shares/${token}/finalize`,
      maxChunkBytes: MAX_BODY,
      maxTotalBytes: MAX_SHARE_TOTAL_BYTES,
      expiresAt: expires.toISOString(),
    },
    201,
  );
}

export async function uploadShareChunk(
  sql: Sql,
  token: string,
  body: Uint8Array,
  now: Date,
): Promise<Response> {
  if (body.byteLength > MAX_BODY) return json({ error: "chunk exceeds 8 MB limit" }, 413);
  const row = await loadShare(sql, token);
  if (!row) return json({ error: "not found" }, 404);
  if (isExpired(row, now)) return expireResponse(sql, row, now);
  if (row.upload_status !== "uploading") return json({ error: "share is already finalized" }, 409);

  let assets: AssetIn[];
  try {
    assets = parseChunkPayload(body);
  } catch (err) {
    return json({ error: err instanceof Error ? err.message : "invalid chunk payload" }, 400);
  }

  const maxAssets = Number(row.total_assets || MAX_TOTAL_SHARE_ASSETS);
  for (const a of assets) {
    if ((a.seq ?? -1) < 0 || (a.seq ?? 0) >= maxAssets) {
      return json({ error: `asset sequence ${a.seq} out of bounds` }, 400);
    }
  }

  const chunkSum = assets.reduce((acc, a) => acc + a.data.length, 0);
  const result = await withTx(sql, async (tx) => {
    const usedRows = await tx.query<{ used_bytes: number; cnt: number }>(
      `select coalesce(sum(octet_length(content)), 0) as used_bytes, count(*) as cnt from qr_assets where share_id = $1`,
      [row.id],
    );
    const usedBytes = Number(usedRows[0]?.used_bytes ?? 0);
    if (usedBytes + chunkSum > MAX_SHARE_TOTAL_BYTES) {
      return { ok: false as const, status: 413, error: "share cumulative storage cap (128 MB) exceeded" };
    }
    for (const a of assets) {
      const seq = a.seq!;
      const logical = `shares/${row.id}/${seq}.${KIND_EXT[a.kind]}`;
      await tx.query(
        `insert into qr_assets (share_id, asset_path, sequence_number, checksum, content)
         values ($1, $2, $3, $4, $5)
         on conflict (share_id, sequence_number) do update set
           asset_path = excluded.asset_path,
           checksum = excluded.checksum,
           content = excluded.content`,
        [row.id, logical, seq, checksum(a.data), a.data],
      );
    }
    const after = await tx.query<{ cnt: number }>(
      `select count(*) as cnt from qr_assets where share_id = $1`,
      [row.id],
    );
    return { ok: true as const, storedAssets: Number(after[0]?.cnt ?? 0) };
  });

  if (!result.ok) return json({ error: result.error }, result.status);
  return json({ ok: true, storedAssets: result.storedAssets, totalAssets: maxAssets }, 200);
}

export async function finalizeShareUpload(sql: Sql, token: string, now: Date): Promise<Response> {
  const row = await loadShare(sql, token);
  if (!row) return json({ error: "not found" }, 404);
  if (isExpired(row, now)) return expireResponse(sql, row, now);
  if (row.upload_status === "complete") {
    return json({
      token,
      path: `/s/${token}`,
      expiresAt: isoOf(row.expires_at),
      qrCount: Number(row.qr_count),
      assetCount: Number(row.total_assets || row.qr_count),
    });
  }
  const counts = await sql.query<{ cnt: number }>(
    `select count(*) as cnt from qr_assets where share_id = $1`,
    [row.id],
  );
  const stored = Number(counts[0]?.cnt ?? 0);
  const expected = Number(row.total_assets || 0);
  if (stored < expected) {
    return json({ error: `upload incomplete: ${stored} of ${expected} assets stored` }, 400);
  }
  await sql.query(`update shares set upload_status = 'complete' where id = $1`, [row.id]);
  return json({
    token,
    path: `/s/${token}`,
    expiresAt: isoOf(row.expires_at),
    qrCount: Number(row.qr_count),
    assetCount: stored,
    protocolVersion: Number(row.protocol_version || 1),
  });
}

async function loadShare(sql: Sql, token: string): Promise<ShareRow | null> {
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
  const rows = await sql.query<ShareRow>(
    `select id, token_hash, qr_type, file_name, file_size, qr_count, protocol_version, upload_status, total_assets, manifest_json, created_at, expires_at, status
     from shares where token_hash = $1`,
    [hashToken(token)],
  );
  return rows[0] ?? null;
}

function isExpired(row: ShareRow, now: Date): boolean {
  return row.status === "expired" || new Date(isoOf(row.expires_at)).getTime() <= now.getTime();
}

export async function readShare(sql: Sql, token: string, now: Date): Promise<Response> {
  await sweep(sql, now);
  const row = await loadShare(sql, token);
  if (!row) return json({ error: "not found" }, 404);
  if (isExpired(row, now)) return expireResponse(sql, row, now);
  if (row.upload_status === "uploading") return json({ error: "share is still uploading" }, 409);

  await logAccess(sql, Number(row.id), "200", now);
  const assets = await sql.query<{ sequence_number: number; checksum: string; asset_path: string }>(
    `select sequence_number, checksum, asset_path from qr_assets where share_id = $1 order by sequence_number`,
    [row.id],
  );
  return json({
    protocolVersion: Number(row.protocol_version || 1),
    qrType: row.qr_type,
    fileName: row.file_name,
    fileSize: Number(row.file_size),
    qrCount: Number(row.qr_count),
    createdAt: isoOf(row.created_at),
    expiresAt: isoOf(row.expires_at),
    status: "active",
    assets: assets.map((a) => ({
      sequence: Number(a.sequence_number),
      checksum: a.checksum,
      ext: a.asset_path.split(".").pop() ?? "bin",
    })),
  });
}

function asBytes(value: unknown): Uint8Array | null {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (typeof Buffer !== "undefined" && Buffer.isBuffer(value)) return new Uint8Array(value);
  if (typeof value === "string" && value.startsWith("\\x")) {
    const hex = value.slice(2);
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i += 1) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  return null;
}

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

export function crc32(bytes: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i += 1) {
    c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export function zipStore(files: { name: string; data: Uint8Array }[]): Uint8Array {
  const locals: Uint8Array[] = [];
  const centrals: Uint8Array[] = [];
  let offset = 0;
  for (const file of files) {
    const name = new TextEncoder().encode(safeName(file.name));
    const crc = crc32(file.data);
    const local = new Uint8Array(30 + name.length + file.data.length);
    const lv = new DataView(local.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(8, 0, true);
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
  for (const part of locals) {
    out.set(part, p);
    p += part.length;
  }
  for (const part of centrals) {
    out.set(part, p);
    p += part.length;
  }
  out.set(end, p);
  return out;
}

async function expireResponse(sql: Sql, row: ShareRow, now: Date): Promise<Response> {
  await withTx(sql, async (tx) => {
    await logAccess(tx, Number(row.id), "410", now);
    await tx.query(`delete from qr_assets where share_id = $1`, [row.id]);
    await tx.query(`update shares set status = 'expired' where id = $1`, [row.id]);
  });
  return json({ error: "expired", expiresAt: isoOf(row.expires_at) }, 410);
}

export async function readAsset(
  sql: Sql,
  token: string,
  seq: number,
  now: Date,
  inline: boolean,
): Promise<Response> {
  await sweep(sql, now);
  const row = await loadShare(sql, token);
  if (!row) return json({ error: "not found" }, 404);
  if (isExpired(row, now)) return expireResponse(sql, row, now);
  if (row.upload_status === "uploading") return json({ error: "share is still uploading" }, 409);

  const rows = await sql.query<{ content: unknown; checksum: string; asset_path: string }>(
    `select content, checksum, asset_path from qr_assets where share_id = $1 and sequence_number = $2`,
    [row.id, seq],
  );
  const asset = rows[0];
  if (!asset) return json({ error: "not found" }, 404);
  const bytes = asBytes(asset.content);
  if (!bytes) return json({ error: "asset unreadable" }, 500);
  if (!checksumEqual(checksum(bytes), asset.checksum)) return json({ error: "checksum mismatch" }, 500);
  const ext = asset.asset_path.split(".").pop() ?? "bin";
  const isSafeInlineSvg = ext === "svg" && inline && !UNSAFE_SVG_RE.test(new TextDecoder().decode(bytes));
  const mime =
    ext === "png" && inline
      ? "image/png"
      : isSafeInlineSvg
        ? "image/svg+xml; charset=utf-8"
        : ext === "pdf"
          ? "application/pdf"
          : ext === "zip"
            ? "application/zip"
            : "application/octet-stream";
  await logAccess(sql, Number(row.id), "200", now);
  return bin(
    bytes,
    mime,
    safeName(`${row.file_name}-${seq}.${ext}`),
    (inline && ext === "png") || isSafeInlineSvg,
  );
}

export async function readBundle(sql: Sql, token: string, now: Date): Promise<Response> {
  await sweep(sql, now);
  const row = await loadShare(sql, token);
  if (!row) return json({ error: "not found" }, 404);
  if (isExpired(row, now)) return expireResponse(sql, row, now);
  if (row.upload_status === "uploading") return json({ error: "share is still uploading" }, 409);

  const metas = await sql.query<{ sequence_number: number; asset_path: string; checksum: string }>(
    `select sequence_number, asset_path, checksum from qr_assets where share_id = $1 order by sequence_number`,
    [row.id],
  );
  if (!metas.length) return json({ error: "share has no assets" }, 404);
  await logAccess(sql, Number(row.id), "200", now);

  // Stream ZIP entries in bounded SQL batches of 8 rows to keep server memory constant
  const enc = new TextEncoder();
  const padDigits = Math.max(3, String(metas.length).length);
  const BATCH_SIZE = 8;

  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      try {
        let offset = 0;
        const centrals: { nameBytes: Uint8Array; crc: number; size: number; localOffset: number }[] = [];

        const emitFile = (entryName: string, data: Uint8Array) => {
          const nameBytes = enc.encode(safeName(entryName));
          const crc = crc32(data);
          const localHeader = new Uint8Array(30 + nameBytes.length);
          const lv = new DataView(localHeader.buffer);
          lv.setUint32(0, 0x04034b50, true);
          lv.setUint16(4, 20, true);
          lv.setUint16(6, 0x0800, true);
          lv.setUint16(8, 0, true);
          lv.setUint32(14, crc, true);
          lv.setUint32(18, data.length, true);
          lv.setUint32(22, data.length, true);
          lv.setUint16(26, nameBytes.length, true);
          localHeader.set(nameBytes, 30);
          controller.enqueue(localHeader);
          if (data.length) controller.enqueue(data);
          centrals.push({ nameBytes, crc, size: data.length, localOffset: offset });
          offset += localHeader.length + data.length;
        };

        if (row.manifest_json) {
          emitFile("manifest.json", enc.encode(row.manifest_json));
        }

        for (let start = 0; start < metas.length; start += BATCH_SIZE) {
          const batchMetas = metas.slice(start, start + BATCH_SIZE);
          const minSeq = Number(batchMetas[0].sequence_number);
          const maxSeq = Number(batchMetas[batchMetas.length - 1].sequence_number);
          const batchRows = await sql.query<{
            sequence_number: number;
            content: unknown;
            asset_path: string;
            checksum: string;
          }>(
            `select sequence_number, content, asset_path, checksum from qr_assets
             where share_id = $1 and sequence_number >= $2 and sequence_number <= $3
             order by sequence_number`,
            [row.id, minSeq, maxSeq],
          );
          for (const asset of batchRows) {
            const bytes = asBytes(asset.content);
            if (!bytes || !checksumEqual(checksum(bytes), asset.checksum)) {
              throw new Error("checksum mismatch");
            }
            const ext = asset.asset_path.split(".").pop() ?? "bin";
            const fileName = `qrdrop-${String(Number(asset.sequence_number) + 1).padStart(padDigits, "0")}.${ext}`;
            emitFile(fileName, bytes);
          }
        }

        const cdStart = offset;
        let cdSize = 0;
        for (const c of centrals) {
          const cd = new Uint8Array(46 + c.nameBytes.length);
          const cv = new DataView(cd.buffer);
          cv.setUint32(0, 0x02014b50, true);
          cv.setUint16(4, 20, true);
          cv.setUint16(6, 20, true);
          cv.setUint16(8, 0x0800, true);
          cv.setUint32(16, c.crc, true);
          cv.setUint32(20, c.size, true);
          cv.setUint32(24, c.size, true);
          cv.setUint16(28, c.nameBytes.length, true);
          cv.setUint32(42, c.localOffset, true);
          cd.set(c.nameBytes, 46);
          controller.enqueue(cd);
          cdSize += cd.length;
        }

        const end = new Uint8Array(22);
        const ev = new DataView(end.buffer);
        ev.setUint32(0, 0x06054b50, true);
        ev.setUint16(8, Math.min(0xffff, centrals.length), true);
        ev.setUint16(10, Math.min(0xffff, centrals.length), true);
        ev.setUint32(12, cdSize >>> 0, true);
        ev.setUint32(16, cdStart >>> 0, true);
        controller.enqueue(end);
        controller.close();
      } catch (err) {
        controller.error(err);
      }
    },
  });

  return bin(stream, "application/zip", safeName(`${row.file_name}-qrs.zip`), false);
}

function tokenFromPath(pathname: string): string | null {
  const match = pathname.match(/^\/api\/shares\/([A-Za-z0-9_-]{43})(?:\/|$)/);
  return match?.[1] ?? null;
}

export async function handleShareRequest(request: Request, sql: Sql, now = new Date()): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const ip = clientIp(request);
  try {
    if (request.method === "POST" && path === "/api/shares") {
      if (!(await enforceRateLimit(sql, ip, "write", now))) return json({ error: "rate limit" }, 429);
      const body = await readBodyWithLimit(request, MAX_BODY);
      return createShare(sql, body, now);
    }
    if (request.method === "POST" && path === "/api/shares/init") {
      if (!(await enforceRateLimit(sql, ip, "write", now))) return json({ error: "rate limit" }, 429);
      const body = await readBodyWithLimit(request, MAX_JSON_INIT_BYTES);
      return initChunkedShare(sql, body, now);
    }
    const token = tokenFromPath(path);
    if (!token) return json({ error: "not found" }, 404);

    if (request.method === "POST" && path === `/api/shares/${token}/chunks`) {
      if (!(await enforceRateLimit(sql, ip, "write", now))) return json({ error: "rate limit" }, 429);
      const body = await readBodyWithLimit(request, MAX_BODY);
      return uploadShareChunk(sql, token, body, now);
    }
    if (request.method === "POST" && path === `/api/shares/${token}/finalize`) {
      if (!(await enforceRateLimit(sql, ip, "write", now))) return json({ error: "rate limit" }, 429);
      return finalizeShareUpload(sql, token, now);
    }

    if (request.method !== "GET") return json({ error: "not found" }, 404);
    if (!(await enforceRateLimit(sql, ip, "read", now))) return json({ error: "rate limit" }, 429);

    if (path === `/api/shares/${token}`) return readShare(sql, token, now);
    const asset = path.match(/^\/api\/shares\/[A-Za-z0-9_-]{43}\/assets\/(\d+)$/);
    if (asset) {
      const seq = Number(asset[1]);
      if (!Number.isInteger(seq) || seq < 0 || seq > MAX_TOTAL_SHARE_ASSETS) {
        return json({ error: "bad sequence" }, 400);
      }
      return readAsset(sql, token, seq, now, url.searchParams.get("inline") === "1");
    }
    if (path === `/api/shares/${token}/bundle`) return readBundle(sql, token, now);
    return json({ error: "not found" }, 404);
  } catch (err) {
    if (err instanceof BodyTooLargeError) return json({ error: err.message }, err.status);
    console.error("[qrdrop] share request failed", err instanceof Error ? err.message : "error");
    return json({ error: "share request failed" }, 500);
  }
}
