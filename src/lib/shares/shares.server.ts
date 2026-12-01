import { createHash, randomBytes } from "node:crypto";
import type { Sql } from "../db.ts";

const HOUR_MS = 60 * 60 * 1000;
const MAX_BODY = 8 * 1024 * 1024;
const MAX_ASSETS = 48;
const MAX_ASSET = 1_500_000;

const KIND_EXT: Record<number, string> = { 1: "png", 2: "svg", 3: "pdf", 4: "zip" };

export type AssetIn = { kind: number; name: string; data: Uint8Array };
export type Bundle = {
  qrType: "single" | "multi";
  fileName: string;
  fileSize: number;
  qrCount: number;
  assets: AssetIn[];
};

type ShareRow = {
  id: number;
  token_hash: string;
  qr_type: string;
  file_name: string;
  file_size: number;
  qr_count: number;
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

export function parseBundle(buf: Uint8Array): Bundle {
  if (buf.length < 12) throw new Error("share bundle is truncated");
  if (buf[0] !== 1) throw new Error("unsupported share bundle");
  const qrType = buf[1] === 1 ? "single" : buf[1] === 2 ? "multi" : null;
  if (!qrType) throw new Error("qr type must be single or multi");
  let o = 2;
  const nameLen = readU16(buf, o);
  o += 2;
  if (nameLen < 1 || nameLen > 120 || o + nameLen + 8 > buf.length) throw new Error("invalid file name");
  const rawName = new TextDecoder().decode(buf.subarray(o, o + nameLen));
  o += nameLen;
  if (/[\u0000-\u001f]/.test(rawName)) throw new Error("invalid file name");
  const fileSize = readU32(buf, o);
  o += 4;
  const qrCount = readU16(buf, o);
  o += 2;
  const assetCount = readU16(buf, o);
  o += 2;
  if (assetCount < 1 || assetCount > MAX_ASSETS) throw new Error(`asset count must be 1..${MAX_ASSETS}`);
  if (qrCount < 1 || qrCount > 100_000) throw new Error("invalid qr count");
  const assets: AssetIn[] = [];
  for (let i = 0; i < assetCount; i += 1) {
    if (o + 7 > buf.length) throw new Error("truncated asset");
    const kind = buf[o];
    o += 1;
    if (!(kind in KIND_EXT)) throw new Error("asset type must be png, svg, pdf, or zip");
    const nlen = readU16(buf, o);
    o += 2;
    if (nlen > 120 || o + nlen + 4 > buf.length) throw new Error("invalid asset name");
    const rawAsset = nlen ? new TextDecoder().decode(buf.subarray(o, o + nlen)) : "";
    o += nlen;
    const dlen = readU32(buf, o);
    o += 4;
    if (dlen < 1 || dlen > MAX_ASSET || o + dlen > buf.length) {
      throw new Error("asset is empty, too large, or truncated");
    }
    assets.push({
      kind,
      name: safeName(rawAsset || `qr-${i}.${KIND_EXT[kind]}`),
      data: buf.slice(o, o + dlen),
    });
    o += dlen;
  }
  if (o !== buf.length) throw new Error("bundle has trailing bytes");
  return { qrType, fileName: safeName(rawName), fileSize, qrCount, assets };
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

function clientIp(request: Request): string {
  const fwd = request.headers.get("x-forwarded-for");
  if (fwd) {
    const first = fwd.split(",")[0]?.trim() ?? "";
    if (/^[0-9a-fA-F:.]{3,64}$/.test(first)) return first;
  }
  return "local";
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

function bin(bytes: Uint8Array, mime: string, filename: string, inline: boolean): Response {
  const headers = new Headers();
  headers.set("content-type", mime);
  if (!inline) headers.set("content-disposition", `attachment; filename="${filename}"`);
  headers.set("x-content-type-options", "nosniff");
  headers.set("referrer-policy", "no-referrer");
  headers.set("cache-control", inline ? "private, max-age=60" : "no-store");
  headers.set("content-security-policy", "default-src 'none'; sandbox");
  return new Response(bytes as unknown as BodyInit, { status: 200, headers });
}

export async function sweep(sql: Sql, now: Date): Promise<void> {
  const iso = now.toISOString();
  await sql.query(
    `delete from qr_assets where share_id in (select id from shares where expires_at <= $1::timestamptz)`,
    [iso],
  );
  await sql.query(
    `update shares set status = 'expired' where expires_at <= $1::timestamptz and status <> 'expired'`,
    [iso],
  );
  await sql.query(`delete from shares where expires_at <= $1::timestamptz - interval '24 hours'`, [iso]);
}

function checksum(data: Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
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
  const rows = await sql.query<{ id: number }>(
    `insert into shares (token_hash, qr_type, file_name, file_size, qr_count, created_at, expires_at, status)
     values ($1, $2, $3, $4, $5, $6::timestamptz, $7::timestamptz, 'active')
     returning id`,
    [
      tokenHash,
      bundle.qrType,
      bundle.fileName,
      bundle.fileSize,
      bundle.qrCount,
      now.toISOString(),
      expires.toISOString(),
    ],
  );
  const id = Number(rows[0]?.id);
  if (!id) return json({ error: "could not store share" }, 500);
  for (let i = 0; i < bundle.assets.length; i += 1) {
    const asset = bundle.assets[i];
    const logical = `shares/${id}/${i}.${KIND_EXT[asset.kind]}`;
    await sql.query(
      `insert into qr_assets (share_id, asset_path, sequence_number, checksum, content) values ($1, $2, $3, $4, $5)`,
      [id, logical, i, checksum(asset.data), asset.data],
    );
  }
  return json(
    {
      token,
      path: `/s/${token}`,
      expiresAt: expires.toISOString(),
      qrCount: bundle.qrCount,
      assetCount: bundle.assets.length,
    },
    201,
  );
}

async function loadShare(sql: Sql, token: string): Promise<ShareRow | null> {
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
  const rows = await sql.query<ShareRow>(
    `select id, token_hash, qr_type, file_name, file_size, qr_count, created_at, expires_at, status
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
  if (isExpired(row, now)) {
    await logAccess(sql, Number(row.id), "410", now);
    await sql.query(`delete from qr_assets where share_id = $1`, [row.id]);
    await sql.query(`update shares set status = 'expired' where id = $1`, [row.id]);
    return json({ error: "expired", expiresAt: isoOf(row.expires_at) }, 410);
  }
  await logAccess(sql, Number(row.id), "200", now);
  const assets = await sql.query<{ sequence_number: number; checksum: string; asset_path: string }>(
    `select sequence_number, checksum, asset_path from qr_assets where share_id = $1 order by sequence_number`,
    [row.id],
  );
  return json({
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

export function crc32(bytes: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i += 1) {
    c ^= bytes[i];
    for (let k = 0; k < 8; k += 1) c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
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
  await logAccess(sql, Number(row.id), "410", now);
  await sql.query(`delete from qr_assets where share_id = $1`, [row.id]);
  await sql.query(`update shares set status = 'expired' where id = $1`, [row.id]);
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
  const rows = await sql.query<{ content: unknown; checksum: string; asset_path: string }>(
    `select content, checksum, asset_path from qr_assets where share_id = $1 and sequence_number = $2`,
    [row.id, seq],
  );
  const asset = rows[0];
  if (!asset) return json({ error: "not found" }, 404);
  const bytes = asBytes(asset.content);
  if (!bytes) return json({ error: "asset unreadable" }, 500);
  if (checksum(bytes) !== asset.checksum) return json({ error: "checksum mismatch" }, 500);
  const ext = asset.asset_path.split(".").pop() ?? "bin";
  const mime =
    ext === "png" && inline
      ? "image/png"
      : ext === "pdf"
        ? "application/pdf"
        : ext === "zip"
          ? "application/zip"
          : "application/octet-stream";
  await logAccess(sql, Number(row.id), "200", now);
  return bin(bytes, inline && ext === "png" ? "image/png" : mime, safeName(`${row.file_name}-${seq}.${ext}`), inline && ext === "png");
}

export async function readBundle(sql: Sql, token: string, now: Date): Promise<Response> {
  await sweep(sql, now);
  const row = await loadShare(sql, token);
  if (!row) return json({ error: "not found" }, 404);
  if (isExpired(row, now)) return expireResponse(sql, row, now);
  const assets = await sql.query<{ sequence_number: number; content: unknown; asset_path: string; checksum: string }>(
    `select sequence_number, content, asset_path, checksum from qr_assets where share_id = $1 order by sequence_number`,
    [row.id],
  );
  const files: { name: string; data: Uint8Array }[] = [];
  for (const asset of assets) {
    const bytes = asBytes(asset.content);
    if (!bytes || checksum(bytes) !== asset.checksum) return json({ error: "checksum mismatch" }, 500);
    const ext = asset.asset_path.split(".").pop() ?? "bin";
    files.push({ name: `${String(asset.sequence_number).padStart(3, "0")}.${ext}`, data: bytes });
  }
  await logAccess(sql, Number(row.id), "200", now);
  return bin(zipStore(files), "application/zip", safeName(`${row.file_name}-qrs.zip`), false);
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
      if (!allowRate(ip, "write", now.getTime())) return json({ error: "rate limit" }, 429);
      const declared = Number(request.headers.get("content-length") || 0);
      if (declared > MAX_BODY) return json({ error: "upload is too large" }, 413);
      return createShare(sql, new Uint8Array(await request.arrayBuffer()), now);
    }
    if (!allowRate(ip, "read", now.getTime())) return json({ error: "rate limit" }, 429);
    const token = tokenFromPath(path);
    if (!token || request.method !== "GET") return json({ error: "not found" }, 404);
    if (path === `/api/shares/${token}`) return readShare(sql, token, now);
    const asset = path.match(/^\/api\/shares\/[A-Za-z0-9_-]{43}\/assets\/(\d+)$/);
    if (asset) {
      const seq = Number(asset[1]);
      if (!Number.isInteger(seq) || seq < 0 || seq > 10_000) return json({ error: "bad sequence" }, 400);
      return readAsset(sql, token, seq, now, url.searchParams.get("inline") === "1");
    }
    if (path === `/api/shares/${token}/bundle`) return readBundle(sql, token, now);
    return json({ error: "not found" }, 404);
  } catch (err) {
    console.error("[qrdrop] share request failed", err instanceof Error ? err.message : "error");
    return json({ error: "share request failed" }, 500);
  }
}
