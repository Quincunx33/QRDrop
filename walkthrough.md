# Security Summary

**Reviewed Files**: 26
**Issues Resolved**: 6

### Issues Resolved

| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Unbounded Upload Streaming | `src/lib/shares/shares.server.ts` | 252 | Requests omitting `Content-Length` or sending chunked bodies could buffer past the 8 MiB request limit before rejection, and the Fastify proxy omitted an explicit body limit. | High | Fixed | Replaced full buffering with `readBodyWithLimit` cancelling the stream immediately past `MAX_BODY`, enforced cumulative 128 MiB per-share quota in Postgres transactions, and added `bodyLimit: 8 * 1024 * 1024` in `services/qrdrop-api/server.mjs`. |
| Active SVG Content (XSS) | `src/lib/shares/shares.server.ts` | 84 | Uploaded QR assets were only checked superficially without verifying magic headers or rejecting embedded `<script>`, `<foreignObject>`, `<iframe>`, `vbscript:`, or event handlers when served inline. | High | Fixed | Enforced magic-byte validation for PNG/PDF/ZIP, strict UTF-8 & active-content rejection (`UNSAFE_SVG_RE`) on upload and inline render, strict `sandbox` CSP headers, and non-executing SVG geometry parsing in `public/qrdrop/qr-render.js`. |
| Spoofed Rate-Limit Bypass | `src/lib/shares/shares.server.ts` | 316 | Client IPs trusted arbitrary `X-Forwarded-For` headers and used an isolate-local memory map that bypassed limits across workers or restarts. | Medium | Fixed | Trusted `cf-connecting-ip` only when `QRDROP_CLOUDFLARE_RUNTIME="true"`, rejected `X-Forwarded-For` unless `TRUST_PROXY_IP="true"`, and backed quotas with atomic Postgres upserts in `share_rate_limits`. |
| ZIP64 Path Traversal & Expansion | `public/qrdrop/zip64.js` | 27 | Importing crafted ZIP archives needed strict normalization against `../` entry names, out-of-bounds offsets, and compressed payload bombs. | High | Fixed | Added `sanitizeZipEntryPath` rejecting traversal/NUL/absolute names, bounded central directory offsets, CRC32 verification, and streaming `DecompressionStream` byte cutoffs (`maxEntryBytes` and `maxTotalUncompressed`). |
| Vulnerable Auth Dependency | `package.json` | 62 | `better-auth` (`1.6.35`) carried critical/high upstream advisories (`GHSA-965c-763c-88jm`, `GHSA-r4xp-prcw-77qf`, `GHSA-q84f-53jg-9ppm`). | High | Fixed | Upgraded `better-auth` to `1.7.29` (verified zero advisories via `bun audit`) and migrated `src/lib/auth/client.ts` & `src/lib/auth/popup.server.ts` to the `signIn.social` / `signInSocial` APIs. |
| Unverified Header & KDF Bounds | `core/src/v2.rs` | 328 | Legacy V1 lacked 32-bit shard scaling, unique per-block nonces, and modern memory-hard KDF enforcement. | High | Fixed | Introduced versioned `QRD2` protocol with constant-time keyed BLAKE3 header+shard MAC checks, Argon2id parameter bounds (`1 MiB..128 MiB`), per-block nonces (`transfer_id \|\| salt \|\| block_index`), AAD metadata binding, and overflow-checked 64-bit sizes. |

### Safeguards Verified

| Area | File | How It's Protected |
|---|---|---|
| Offline Client-Only Crypto | `core/src/v2.rs` | Passwords, file plaintext, and Argon2id key derivation (`Zeroizing`) remain solely inside the client WASM worker; `/api/shares*` receives only rendered QR images and public metadata. |
| SQL Parameterization & Atomicity | `src/lib/db.ts` | Every query uses `$1..$n` placeholders, and multi-statement share creation, chunk ingestion, and expiry cleanup run inside single-connection `.tx()` Postgres/PGLite transactions. |
| Timing-Safe Integrity Checks | `src/lib/shares/shares.server.ts` | Asset SHA-256 verification and V2 MAC verification use constant-time equality (`timingSafeEqual` / `ct_eq`). |
| Authentication & Routing Boundaries | `src/routes/api/auth/$.ts` | `/api/auth/$` cleanly delegates to `auth.handler` when auth is enabled and returns JSON `null` for `/get-session` when `VITE_AUTH_ENABLED=false`; Cloudflare Pages fails closed without `HYPERDRIVE` or `DATABASE_URL`. |

---

## PoC Verification

### 1. Streaming 413 Cutoff Without Content-Length

#### Summary
| Field | Value |
|---|---|
| Issue Type | Unbounded Request Buffering |
| Impact | High |
| Affected File | `src/lib/shares/shares.server.ts:252` |
| Test Scenario | Streamed chunked `POST /api/shares` payload (8 MiB + 1 KiB) omitting the `Content-Length` header. |

#### How It Was Fixed
`readBodyWithLimit(request, maxBytes)` inspects `Content-Length` when provided and also reads `request.body.getReader()` incrementally, cancelling the stream and throwing `BodyTooLargeError(413)` the moment cumulative bytes exceed `MAX_BODY` (8 MiB).

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `handleShareRequest` routes `POST /api/shares` to `readBodyWithLimit(request, MAX_BODY)` (`shares.server.ts:970`). | Stream reader opens without requiring `Content-Length` |
| 2 | `reader.read()` increments `total` and hits `total > maxBytes` at `shares.server.ts:268`. | Calls `reader.cancel()` and throws `BodyTooLargeError(413)` |
| 3 | Catch block at `shares.server.ts:1006` returns JSON `413` (`{"error":"upload is too large"}`). | **Handled Safely** |

#### Conclusion
**Fix Verified** - Verified by `shares.server.test.ts` test #2; oversized chunked bodies abort before full memory allocation.

---

### 2. Active SVG XSS Injection on Upload and Rendering

#### Summary
| Field | Value |
|---|---|
| Issue Type | Stored Cross-Site Scripting / Active Content Upload |
| Impact | High |
| Affected File | `src/lib/shares/shares.server.ts:84` |
| Test Scenario | Share bundle containing an SVG QR asset (`kind = 2`) embedding `<script>alert(1)</script>` or `<svg onload=alert(1)>`. |

#### How It Was Fixed
Both `validateAssetContent` on upload and `readAsset` on inline serving scan UTF-8 SVG text against `UNSAFE_SVG_RE`, while `bin()` attaches `content-security-policy: default-src 'none'; sandbox` and `x-content-type-options: nosniff`. Client-side SVG import (`safeSvgToGray` in `public/qrdrop/qr-render.js`) parses `<rect>` and `<path>` coordinates algebraically without mounting SVGs into the DOM.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `parseBundle` / `parseChunkPayload` parses asset `kind = 2` and invokes `validateAssetContent(2, data)` (`shares.server.ts:191`). | Enters SVG content validator |
| 2 | `UNSAFE_SVG_RE.test(text)` matches `<script` / `onload=` / `<foreignObject` / `<use` (`shares.server.ts:91`). | Throws `"unsafe SVG active content rejected"` |
| 3 | `createShare` catches error at `shares.server.ts:450` and returns HTTP `400` without database writes. | **Handled Safely** |

#### Conclusion
**Fix Verified** - Verified by `shares.server.test.ts` test #1; active SVG payloads cannot be persisted or executed inline.

---

### 3. Spoofed `X-Forwarded-For` Rate-Limit Bypass

#### Summary
| Field | Value |
|---|---|
| Issue Type | Rate-Limit Spoofing & Isolate Bypass |
| Impact | Medium |
| Affected File | `src/lib/shares/shares.server.ts:316` |
| Test Scenario | 31 consecutive `POST /api/shares` requests rotating fake `X-Forwarded-For: 198.51.100.<n>` headers while sharing the same client context. |

#### How It Was Fixed
`clientIp()` ignores `X-Forwarded-For` unless `TRUST_PROXY_IP="true"`, trusts `cf-connecting-ip` only when `QRDROP_CLOUDFLARE_RUNTIME="true"`, and `enforceRateLimit()` atomically increments counters in Postgres (`share_rate_limits`).

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `handleShareRequest` computes `clientIp(request)` (`shares.server.ts:966`). | Ignores spoofed `X-Forwarded-For` (`shares.server.ts:354`) |
| 2 | Requests 1..30 increment the single hashed `bucket_key` in `share_rate_limits` (`shares.server.ts:328`). | Allowed while `hit_count <= 30` |
| 3 | Request 31 yields `hits = 31 > 30`; handler returns HTTP `429` (`shares.server.ts:969`). | **Handled Safely** |

#### Conclusion
**Fix Verified** - Verified by `shares.server.test.ts` test #4; rotating `X-Forwarded-For` headers cannot evade durable write quotas.

---

### 4. ZIP64 Path Traversal and Decompression Bomb

#### Summary
| Field | Value |
|---|---|
| Issue Type | Archive Path Traversal & Resource Exhaustion |
| Impact | High |
| Affected File | `public/qrdrop/zip64.js:27` |
| Test Scenario | Crafted ZIP archive containing `../../etc/passwd` entries or a deflate-compressed entry expanding beyond its declared `uncompSize` / `maxEntryBytes`. |

#### How It Was Fixed
`ZipReader.open()` passes every non-directory filename through `sanitizeZipEntryPath()` and bounds `localOffset + 30 + compSize <= cdOffset`. `ZipReader.readEntry()` streams `DecompressionStream("deflate-raw")`, aborts immediately if inflated bytes exceed `entry.uncompSize` or `maxEntryBytes`, tracks `cumulativeRead <= maxTotalUncompressed`, and verifies `crc32Fast`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `ZipReader.open()` decodes central directory entry name (`zip64.js:371`) and calls `sanitizeZipEntryPath(rawName)` (`zip64.js:399`). | Throws `"Path traversal rejected in ZIP entry"` on `..`, leading `/`, or `\0` |
| 2 | During `readEntry()`, `DecompressionStream` reader tracks `total += value.length` (`zip64.js:466`). | Cancels stream & throws `"ZIP bomb / size mismatch detected"` if `total > limit` |
| 3 | Verified CRC32 match before returning entry bytes (`zip64.js:489`). | **Handled Safely** |

#### Conclusion
**Fix Verified** - Verified by `zip64.test.mjs` tests #1, #2 (66,000-entry ZIP64 EOCD64 roundtrip), and #3 (deflate + ZIP bomb enforcement).

---

### 5. Auth Dependency Advisories

#### Summary
| Field | Value |
|---|---|
| Issue Type | Known Upstream Auth Package Vulnerabilities |
| Impact | High |
| Affected File | `package.json:62` |
| Test Scenario | `bun audit` against `better-auth@1.6.35` flagged OAuth state / proxy / adapter advisories (`GHSA-965c-763c-88jm`, `GHSA-r4xp-prcw-77qf`, `GHSA-q84f-53jg-9ppm`). |

#### How It Was Fixed
Upgraded `better-auth` to `1.7.29` and updated `src/lib/auth/client.ts` & `src/lib/auth/popup.server.ts` to call `signIn.social` / `signInSocial`. Re-running `bun audit` across all 487 resolved packages returned zero vulnerabilities.

#### Conclusion
**Fix Verified** - Verified by `bun audit` (`No vulnerabilities found`), `npm run typecheck`, `npm run check:auth`, and `gate-identity.test.ts` + `sign-in-gate.test.ts` (`59/59` passing).

---

## Performance & Scale Verification

### Rust V2 Streaming Benchmarks (`cargo test --release --test bench_500m -- --ignored --nocapture`)
Measured end-to-end streaming Stage 1 (BLAKE3 + Zstd 256 KiB blocks), group-by-group Reed-Solomon encode + simulated missing shard loss + reconstruction (`rs_rt`), streaming block decryption/decompression/BLAKE3 verification (`dec`), and sample Version 40 ECC L QR matrix rendering (`20` codes per batch):

| Input Size & Pattern | Total Shards | Est. Shards | Stored Stream | Stage 1 | RS Round-Trip | Decode + Verify | 20× v40 QRs | Total Pipeline |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **32 MiB** (compressible) | 186 | 13,291 | 0.45 MiB | 99.3 ms | 10.3 ms | 64.5 ms | 407.0 ms | 583.3 ms |
| **32 MiB** (incompressible) | 13,263 | 13,263 | 32.00 MiB | 69.3 ms | 471.6 ms | 19.2 ms | 438.1 ms | 1,025.9 ms |
| **100 MiB** (compressible) | 582 | 41,548 | 1.40 MiB | 144.1 ms | 16.7 ms | 71.3 ms | 387.6 ms | 621.5 ms |
| **100 MiB** (incompressible) | 41,458 | 41,458 | 100.00 MiB | 185.6 ms | 1,464.2 ms | 51.0 ms | 749.9 ms | 2,541.8 ms |
| **250 MiB** (compressible) | 1,452 | 103,867 | 3.50 MiB | 621.1 ms | 67.8 ms | 372.7 ms | 696.9 ms | 1,765.1 ms |
| **250 MiB** (incompressible) | 103,644 | 103,644 | 250.01 MiB | 899.2 ms | 3,918.3 ms | 154.6 ms | 433.9 ms | 5,641.4 ms |
| **500 MiB** (compressible) | 2,904 | 207,734 | 6.99 MiB | 792.1 ms | 118.9 ms | 427.0 ms | 484.2 ms | 1,836.4 ms |
| **500 MiB** (incompressible) | **207,289** | 207,289 | 500.02 MiB | 1,210.1 ms | 12,108.8 ms | 451.4 ms | 583.2 ms (~29 ms/QR) | **15,224.1 ms** |

- Confirmed V2 exceeds the V1 65,535-shard ceiling (**207,289 shards** for 500 MiB incompressible data) with exact worst-case preflight shard prediction (`est == shards` for incompressible inputs) and zero whole-file allocations.
- Note: Linux container `/proc/self/status` omits `VmHWM` (`0.0 MiB` reported by `/proc/self/status`); Rust/WASM memory stays bounded to one 256 KiB zstd/crypto block plus one 64-shard RS group (`~180 KiB`).

### Browser E2E, Build & Cloudflare Pages Verification
- **Rust unit suite** (`cargo test`): 15/15 passed (`v2::tests` + V1 backward compatibility).
- **ZIP64 & Share API suite** (`npm run test:qrdrop`): 8/8 passed (66,000-entry ZIP64 EOCD64, streaming 413, SVG XSS, chunked upload lifecycle, 1-hour expiry sweep, durable DB rate limits, single-connection transaction rollbacks).
- **Playwright Browser E2E** (`npm run test:e2e`): Passed with 0 console/page errors — verified unencrypted SVG ZIP64 roundtrip, Argon2id encrypted PNG ZIP64 + IndexedDB reload resume + wrong-passphrase rejection, 1-hour `/s/:token` share upload + viewer + bundle rebuild, 390×844 mobile viewport responsiveness, and `/api/auth/get-session` returning JSON `null`.
- **Cloudflare Pages Build & Preflight** (`npm run build`, `npm run build:pages`, `npm run preflight:pages`): All succeeded; `dist/_worker.js` and `dist/core/qrdrop.wasm` generated cleanly. External deployment follow-up: provision a Cloudflare Hyperdrive config (`npx wrangler hyperdrive create ...`), add its ID to `wrangler.jsonc`, and run `npm run db:migrate` against the target Postgres database before serving live `/api/shares*` traffic.
