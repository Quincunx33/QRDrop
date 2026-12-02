# QRDrop

Offline-first file-to-QR transfer engine (Rust/WASM + Web Workers + OPFS/IndexedDB + ZIP64). No accounts, server database, or upload API.

## Architecture Overview

### 1. Offline File-to-QR Engine (No Server Required, 500+ MiB Supported)
Offline transfer preparation, QR rendering, ZIP64 archiving, QR scanning/decoding, Reed-Solomon recovery, and file reconstruction execute 100% inside the browser across a dedicated `WorkerPool` + `qrdrop.wasm` + OPFS/IndexedDB streaming storage:

- **QRDrop V2 Protocol (`QRD2`)**:
  - 32-bit shard indices and total counts (`>65,535` QR shards).
  - 64-bit original and stored file sizes.
  - Bounded 256 KiB streaming chunk frames (`BLOCK_FLAG_COMPRESSED | plain_len | body_len`) using Zstandard (`rusty_zstd`, stored uncompressed when compression does not reduce size).
  - **Encryption**: Argon2id key derivation (`16 MiB`, `t=3`, `p=1`, bounded DoS caps) with CSPRNG 16-byte salt -> unique per-block `XChaCha20-Poly1305` nonces (`blake3("qrdrop v2 block nonce prefix" || transfer_id || salt)[..16] || block_index_be`) and full transfer metadata AAD.
  - **Integrity & Recovery**: Group-by-group GF(256) Reed-Solomon parity (`0%–50%`), header+shard BLAKE3 MAC, and incremental full-file BLAKE3 verification on reconstruction.
  - Full backward compatibility for **QRDrop V1 (`QRD1`)** decoding and assembly.
- **Zero-Whole-File-RAM Pipeline**:
  - Stage 1 slices `File.slice()` in 256 KiB chunks through WASM into OPFS (`SyncAccessHandle` / `WritableStream`) with chunked IndexedDB fallback.
  - Live preview renders any shard index (`#1..N`) on demand in `O(1)` memory.
  - Stage 2 streams RS groups across parallel Web Workers directly into a ZIP64 archive (`FileSystemWritableFileStream` via `showSaveFilePicker` when supported, or OPFS file download), outputting run-merged SVG or compact 1-bit Grayscale PNG images plus `manifest.json`.
- **Receive & Rebuild**:
  - Imports both V1 (no manifest) and V2 `.zip`/ZIP64 archives (`Blob.slice()` random-access reader with path-traversal, CRC32, and streaming ZIP-bomb caps) and individual SVG/PNG/JPEG/WebP QR images.
  - Deterministic script-free SVG rasterization (`safeSvgToGray`) inside Web Workers.
  - Batched IndexedDB persistence + resume across browser reloads.

### 2. Local Persistence

Transfer history, received QR shards, and temporary large-file streams are stored locally with IndexedDB and OPFS. Browser storage is device- and origin-local; clearing site data removes it. Sharing between devices is performed by exporting QR images or ZIP64 files and transferring them out-of-band.

## Commands

```sh
# Install JS dependencies
npm install

# Run development server (port 3000)
npm run dev

# Run QRDrop ZIP64 unit tests
npm run test:qrdrop

# Run full Rust/WASM unit test suite
cargo test --manifest-path core/Cargo.toml

# Run 32 / 100 / 250 / 500 MiB compressible & incompressible benchmarks
cargo test --manifest-path core/Cargo.toml --release --test bench_500m -- --ignored --nocapture

# Build WASM binary to public/core/qrdrop.wasm
cargo build --manifest-path core/Cargo.toml --target wasm32-unknown-unknown --release
cp core/target/wasm32-unknown-unknown/release/qrdrop_core.wasm public/core/qrdrop.wasm

# Production build & Cloudflare Pages build + preflight
npm run build
npm run build:pages
npm run preflight:pages

# Playwright end-to-end browser verification (against running server at :3000)
npm run test:e2e
```

See [CLOUDFLARE_PAGES.md](./CLOUDFLARE_PAGES.md) for Cloudflare Pages static deployment configuration.


## Cloudflare Pages deployment

The `qrdrop` Pages project builds the `main` branch with:

```sh
npm ci
npm run build:pages
``

The Pages output directory is `dist`. The offline QR and image-steganography tools run in the browser and do not require a database. The optional one-hour online share API requires a durable Postgres connection: configure a Cloudflare Hyperdrive binding named `HYPERDRIVE` (or a `DATABASE_URL` secret) before enabling that feature in production. Do not rely on in-memory PGLite for Cloudflare deployments.
