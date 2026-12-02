//! QRDrop core — file packaging, QR symbol coding, Zstandard, Reed-Solomon,
//! BLAKE3, Argon2id (V2), and XChaCha20-Poly1305.
//!
//! V1 (`QRD1`) header is 192 bytes; V2 (`QRD2`) supports 32-bit shard counts,
//! 64-bit file sizes, Argon2id KDF, and bounded-memory streaming blocks.
//! The FFI blobs exchanged with JavaScript are little-endian and documented
//! on each exported function.

pub mod stego;
pub mod v2;
pub use stego::*;
pub use v2::*;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use qrcode::{Color, EcLevel, QrCode, Version};
use reed_solomon_erasure::galois_8::ReedSolomon;
use serde::Deserialize;
use serde_json::{json, Value};

pub const HEADER_LEN: usize = 192;
pub const MAGIC: &[u8; 4] = b"QRD1";
pub const PROTO: u8 = 1;
pub const MAX_FILE: usize = 32 * 1024 * 1024;
const NAME_CAP: usize = 86;
const GROUP_CAP_DEFAULT: usize = 32;
const FIELD_LIMIT: usize = 255;
const KDF_ROUNDS: u32 = 4096;

// wasm32-unknown-unknown cannot use the OS RNG. ahash (via zstd's maps) may
// ask getrandom for a hash seed. That seed is not a file key. Salt and the
// transfer id always come from the caller.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod wasm_entropy {
    use std::cell::Cell;

    use getrandom::register_custom_getrandom;

    fn fill(dest: &mut [u8]) -> Result<(), getrandom::Error> {
        thread_local! {
            static COUNTER: Cell<u64> = const { Cell::new(0xA5A5_5A5A_C3C3_3C3C) };
        }
        COUNTER.with(|cell| {
            let mut n = cell.get();
            for byte in dest {
                n = n.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(1);
                *byte = (n >> 33) as u8;
            }
            cell.set(n);
        });
        Ok(())
    }

    register_custom_getrandom!(fill);
}

pub(crate) const FLAG_COMPRESS: u8 = 0x01;
pub(crate) const FLAG_ENCRYPT: u8 = 0x02;
pub(crate) const FLAG_PARITY: u8 = 0x04;

#[derive(Clone, Debug)]
pub struct Chunk {
    pub index: u16,
    pub flags: u8,
    pub version: u8,
    pub ecc: u8,
    pub width: u16,
    pub payload: Vec<u8>,
    pub bitmap: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Package {
    pub meta: Value,
    pub chunks: Vec<Chunk>,
}

#[derive(Debug)]
pub enum AssembleResult {
    File { name: String, bytes: Vec<u8>, blake3: [u8; 32] },
    NeedMore { missing: Vec<u16> },
    Failed { code: u8, message: String },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RequestMeta {
    name: String,
    mode: String,
    ecc: String,
    #[serde(default)]
    version: u8,
    #[serde(default = "default_vmax")]
    version_max: u8,
    #[serde(default)]
    version_lock: bool,
    #[serde(default = "default_compress")]
    compress: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    parity_permille: u32,
    transfer_id_hex: String,
    #[serde(default)]
    salt_hex: String,
}

fn default_vmax() -> u8 {
    40
}
fn default_compress() -> String {
    "auto".into()
}

pub(crate) fn ecc_from_str(s: &str) -> Result<(EcLevel, u8, &'static str), String> {
    match s {
        "L" | "l" => Ok((EcLevel::L, 0, "L")),
        "M" | "m" => Ok((EcLevel::M, 1, "M")),
        "Q" | "q" => Ok((EcLevel::Q, 2, "Q")),
        "H" | "h" => Ok((EcLevel::H, 3, "H")),
        _ => Err("error correction must be L, M, Q, or H".into()),
    }
}

pub(crate) fn ecc_level(idx: u8) -> EcLevel {
    match idx {
        0 => EcLevel::L,
        1 => EcLevel::M,
        2 => EcLevel::Q,
        _ => EcLevel::H,
    }
}

pub(crate) fn ecc_name(idx: u8) -> &'static str {
    match idx {
        0 => "L",
        1 => "M",
        2 => "Q",
        _ => "H",
    }
}

/// Largest binary payload that fits when the symbol is forced into byte mode.
/// Bit budgets are ISO/IEC 18004:2006 Table 7. Byte mode is required because
/// the `qrcode` crate's automatic segmenter can spend more bits than one
/// byte segment and then reject a payload it just claimed would fit.
pub fn qr_capacity(version: u8, ecc_idx: u8) -> usize {
    if !(1..=40).contains(&version) || ecc_idx > 3 {
        return 0;
    }
    // [version 1..=40][L, M, Q, H]
    const DATA_BITS: [[u16; 4]; 40] = [
        [152, 128, 104, 72],
        [272, 224, 176, 128],
        [440, 352, 272, 208],
        [640, 512, 384, 288],
        [864, 688, 496, 368],
        [1088, 864, 608, 480],
        [1248, 992, 704, 528],
        [1552, 1232, 880, 688],
        [1856, 1456, 1056, 800],
        [2192, 1728, 1232, 976],
        [2592, 2032, 1440, 1120],
        [2960, 2320, 1648, 1264],
        [3424, 2672, 1952, 1440],
        [3688, 2920, 2088, 1576],
        [4184, 3320, 2360, 1784],
        [4712, 3624, 2600, 2024],
        [5176, 4056, 2936, 2264],
        [5768, 4504, 3176, 2504],
        [6360, 5016, 3560, 2728],
        [6888, 5352, 3880, 3080],
        [7456, 5712, 4096, 3248],
        [8048, 6256, 4544, 3536],
        [8752, 6880, 4912, 3712],
        [9392, 7312, 5312, 4112],
        [10208, 8000, 5744, 4304],
        [10960, 8496, 6032, 4768],
        [11744, 9024, 6464, 5024],
        [12248, 9544, 6968, 5288],
        [13048, 10136, 7288, 5608],
        [13880, 10984, 7880, 5960],
        [14744, 11640, 8264, 6344],
        [15640, 12328, 8920, 6760],
        [16568, 13048, 9368, 7208],
        [17528, 13800, 9848, 7688],
        [18448, 14496, 10288, 7888],
        [19472, 15312, 10832, 8432],
        [20528, 15936, 11408, 8768],
        [21616, 16816, 12016, 9136],
        [22496, 17728, 12656, 9776],
        [23648, 18672, 13328, 10208],
    ];
    let bits = DATA_BITS[(version - 1) as usize][ecc_idx as usize] as usize;
    let count_bits = if version <= 9 { 8 } else { 16 };
    let overhead = 4 + count_bits;
    if bits <= overhead {
        return 0;
    }
    let bytes = (bits - overhead) / 8;
    bytes.min((1usize << count_bits) - 1)
}

pub(crate) fn encode_qr(payload: &[u8], version: u8, ecc: EcLevel) -> Result<QrCode, String> {
    let mut bits = qrcode::bits::Bits::new(Version::Normal(version as i16));
    bits.push_byte_data(payload).map_err(|e| format!("QR encode failed: {e}"))?;
    bits.push_terminator(ecc).map_err(|e| format!("QR encode failed: {e}"))?;
    QrCode::with_bits(bits, ecc).map_err(|e| format!("QR encode failed: {e}"))
}

pub(crate) fn decode_hex(s: &str, expect: usize) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() != expect * 2 {
        return Err(format!("expected {expect} bytes ({e} hex chars)", e = expect * 2));
    }
    let mut out = vec![0u8; expect];
    let bytes = s.as_bytes();
    for i in 0..expect {
        let h = |c: u8| -> Result<u8, String> {
            match c {
                b'0'..=b'9' => Ok(c - b'0'),
                b'a'..=b'f' => Ok(c - b'a' + 10),
                b'A'..=b'F' => Ok(c - b'A' + 10),
                _ => Err("invalid hex".into()),
            }
        };
        out[i] = (h(bytes[i * 2])? << 4) | h(bytes[i * 2 + 1])?;
    }
    Ok(out)
}

pub(crate) fn hex32(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

fn derive_key(password: &str, salt: &[u8]) -> [u8; 32] {
    let mut material = Vec::with_capacity(salt.len() + password.len());
    material.extend_from_slice(salt);
    material.extend_from_slice(password.as_bytes());
    let mut key = blake3::derive_key("qrdrop file key v1", &material);
    for i in 0..KDF_ROUNDS {
        let mut block = [0u8; 36];
        block[..32].copy_from_slice(&key);
        block[32..].copy_from_slice(&i.to_le_bytes());
        key = *blake3::hash(&block).as_bytes();
    }
    key
}

fn make_nonce(transfer_id: &[u8; 16], salt: &[u8; 16]) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..16].copy_from_slice(transfer_id);
    n[16..].copy_from_slice(&salt[..8]);
    n
}

fn encrypt(plain: &[u8], key: &[u8; 32], nonce: &[u8; 24]) -> Result<Vec<u8>, String> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(XNonce::from_slice(nonce), plain)
        .map_err(|_| "encryption failed".into())
}

fn decrypt(ct: &[u8], key: &[u8; 32], nonce: &[u8; 24]) -> Result<Vec<u8>, String> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(XNonce::from_slice(nonce), ct)
        .map_err(|_| "wrong password or damaged ciphertext".into())
}

fn shard_mac(shard: &[u8]) -> [u8; 8] {
    let h = blake3::hash(shard);
    let mut m = [0u8; 8];
    m.copy_from_slice(&h.as_bytes()[..8]);
    m
}

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    d == 0
}

pub fn parity_for(data: usize, permille: u32) -> usize {
    if permille == 0 || data == 0 {
        return 0;
    }
    let p = ((data as u64 * u64::from(permille)) + 999) / 1000;
    (p.max(1) as usize).min(data.max(1))
}

/// Deterministic Reed-Solomon grouping. Data shards are split into groups of
/// at most `group_cap`, each with its own parity shards.
pub fn plan_groups(data_count: usize, permille: u32, group_cap: usize) -> Result<Vec<(usize, usize)>, String> {
    if data_count == 0 {
        return Err("no data shards".into());
    }
    if group_cap == 0 || group_cap > 200 {
        return Err("invalid Reed-Solomon group size".into());
    }
    let mut left = data_count;
    let mut out = Vec::new();
    while left > 0 {
        let mut n = left.min(group_cap);
        let mut p = parity_for(n, permille);
        while n + p > FIELD_LIMIT {
            if n == 1 {
                return Err("Reed-Solomon group does not fit in GF(2^8)".into());
            }
            n -= 1;
            p = parity_for(n, permille);
        }
        if p > 0 && n + p > FIELD_LIMIT {
            return Err("Reed-Solomon group does not fit in GF(2^8)".into());
        }
        out.push((n, p));
        left -= n;
    }
    Ok(out)
}

fn put_u16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_be_bytes());
}
fn put_u32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_be_bytes());
}
fn get_u16(buf: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([buf[at], buf[at + 1]])
}
fn get_u32(buf: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

#[derive(Clone)]
struct ParsedHeader {
    flags: u8,
    ecc: u8,
    qr_version: u8,
    transfer_id: [u8; 16],
    index: u16,
    global_data: u16,
    global_total: u16,
    shard_len: u16,
    group_cap: u16,
    parity_permille: u16,
    original_size: u32,
    stored_size: u32,
    file_blake3: [u8; 32],
    #[allow(dead_code)]
    mac: [u8; 8],
    salt: [u8; 16],
    name: String,
}

fn write_header(h: &ParsedHeader, shard: &[u8]) -> Result<Vec<u8>, String> {
    if shard.len() != h.shard_len as usize {
        return Err("shard length does not match header".into());
    }
    let name_bytes = h.name.as_bytes();
    if name_bytes.len() > NAME_CAP {
        return Err(format!("file name is longer than {NAME_CAP} bytes"));
    }
    let mut buf = vec![0u8; HEADER_LEN + shard.len()];
    buf[0..4].copy_from_slice(MAGIC);
    buf[4] = PROTO;
    buf[5] = h.flags;
    buf[6] = h.ecc;
    buf[7] = h.qr_version;
    buf[8..24].copy_from_slice(&h.transfer_id);
    put_u16(&mut buf, 24, h.index);
    put_u16(&mut buf, 26, h.global_data);
    put_u16(&mut buf, 28, h.global_total);
    put_u16(&mut buf, 30, h.shard_len);
    put_u16(&mut buf, 32, h.group_cap);
    put_u16(&mut buf, 34, h.parity_permille);
    put_u32(&mut buf, 36, h.original_size);
    put_u32(&mut buf, 40, h.stored_size);
    buf[44..76].copy_from_slice(&h.file_blake3);
    let mac = shard_mac(shard);
    buf[76..84].copy_from_slice(&mac);
    buf[84..100].copy_from_slice(&h.salt);
    buf[100] = name_bytes.len() as u8;
    buf[101..101 + name_bytes.len()].copy_from_slice(name_bytes);
    buf[HEADER_LEN..].copy_from_slice(shard);
    Ok(buf)
}

fn parse_header(payload: &[u8]) -> Result<(ParsedHeader, Vec<u8>), String> {
    if payload.len() < HEADER_LEN {
        return Err("QR payload is shorter than the QRDrop header".into());
    }
    if &payload[0..4] != MAGIC {
        return Err("not a QRDrop code".into());
    }
    if payload[4] != PROTO {
        return Err(format!("unsupported QRDrop version {}", payload[4]));
    }
    let shard_len = get_u16(payload, 30) as usize;
    if payload.len() != HEADER_LEN + shard_len {
        return Err("QR payload length does not match the declared shard".into());
    }
    let name_len = payload[100] as usize;
    if name_len > NAME_CAP {
        return Err("file name length in header is invalid".into());
    }
    let name = std::str::from_utf8(&payload[101..101 + name_len])
        .map_err(|_| "file name in header is not UTF-8".to_string())?
        .to_string();
    let mut transfer_id = [0u8; 16];
    transfer_id.copy_from_slice(&payload[8..24]);
    let mut file_blake3 = [0u8; 32];
    file_blake3.copy_from_slice(&payload[44..76]);
    let mut mac = [0u8; 8];
    mac.copy_from_slice(&payload[76..84]);
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&payload[84..100]);
    let shard = payload[HEADER_LEN..].to_vec();
    if !ct_eq(&mac, &shard_mac(&shard)) {
        return Err("shard integrity check failed".into());
    }
    let index = get_u16(payload, 24);
    let global_total = get_u16(payload, 28);
    if global_total == 0 || index >= global_total {
        return Err("chunk index is outside the declared transfer".into());
    }
    Ok((
        ParsedHeader {
            flags: payload[5],
            ecc: payload[6],
            qr_version: payload[7],
            transfer_id,
            index,
            global_data: get_u16(payload, 26),
            global_total,
            shard_len: shard_len as u16,
            group_cap: get_u16(payload, 32),
            parity_permille: get_u16(payload, 34),
            original_size: get_u32(payload, 36),
            stored_size: get_u32(payload, 40),
            file_blake3,
            mac,
            salt,
            name,
        },
        shard,
    ))
}

pub(crate) fn pack_modules(code: &QrCode) -> Vec<u8> {
    let w = code.width();
    let bits = w * w;
    let mut out = vec![0u8; bits.div_ceil(8)];
    let mut i = 0usize;
    for y in 0..w {
        for x in 0..w {
            if code[(x, y)] == Color::Dark {
                out[i / 8] |= 1 << (7 - (i % 8));
            }
            i += 1;
        }
    }
    out
}

pub(crate) fn validate_name_cap(name: &str, cap: usize) -> Result<(), String> {
    if name.is_empty() {
        return Err("file name is empty".into());
    }
    if name.as_bytes().len() > cap {
        return Err(format!(
            "file name is {n} bytes; the QR header holds {cap}. Rename the file — it was not shortened.",
            n = name.as_bytes().len()
        ));
    }
    if name == "." || name == ".." || name.chars().any(|c| c.is_control() || c == '/' || c == '\\') {
        return Err("file name cannot contain path segments, slashes, or control characters".into());
    }
    Ok(())
}

fn validate_name(name: &str) -> Result<(), String> {
    validate_name_cap(name, NAME_CAP)
}

pub fn package_file(meta_json: &str, file: &[u8]) -> Result<Package, String> {
    let req: RequestMeta = serde_json::from_str(meta_json).map_err(|e| format!("package options were not valid JSON: {e}"))?;
    if file.is_empty() {
        return Err("file is empty".into());
    }
    if file.len() > MAX_FILE {
        return Err(format!("file is {} bytes; this build accepts up to {MAX_FILE}", file.len()));
    }
    validate_name(&req.name)?;
    let (ecc, ecc_idx, ecc_label) = ecc_from_str(&req.ecc)?;
    let mode = match req.mode.as_str() {
        "single" => "single",
        "multi" => "multi",
        _ => return Err("mode must be single or multi".into()),
    };
    let compress_mode = match req.compress.as_str() {
        "auto" | "on" | "off" => req.compress.as_str(),
        _ => return Err("compress must be auto, on, or off".into()),
    };
    if req.parity_permille > 500 {
        return Err("parity cannot exceed 50%".into());
    }
    let version_max = req.version_max.clamp(1, 40);
    let transfer = decode_hex(&req.transfer_id_hex, 16)?;
    let mut transfer_id = [0u8; 16];
    transfer_id.copy_from_slice(&transfer);
    let mut salt = [0u8; 16];
    let encrypted_requested = !req.password.is_empty();
    if encrypted_requested {
        let s = decode_hex(&req.salt_hex, 16).map_err(|_| "encryption requires a 16-byte salt".to_string())?;
        salt.copy_from_slice(&s);
    }

    let mut warnings: Vec<String> = Vec::new();
    let mut stored = file.to_vec();
    let mut compressed = false;
    if compress_mode != "off" {
        let packed = rusty_zstd::compress(file, rusty_zstd::DEFAULT_CLEVEL).map_err(|e| format!("zstd compress failed: {e}"))?;
        if packed.len() < file.len() {
            stored = packed;
            compressed = true;
        } else if compress_mode == "on" {
            warnings.push("Zstandard did not shrink this file, so it was stored uncompressed.".into());
        }
    }
    let mut encrypted = false;
    if encrypted_requested {
        let key = derive_key(&req.password, &salt);
        let nonce = make_nonce(&transfer_id, &salt);
        stored = encrypt(&stored, &key, &nonce)?;
        encrypted = true;
    }
    let file_hash = *blake3::hash(file).as_bytes();

    let permille = if mode == "single" {
        if req.parity_permille > 0 {
            warnings.push("Parity shards are a multi-QR feature and were not added to this single code.".into());
        }
        0
    } else {
        req.parity_permille
    };

    let (version, shard_len, data_count) = if mode == "single" {
        let need = HEADER_LEN + stored.len();
        let chosen = if req.version_lock {
            let v = if req.version == 0 { version_max } else { req.version };
            if qr_capacity(v, ecc_idx) < need {
                let cap = qr_capacity(v, ecc_idx);
                return Err(format!(
                    "file does not fit in one QR. Need {need} bytes (header {HEADER_LEN} + stored {}), version {v} {ecc_label} holds {cap}. Nothing was truncated.",
                    stored.len()
                ));
            }
            v
        } else {
            let mut found = None;
            let max_v = version_max;
            for v in 1..=max_v {
                if qr_capacity(v, ecc_idx) >= need {
                    found = Some(v);
                    break;
                }
            }
            match found {
                Some(v) => v,
                None => {
                    let cap = qr_capacity(max_v, ecc_idx);
                    return Err(format!(
                        "file does not fit in one QR. Need {need} bytes (header {HEADER_LEN} + stored {}), the largest version {max_v} {ecc_label} holds {cap}. Nothing was truncated.",
                        stored.len()
                    ));
                }
            }
        };
        (chosen, stored.len(), 1usize)
    } else {
        let mut version = if req.version == 0 { 15 } else { req.version };
        if !(1..=40).contains(&version) {
            return Err("QR version must be between 1 and 40".into());
        }
        if !req.version_lock {
            let floor = version;
            while version < version_max && qr_capacity(version, ecc_idx) < HEADER_LEN + 48 {
                version += 1;
            }
            if version != floor {
                warnings.push(format!(
                    "QR version was raised from {floor} to {version} so each code can hold the header plus data."
                ));
            }
        }
        let cap = qr_capacity(version, ecc_idx);
        if cap <= HEADER_LEN + 16 {
            return Err(format!(
                "version {version} {ecc_label} holds {cap} bytes, which is not enough for the {HEADER_LEN}-byte header. Raise the QR version. Nothing was truncated."
            ));
        }
        let budget = cap - HEADER_LEN;
        let data_count = stored.len().div_ceil(budget);
        if data_count > u16::MAX as usize {
            return Err("this file would need more than 65535 data shards".into());
        }
        (version, budget, data_count)
    };

    let group_cap = if mode == "single" { 1 } else { GROUP_CAP_DEFAULT };
    let plan = plan_groups(data_count, permille, group_cap)?;
    let global_total: usize = plan.iter().map(|(d, p)| d + p).sum();
    if global_total > u16::MAX as usize {
        return Err("too many QR codes for one transfer id".into());
    }

    let mut flags_base = 0u8;
    if compressed {
        flags_base |= FLAG_COMPRESS;
    }
    if encrypted {
        flags_base |= FLAG_ENCRYPT;
    }

    let mut chunks = Vec::with_capacity(global_total);
    let mut data_cursor = 0usize;
    let mut global_index: usize = 0;
    for (gdata, gparity) in plan {
        let mut group_shards: Vec<Vec<u8>> = Vec::with_capacity(gdata + gparity);
        for _ in 0..gdata {
            let mut shard = vec![0u8; shard_len];
            if data_cursor < stored.len() {
                let n = (stored.len() - data_cursor).min(shard_len);
                shard[..n].copy_from_slice(&stored[data_cursor..data_cursor + n]);
                data_cursor += n;
            }
            group_shards.push(shard);
        }
        for _ in 0..gparity {
            group_shards.push(vec![0u8; shard_len]);
        }
        if gparity > 0 {
            let rs = ReedSolomon::new(gdata, gparity).map_err(|e| format!("Reed-Solomon setup failed: {e}"))?;
            rs.encode(&mut group_shards).map_err(|e| format!("Reed-Solomon encode failed: {e}"))?;
        }
        for (i, shard) in group_shards.iter().enumerate() {
            let parity = i >= gdata;
            let mut flags = flags_base;
            if parity {
                flags |= FLAG_PARITY;
            }
            let header = ParsedHeader {
                flags,
                ecc: ecc_idx,
                qr_version: version,
                transfer_id,
                index: global_index as u16,
                global_data: data_count as u16,
                global_total: global_total as u16,
                shard_len: shard_len as u16,
                group_cap: group_cap as u16,
                parity_permille: permille as u16,
                original_size: file.len() as u32,
                stored_size: stored.len() as u32,
                file_blake3: file_hash,
                mac: [0u8; 8],
                salt,
                name: req.name.clone(),
            };
            let payload = write_header(&header, shard)?;
            let code = encode_qr(&payload, version, ecc)
                .map_err(|e| format!("{e} on chunk {global_index}"))?;
            chunks.push(Chunk {
                index: global_index as u16,
                flags,
                version,
                ecc: ecc_idx,
                width: code.width() as u16,
                bitmap: pack_modules(&code),
                payload,
            });
            global_index += 1;
        }
    }
    if data_cursor != stored.len() {
        return Err("internal error: not all stored bytes were sharded".into());
    }

    let cap = qr_capacity(version, ecc_idx);
    let meta = json!({
        "transferId": hex32(&transfer_id),
        "name": req.name,
        "originalSize": file.len(),
        "storedSize": stored.len(),
        "compressed": compressed,
        "encrypted": encrypted,
        "dataShards": data_count,
        "totalShards": global_total,
        "shardLen": shard_len,
        "headerLen": HEADER_LEN,
        "qrVersion": version,
        "ecc": ecc_label,
        "capacity": cap,
        "payloadBudget": cap.saturating_sub(HEADER_LEN),
        "groupCap": group_cap,
        "parityPermille": permille,
        "warnings": warnings,
    });
    Ok(Package { meta, chunks })
}

fn header_json(h: &ParsedHeader) -> Value {
    json!({
        "protoVersion": 1,
        "transferId": hex32(&h.transfer_id),
        "index": h.index,
        "dataShards": h.global_data,
        "totalShards": h.global_total,
        "shardLen": h.shard_len,
        "originalSize": h.original_size,
        "storedSize": h.stored_size,
        "compressed": h.flags & FLAG_COMPRESS != 0,
        "encrypted": h.flags & FLAG_ENCRYPT != 0,
        "parity": h.flags & FLAG_PARITY != 0,
        "fileBlake3": hex32(&h.file_blake3),
        "name": h.name,
        "qrVersion": h.qr_version,
        "ecc": ecc_name(h.ecc),
        "groupCap": h.group_cap,
        "parityPermille": h.parity_permille,
    })
}

pub fn inspect_payload(payload: &[u8]) -> Result<Value, String> {
    if payload.len() >= 4 && &payload[0..4] == MAGIC_V2 {
        let (h, _) = parse_header_v2(payload)?;
        return Ok(v2_header_json(&h));
    }
    let (h, _) = parse_header(payload)?;
    Ok(header_json(&h))
}

pub fn assemble_payloads(password: &str, payloads: &[Vec<u8>]) -> AssembleResult {
    match assemble_inner(password, payloads) {
        Ok(v) => v,
        Err(message) => AssembleResult::Failed { code: 5, message },
    }
}

fn assemble_inner(password: &str, payloads: &[Vec<u8>]) -> Result<AssembleResult, String> {
    if payloads.is_empty() {
        return Ok(AssembleResult::NeedMore { missing: vec![] });
    }
    if payloads[0].len() >= 4 && &payloads[0][0..4] == MAGIC_V2 {
        return assemble_v2_inner(password, payloads);
    }
    let mut parsed: Vec<(ParsedHeader, Vec<u8>)> = Vec::new();
    for p in payloads {
        parsed.push(parse_header(p)?);
    }
    let head = parsed[0].0.clone();
    for (h, _) in &parsed[1..] {
        if h.transfer_id != head.transfer_id {
            return Err("chunks belong to different transfers".into());
        }
        if h.file_blake3 != head.file_blake3
            || h.global_data != head.global_data
            || h.global_total != head.global_total
            || h.shard_len != head.shard_len
            || h.group_cap != head.group_cap
            || h.parity_permille != head.parity_permille
            || h.original_size != head.original_size
            || h.stored_size != head.stored_size
            || h.salt != head.salt
            || h.name != head.name
            || (h.flags & !FLAG_PARITY) != (head.flags & !FLAG_PARITY)
        {
            return Err("chunk metadata does not match the rest of this transfer".into());
        }
    }
    let mut by_index: Vec<Option<Vec<u8>>> = vec![None; head.global_total as usize];
    for (h, shard) in parsed {
        let slot = &mut by_index[h.index as usize];
        if let Some(prev) = slot {
            if prev != &shard {
                return Err(format!("two different payloads claim chunk {}", h.index));
            }
        } else {
            *slot = Some(shard);
        }
    }
    let plan = plan_groups(head.global_data as usize, u32::from(head.parity_permille), head.group_cap as usize)?;
    let expected_total: usize = plan.iter().map(|(d, p)| d + p).sum();
    if expected_total != head.global_total as usize {
        return Err("declared QR count does not match the Reed-Solomon plan".into());
    }
    let shard_len = head.shard_len as usize;
    let mut missing = Vec::new();
    let mut cursor = 0usize;
    let mut stored = Vec::with_capacity(head.stored_size as usize);
    for (d, p) in plan {
        let mut group: Vec<Option<Vec<u8>>> = Vec::with_capacity(d + p);
        let mut have = 0usize;
        let mut absent = Vec::new();
        for i in 0..(d + p) {
            match &by_index[cursor + i] {
                Some(s) if s.len() == shard_len => {
                    have += 1;
                    group.push(Some(s.clone()));
                }
                _ => {
                    absent.push((cursor + i) as u16);
                    group.push(None);
                }
            }
        }
        if have < d {
            missing.extend(absent);
            cursor += d + p;
            continue;
        }
        if p > 0 {
            let rs = ReedSolomon::new(d, p).map_err(|e| format!("Reed-Solomon setup failed: {e}"))?;
            rs.reconstruct(&mut group).map_err(|_| "Reed-Solomon could not rebuild a damaged group".to_string())?;
        }
        for item in group.into_iter().take(d) {
            let shard = item.ok_or("missing data shard after reconstruction")?;
            stored.extend_from_slice(&shard);
        }
        cursor += d + p;
    }
    if !missing.is_empty() {
        return Ok(AssembleResult::NeedMore { missing });
    }
    if stored.len() < head.stored_size as usize {
        return Err("reconstructed buffer is shorter than the stored file".into());
    }
    stored.truncate(head.stored_size as usize);
    let mut plain = stored;
    if head.flags & FLAG_ENCRYPT != 0 {
        if password.is_empty() {
            return Ok(AssembleResult::Failed {
                code: 4,
                message: "this transfer is encrypted".into(),
            });
        }
        let key = derive_key(password, &head.salt);
        let nonce = make_nonce(&head.transfer_id, &head.salt);
        match decrypt(&plain, &key, &nonce) {
            Ok(v) => plain = v,
            Err(message) => return Ok(AssembleResult::Failed { code: 4, message }),
        }
    }
    if head.flags & FLAG_COMPRESS != 0 {
        let max = head.original_size as usize;
        plain = rusty_zstd::decompress_with_limit(&plain, rusty_zstd::DecompressOptions::default(), max)
            .map_err(|e| format!("zstd decompress failed: {e}"))?;
    }
    if plain.len() != head.original_size as usize {
        return Ok(AssembleResult::Failed {
            code: 3,
            message: format!("length after decode is {}, header says {}", plain.len(), head.original_size),
        });
    }
    let hash = *blake3::hash(&plain).as_bytes();
    if !ct_eq(&hash, &head.file_blake3) {
        return Ok(AssembleResult::Failed {
            code: 3,
            message: "BLAKE3 of the rebuilt file does not match the header".into(),
        });
    }
    Ok(AssembleResult::File {
        name: head.name.clone(),
        bytes: plain,
        blake3: hash,
    })
}

pub fn render_gray(payload: &[u8], version: u8, ecc_idx: u8, scale: usize, quiet: usize) -> Result<(Vec<u8>, usize, usize), String> {
    if scale == 0 || scale > 32 {
        return Err("invalid render scale".into());
    }
    let code = encode_qr(payload, version, ecc_level(ecc_idx))?;
    let modules = code.width();
    let side = modules + quiet * 2;
    let px = side * scale;
    let mut gray = vec![255u8; px * px];
    for y in 0..modules {
        for x in 0..modules {
            if code[(x, y)] != Color::Dark {
                continue;
            }
            let ox = (x + quiet) * scale;
            let oy = (y + quiet) * scale;
            for dy in 0..scale {
                for dx in 0..scale {
                    gray[(oy + dy) * px + (ox + dx)] = 0;
                }
            }
        }
    }
    Ok((gray, px, px))
}

pub fn decode_gray(gray: &[u8], width: usize, height: usize) -> Result<Vec<Vec<u8>>, String> {
    if width == 0 || height == 0 || gray.len() != width.saturating_mul(height) {
        return Err("grayscale frame size does not match its dimensions".into());
    }
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| gray[y * width + x]);
    let grids = prepared.detect_grids();
    let mut out = Vec::new();
    for grid in &grids {
        let mut buf = Vec::new();
        if grid.decode_to(&mut buf).is_ok() && !buf.is_empty() {
            out.push(buf);
        }
    }
    Ok(out)
}

fn le_u32(n: u32) -> [u8; 4] {
    n.to_le_bytes()
}
fn le_u16(n: u16) -> [u8; 2] {
    n.to_le_bytes()
}

fn read_u32_le(b: &[u8], at: usize) -> Result<u32, String> {
    if at + 4 > b.len() {
        return Err("truncated container".into());
    }
    Ok(u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]))
}

fn finish(bytes: Vec<u8>) -> u64 {
    // Wasm pointers are 32-bit and travel in the low half of this u64.
    // The full pointer is also kept in thread-local storage so 64-bit
    // native tests can read it back through qrd_out_ptr.
    unsafe {
        let len = bytes.len() as u32;
        let ptr = qrd_alloc(len);
        if len > 0 {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
        }
        LAST_OUT.with(|slot| slot.set(OutBuf { ptr, len }));
        (u64::from(len) << 32) | ((ptr as usize as u64) & 0xffff_ffff)
    }
}

#[derive(Copy, Clone)]
struct OutBuf {
    ptr: *mut u8,
    len: u32,
}

thread_local! {
    static LAST_OUT: std::cell::Cell<OutBuf> = std::cell::Cell::new(OutBuf {
        ptr: std::ptr::null_mut(),
        len: 0,
    });
}

#[no_mangle]
pub extern "C" fn qrd_out_ptr() -> *mut u8 {
    LAST_OUT.with(|slot| slot.get().ptr)
}

#[no_mangle]
pub extern "C" fn qrd_out_len() -> u32 {
    LAST_OUT.with(|slot| slot.get().len)
}

fn fail(msg: &str) -> u64 {
    let mut v = Vec::with_capacity(1 + msg.len());
    v.push(0);
    v.extend_from_slice(msg.as_bytes());
    finish(v)
}

unsafe fn view<'a>(ptr: *const u8, len: u32) -> Result<&'a [u8], String> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err("null buffer".into());
    }
    Ok(std::slice::from_raw_parts(ptr, len as usize))
}

unsafe fn view_mut<'a>(ptr: *mut u8, len: u32) -> Result<&'a mut [u8], String> {
    if len == 0 {
        return Ok(&mut []);
    }
    if ptr.is_null() {
        return Err("null mutable buffer".into());
    }
    Ok(std::slice::from_raw_parts_mut(ptr, len as usize))
}

fn package_blob(pkg: &Package) -> Vec<u8> {
    let json = serde_json::to_vec(&pkg.meta).unwrap_or_else(|_| b"{}".to_vec());
    let mut out = Vec::new();
    out.push(1);
    out.extend_from_slice(&le_u32(json.len() as u32));
    out.extend_from_slice(&json);
    out.extend_from_slice(&le_u32(pkg.chunks.len() as u32));
    for c in &pkg.chunks {
        out.extend_from_slice(&le_u16(c.index));
        out.push(c.flags);
        out.push(c.version);
        out.push(c.ecc);
        out.extend_from_slice(&le_u16(c.width));
        out.extend_from_slice(&le_u32(c.payload.len() as u32));
        out.extend_from_slice(&c.payload);
        out.extend_from_slice(&le_u32(c.bitmap.len() as u32));
        out.extend_from_slice(&c.bitmap);
    }
    out
}

fn assemble_blob(result: AssembleResult) -> Vec<u8> {
    match result {
        AssembleResult::File { name, bytes, blake3 } => {
            let nb = name.as_bytes();
            let mut out = Vec::with_capacity(1 + 2 + nb.len() + 4 + bytes.len() + 32);
            out.push(1);
            out.extend_from_slice(&le_u16(nb.len() as u16));
            out.extend_from_slice(nb);
            out.extend_from_slice(&le_u32(bytes.len() as u32));
            out.extend_from_slice(&bytes);
            out.extend_from_slice(&blake3);
            out
        }
        AssembleResult::NeedMore { missing } => {
            let mut out = Vec::new();
            out.push(2);
            out.extend_from_slice(&le_u16(missing.len() as u16));
            for m in missing {
                out.extend_from_slice(&le_u16(m));
            }
            out
        }
        AssembleResult::Failed { code, message } => {
            let mut out = Vec::new();
            out.push(code);
            out.extend_from_slice(message.as_bytes());
            out
        }
    }
}

/// Allocate `len` bytes in the wasm linear memory. Free with `qrd_free` and the same length.
#[no_mangle]
pub unsafe extern "C" fn qrd_alloc(len: u32) -> *mut u8 {
    let layout = std::alloc::Layout::from_size_align((len as usize).max(1), 16).unwrap();
    let ptr = std::alloc::alloc(layout);
    if ptr.is_null() {
        std::alloc::handle_alloc_error(layout);
    }
    ptr
}

#[no_mangle]
pub unsafe extern "C" fn qrd_free(ptr: *mut u8, len: u32) {
    if ptr.is_null() {
        return;
    }
    let layout = std::alloc::Layout::from_size_align((len as usize).max(1), 16).unwrap();
    std::alloc::dealloc(ptr, layout);
}

#[no_mangle]
pub extern "C" fn qrd_header_len() -> u32 {
    HEADER_LEN as u32
}

#[no_mangle]
pub extern "C" fn qrd_capacity(version: u32, ecc: u32) -> u32 {
    qr_capacity(version as u8, ecc as u8) as u32
}

/// meta JSON + file bytes → package blob (status byte, JSON, chunks).
#[no_mangle]
pub unsafe extern "C" fn qrd_package(meta_ptr: *const u8, meta_len: u32, file_ptr: *const u8, file_len: u32) -> u64 {
    let result: Result<Vec<u8>, String> = (|| {
        let meta = view(meta_ptr, meta_len)?;
        let file = view(file_ptr, file_len)?;
        let meta = std::str::from_utf8(meta).map_err(|_| "package options are not UTF-8".to_string())?;
        let pkg = package_file(meta, file)?;
        Ok(package_blob(&pkg))
    })();
    match result {
        Ok(bytes) => finish(bytes),
        Err(e) => fail(&e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn qrd_inspect(ptr: *const u8, len: u32) -> u64 {
    let result: Result<Vec<u8>, String> = (|| {
        let payload = view(ptr, len)?;
        let v = inspect_payload(payload)?;
        let mut out = Vec::new();
        out.push(1);
        out.extend(serde_json::to_vec(&v).map_err(|e| e.to_string())?);
        Ok(out)
    })();
    match result {
        Ok(bytes) => finish(bytes),
        Err(e) => fail(&e),
    }
}

/// Container: u32 password len, password, u32 count, repeated u32 len + payload.
#[no_mangle]
pub unsafe extern "C" fn qrd_assemble(ptr: *const u8, len: u32) -> u64 {
    let result: Result<Vec<u8>, String> = (|| {
        let buf = view(ptr, len)?;
        let pass_len = read_u32_le(buf, 0)? as usize;
        if 4 + pass_len + 4 > buf.len() {
            return Err("truncated assemble container".to_string());
        }
        let password = std::str::from_utf8(&buf[4..4 + pass_len]).map_err(|_| "password is not UTF-8".to_string())?;
        let mut at = 4 + pass_len;
        let count = read_u32_le(buf, at)? as usize;
        at += 4;
        let mut payloads = Vec::with_capacity(count);
        for _ in 0..count {
            let n = read_u32_le(buf, at)? as usize;
            at += 4;
            if at + n > buf.len() {
                return Err("truncated chunk in assemble container".to_string());
            }
            payloads.push(buf[at..at + n].to_vec());
            at += n;
        }
        Ok(assemble_blob(assemble_payloads(password, &payloads)))
    })();
    match result {
        Ok(bytes) => finish(bytes),
        Err(e) => fail(&e),
    }
}

/// Grayscale frame, one byte per pixel, row-major. 0 = black.
#[no_mangle]
pub unsafe extern "C" fn qrd_decode_gray(ptr: *const u8, len: u32, width: u32, height: u32) -> u64 {
    let result: Result<Vec<u8>, String> = (|| {
        let gray = view(ptr, len)?;
        let found = decode_gray(gray, width as usize, height as usize)?;
        let mut out = Vec::new();
        out.push(1);
        out.extend_from_slice(&le_u16(found.len() as u16));
        for p in found {
            out.extend_from_slice(&le_u32(p.len() as u32));
            out.extend_from_slice(&p);
        }
        Ok(out)
    })();
    match result {
        Ok(bytes) => finish(bytes),
        Err(e) => fail(&e),
    }
}

fn assemble_v2_inner(password: &str, payloads: &[Vec<u8>]) -> Result<AssembleResult, String> {
    let mut by_idx: std::collections::HashMap<u32, Vec<u8>> = std::collections::HashMap::new();
    let mut head_opt: Option<V2ParsedHeader> = None;
    for p in payloads {
        let (h, shard) = parse_header_v2(p)?;
        if let Some(ref head) = head_opt {
            if h.transfer_id != head.transfer_id
                || h.file_blake3 != head.file_blake3
                || h.global_data != head.global_data
                || h.global_total != head.global_total
                || h.shard_len != head.shard_len
                || h.group_cap != head.group_cap
                || h.parity_permille != head.parity_permille
                || h.original_size != head.original_size
                || h.stored_size != head.stored_size
                || h.block_size != head.block_size
                || h.salt != head.salt
                || h.name != head.name
                || (h.flags & !FLAG_PARITY) != (head.flags & !FLAG_PARITY)
            {
                return Err("v2 chunk metadata does not match the rest of this transfer".into());
            }
        } else {
            head_opt = Some(h.clone());
        }
        if let Some(prev) = by_idx.get(&h.index) {
            if prev != &shard {
                return Err(format!("two different payloads claim v2 chunk {}", h.index));
            }
        } else {
            by_idx.insert(h.index, shard);
        }
    }
    let head = head_opt.ok_or("no v2 payloads")?;
    let plan = plan_groups_large(
        head.global_data as usize,
        u32::from(head.parity_permille),
        head.group_cap as usize,
    )?;
    let expected_total: usize = plan.iter().map(|(d, p)| d + p).sum();
    if expected_total != head.global_total as usize {
        return Err("declared v2 QR count does not match the Reed-Solomon plan".into());
    }
    let mut missing_u16 = Vec::new();
    let mut cursor = 0u32;
    let mut need_more = false;
    for &(d, p) in &plan {
        let mut have = 0usize;
        for i in 0..(d + p) {
            let idx = cursor + i as u32;
            if by_idx.contains_key(&idx) {
                have += 1;
            } else if missing_u16.len() < 4096 && idx <= u16::MAX as u32 {
                missing_u16.push(idx as u16);
            }
        }
        if have < d {
            need_more = true;
        }
        cursor += (d + p) as u32;
    }
    if need_more {
        return Ok(AssembleResult::NeedMore { missing: missing_u16 });
    }
    let mut dec = match StreamingV2Decoder::new(head.clone(), password) {
        Ok(d) => d,
        Err(msg) => return Ok(AssembleResult::Failed { code: 4, message: msg }),
    };
    let mut plain = Vec::with_capacity((head.original_size as usize).min(64 * 1024 * 1024));
    cursor = 0;
    for (d, p) in plan {
        let mut slots = Vec::with_capacity(d + p);
        for i in 0..(d + p) {
            slots.push(by_idx.remove(&(cursor + i as u32)));
        }
        let rec = rs_reconstruct_v2_group(d, p, head.shard_len as usize, slots)?;
        match dec.feed_stored(&rec) {
            Ok(chunk) => plain.extend_from_slice(&chunk),
            Err(message) => return Ok(AssembleResult::Failed { code: 4, message }),
        }
        cursor += (d + p) as u32;
    }
    let blake3 = match dec.finish() {
        Ok(h) => h,
        Err(message) => return Ok(AssembleResult::Failed { code: 3, message }),
    };
    Ok(AssembleResult::File {
        name: head.name,
        bytes: plain,
        blake3,
    })
}

#[no_mangle]
pub unsafe extern "C" fn qrd_v2_header_len(name_ptr: *const u8, name_len: u32) -> u32 {
    match view(name_ptr, name_len).ok().and_then(|b| std::str::from_utf8(b).ok()) {
        Some(name) => v2_header_len(name) as u32,
        None => (V2_FIXED_HEADER_LEN + name_len as usize) as u32,
    }
}

#[no_mangle]
pub unsafe extern "C" fn qrd_v2_plan_estimate(meta_ptr: *const u8, meta_len: u32) -> u64 {
    let result: Result<Vec<u8>, String> = (|| {
        let meta = view(meta_ptr, meta_len)?;
        let meta_str = std::str::from_utf8(meta).map_err(|_| "options not UTF-8".to_string())?;
        let val = estimate_v2_plan(meta_str)?;
        let mut out = vec![1u8];
        out.extend(serde_json::to_vec(&val).map_err(|e| e.to_string())?);
        Ok(out)
    })();
    match result {
        Ok(bytes) => finish(bytes),
        Err(e) => fail(&e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn qrd_v2_enc_new(
    meta_ptr: *const u8,
    meta_len: u32,
    original_size_lo: u32,
    original_size_hi: u32,
) -> u64 {
    let original_size = (u64::from(original_size_hi) << 32) | u64::from(original_size_lo);
    let result: Result<Vec<u8>, String> = (|| {
        let meta = view(meta_ptr, meta_len)?;
        let meta_str = std::str::from_utf8(meta).map_err(|_| "options not UTF-8".to_string())?;
        let enc = StreamingV2Encoder::new(meta_str, original_size)?;
        let handle = insert_encoder(enc);
        let mut out = Vec::with_capacity(5);
        out.push(1);
        out.extend_from_slice(&le_u32(handle));
        Ok(out)
    })();
    match result {
        Ok(bytes) => finish(bytes),
        Err(e) => fail(&e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn qrd_v2_enc_feed(handle: u32, ptr: *const u8, len: u32) -> u64 {
    let result: Result<Vec<u8>, String> = (|| {
        let slice = view(ptr, len)?;
        let framed = with_encoder(handle, |enc| enc.feed(slice))?;
        let mut out = Vec::with_capacity(1 + framed.len());
        out.push(1);
        out.extend_from_slice(&framed);
        Ok(out)
    })();
    match result {
        Ok(bytes) => finish(bytes),
        Err(e) => fail(&e),
    }
}

#[no_mangle]
pub extern "C" fn qrd_v2_enc_finish(handle: u32) -> u64 {
    let result: Result<Vec<u8>, String> = (|| {
        let (tail, spec) = with_encoder(handle, |enc| enc.finish())?;
        let json = serde_json::to_vec(&spec).map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(1 + 4 + json.len() + 4 + tail.len());
        out.push(1);
        out.extend_from_slice(&le_u32(json.len() as u32));
        out.extend_from_slice(&json);
        out.extend_from_slice(&le_u32(tail.len() as u32));
        out.extend_from_slice(&tail);
        Ok(out)
    })();
    remove_encoder(handle);
    match result {
        Ok(bytes) => finish(bytes),
        Err(e) => fail(&e),
    }
}

#[no_mangle]
pub extern "C" fn qrd_v2_enc_free(handle: u32) {
    remove_encoder(handle);
}

#[no_mangle]
pub unsafe extern "C" fn qrd_v2_rs_encode_group(
    spec_ptr: *const u8,
    spec_len: u32,
    gdata: u32,
    gparity: u32,
    start_index: u32,
    data_ptr: *const u8,
    data_len: u32,
    render_bitmaps: u32,
) -> u64 {
    let result: Result<Vec<u8>, String> = (|| {
        let spec_bytes = view(spec_ptr, spec_len)?;
        let spec: V2TransferSpec =
            serde_json::from_slice(spec_bytes).map_err(|e| format!("invalid spec JSON: {e}"))?;
        let data = view(data_ptr, data_len)?;
        let shards = rs_encode_v2_group(
            &spec,
            gdata as usize,
            gparity as usize,
            start_index,
            data,
            render_bitmaps != 0,
        )?;
        let mut out = Vec::with_capacity(5 + shards.len() * (spec.shard_len as usize + 256));
        out.push(1);
        out.extend_from_slice(&le_u32(shards.len() as u32));
        for s in shards {
            out.extend_from_slice(&le_u32(s.index));
            out.push(s.flags);
            out.push(s.version);
            out.push(s.ecc);
            out.extend_from_slice(&le_u16(s.width));
            out.extend_from_slice(&le_u32(s.payload.len() as u32));
            out.extend_from_slice(&s.payload);
            out.extend_from_slice(&le_u32(s.bitmap.len() as u32));
            out.extend_from_slice(&s.bitmap);
        }
        Ok(out)
    })();
    match result {
        Ok(bytes) => finish(bytes),
        Err(e) => fail(&e),
    }
}

/// Batch QR encoder for worker pools.
/// Input: u32 count, then repeated (u8 version, u8 ecc, u32 payloadLen, payloadBytes)
/// Output: status(1), u32 count, then repeated (u16 width, u32 bitmapLen, bitmapBytes)
#[no_mangle]
pub unsafe extern "C" fn qrd_v2_render_qr_batch(ptr: *const u8, len: u32) -> u64 {
    let result: Result<Vec<u8>, String> = (|| {
        let buf = view(ptr, len)?;
        if buf.len() < 4 {
            return Err("truncated batch buffer".into());
        }
        let count = read_u32_le(buf, 0)? as usize;
        let mut at = 4usize;
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            if at + 6 > buf.len() {
                return Err("truncated batch item".into());
            }
            let version = buf[at];
            let ecc = buf[at + 1];
            let plen = read_u32_le(buf, at + 2)? as usize;
            at += 6;
            if at + plen > buf.len() {
                return Err("truncated batch payload".into());
            }
            items.push((version, ecc, &buf[at..at + plen]));
            at += plen;
        }
        let rendered = render_qr_batch(&items)?;
        let mut out = Vec::with_capacity(5 + rendered.len() * 4100);
        out.push(1);
        out.extend_from_slice(&le_u32(rendered.len() as u32));
        for (w, bmp) in rendered {
            out.extend_from_slice(&le_u16(w));
            out.extend_from_slice(&le_u32(bmp.len() as u32));
            out.extend_from_slice(&bmp);
        }
        Ok(out)
    })();
    match result {
        Ok(bytes) => finish(bytes),
        Err(e) => fail(&e),
    }
}

/// Input: for each of `gdata + gparity` slots: u8 present (0/1), if present: u32 len + bytes.
#[no_mangle]
pub unsafe extern "C" fn qrd_v2_rs_reconstruct_group(
    gdata: u32,
    gparity: u32,
    shard_len: u32,
    ptr: *const u8,
    len: u32,
) -> u64 {
    let result: Result<Vec<u8>, String> = (|| {
        let buf = view(ptr, len)?;
        let total = (gdata + gparity) as usize;
        let mut slots = Vec::with_capacity(total);
        let mut at = 0usize;
        for _ in 0..total {
            if at >= buf.len() {
                return Err("truncated RS slot stream".into());
            }
            let present = buf[at];
            at += 1;
            if present == 0 {
                slots.push(None);
            } else {
                let slen = read_u32_le(buf, at)? as usize;
                at += 4;
                if at + slen > buf.len() {
                    return Err("truncated RS slot bytes".into());
                }
                slots.push(Some(buf[at..at + slen].to_vec()));
                at += slen;
            }
        }
        let data = rs_reconstruct_v2_group(gdata as usize, gparity as usize, shard_len as usize, slots)?;
        let mut out = Vec::with_capacity(1 + data.len());
        out.push(1);
        out.extend_from_slice(&data);
        Ok(out)
    })();
    match result {
        Ok(bytes) => finish(bytes),
        Err(e) => fail(&e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn qrd_v2_dec_new(
    sample_payload_ptr: *const u8,
    sample_payload_len: u32,
    pass_ptr: *const u8,
    pass_len: u32,
) -> u64 {
    let result: Result<Vec<u8>, String> = (|| {
        let sample = view(sample_payload_ptr, sample_payload_len)?;
        let pass_bytes = view(pass_ptr, pass_len)?;
        let password =
            std::str::from_utf8(pass_bytes).map_err(|_| "password is not UTF-8".to_string())?;
        let (head, _) = parse_header_v2(sample)?;
        let dec = StreamingV2Decoder::new(head, password)?;
        let handle = insert_decoder(dec);
        let mut out = Vec::with_capacity(5);
        out.push(1);
        out.extend_from_slice(&le_u32(handle));
        Ok(out)
    })();
    match result {
        Ok(bytes) => finish(bytes),
        Err(e) => fail(&e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn qrd_v2_dec_feed(handle: u32, ptr: *const u8, len: u32) -> u64 {
    let result: Result<Vec<u8>, String> = (|| {
        let data = view(ptr, len)?;
        let plain = with_decoder(handle, |dec| dec.feed_stored(data))?;
        let mut out = Vec::with_capacity(1 + plain.len());
        out.push(1);
        out.extend_from_slice(&plain);
        Ok(out)
    })();
    match result {
        Ok(bytes) => finish(bytes),
        Err(e) => fail(&e),
    }
}

#[no_mangle]
pub extern "C" fn qrd_v2_dec_finish(handle: u32) -> u64 {
    let result: Result<Vec<u8>, String> = (|| {
        let digest = with_decoder(handle, |dec| dec.finish())?;
        let mut out = Vec::with_capacity(1 + 32);
        out.push(1);
        out.extend_from_slice(&digest);
        Ok(out)
    })();
    remove_decoder(handle);
    match result {
        Ok(bytes) => finish(bytes),
        Err(e) => fail(&e),
    }
}

#[no_mangle]
pub extern "C" fn qrd_v2_dec_free(handle: u32) {
    remove_decoder(handle);
}

#[no_mangle]
pub extern "C" fn qrd_stego_capacity(
    width: u32,
    height: u32,
    bpc: u32,
    name_len: u32,
    encrypted: u32,
) -> u32 {
    stego_max_file_bytes(width, height, bpc as u8, name_len as usize, encrypted != 0)
        .unwrap_or(0)
        .min(u32::MAX as usize) as u32
}

#[no_mangle]
pub unsafe extern "C" fn qrd_stego_embed(
    width: u32,
    height: u32,
    meta_ptr: *const u8,
    meta_len: u32,
    rgba_ptr: *mut u8,
    rgba_len: u32,
    file_ptr: *const u8,
    file_len: u32,
) -> u64 {
    let result: Result<Vec<u8>, String> = (|| {
        let meta = view(meta_ptr, meta_len)?;
        let meta_str = std::str::from_utf8(meta).map_err(|_| "stego options not UTF-8".to_string())?;
        let rgba = view_mut(rgba_ptr, rgba_len)?;
        let file = view(file_ptr, file_len)?;
        let info = stego_embed_rgba(rgba, width, height, meta_str, file)?;
        let json = serde_json::to_vec(&info).map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(1 + json.len());
        out.push(1);
        out.extend_from_slice(&json);
        Ok(out)
    })();
    match result {
        Ok(bytes) => finish(bytes),
        Err(e) => fail(&e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn qrd_stego_inspect(
    width: u32,
    height: u32,
    rgba_ptr: *const u8,
    rgba_len: u32,
) -> u64 {
    let result: Result<Vec<u8>, String> = (|| {
        let rgba = view(rgba_ptr, rgba_len)?;
        let info = stego_inspect_rgba(rgba, width, height)?;
        let json = serde_json::to_vec(&info).map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(1 + json.len());
        out.push(1);
        out.extend_from_slice(&json);
        Ok(out)
    })();
    match result {
        Ok(bytes) => finish(bytes),
        Err(e) => fail(&e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn qrd_stego_extract(
    width: u32,
    height: u32,
    rgba_ptr: *const u8,
    rgba_len: u32,
    pass_ptr: *const u8,
    pass_len: u32,
) -> u64 {
    let result: Result<Vec<u8>, String> = (|| {
        let rgba = view(rgba_ptr, rgba_len)?;
        let pass = view(pass_ptr, pass_len)?;
        let password =
            std::str::from_utf8(pass).map_err(|_| "passphrase is not UTF-8".to_string())?;
        let res = stego_extract_rgba(rgba, width, height, password)?;
        let meta = serde_json::json!({
            "name": res.name,
            "originalSize": res.bytes.len(),
            "compressed": res.compressed,
            "encrypted": res.encrypted,
            "bpc": res.bpc,
            "blake3": hex32(&res.blake3),
        });
        let json = serde_json::to_vec(&meta).map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(1 + 4 + json.len() + 4 + res.bytes.len());
        out.push(1);
        out.extend_from_slice(&le_u32(json.len() as u32));
        out.extend_from_slice(&json);
        out.extend_from_slice(&le_u32(res.bytes.len() as u32));
        out.extend_from_slice(&res.bytes);
        Ok(out)
    })();
    match result {
        Ok(bytes) => finish(bytes),
        Err(e) => fail(&e),
    }
}

static STEGO_NEXT_HANDLE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
static STEGO_KEYS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<u32, zeroize::Zeroizing<[u8; 32]>>>> =
    std::sync::OnceLock::new();
static STEGO_HASHERS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<u32, blake3::Hasher>>> =
    std::sync::OnceLock::new();

fn stego_keys() -> &'static std::sync::Mutex<std::collections::HashMap<u32, zeroize::Zeroizing<[u8; 32]>>> {
    STEGO_KEYS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn stego_hashers() -> &'static std::sync::Mutex<std::collections::HashMap<u32, blake3::Hasher>> {
    STEGO_HASHERS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

#[no_mangle]
pub extern "C" fn qrd_stego_part_capacity(
    width: u32,
    height: u32,
    bpc: u32,
    name_len: u32,
    encrypted: u32,
) -> u32 {
    stego_part_max_plain_bytes(width, height, bpc as u8, name_len as usize, encrypted != 0)
        .unwrap_or(0)
        .min(u32::MAX as usize) as u32
}

#[no_mangle]
pub unsafe extern "C" fn qrd_stego_derive_key(
    pass_ptr: *const u8,
    pass_len: u32,
    salt_ptr: *const u8,
    salt_len: u32,
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> u64 {
    let result: Result<Vec<u8>, String> = (|| {
        let pass = view(pass_ptr, pass_len)?;
        let salt_slice = view(salt_ptr, salt_len)?;
        let password =
            std::str::from_utf8(pass).map_err(|_| "passphrase is not UTF-8".to_string())?;
        if salt_slice.len() != 16 {
            return Err("stego Argon2id requires a 16-byte salt".into());
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(salt_slice);
        let m = if m_kib == 0 { V2_ARGON2_M_KIB } else { m_kib };
        let t = if t_cost == 0 { V2_ARGON2_T } else { t_cost.min(255) as u8 };
        let p = if p_cost == 0 { V2_ARGON2_P } else { p_cost.min(255) as u8 };
        let key = derive_key_argon2id(password, &salt, m, t, p)?;
        let handle = STEGO_NEXT_HANDLE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        stego_keys()
            .lock()
            .map_err(|_| "stego key table poisoned".to_string())?
            .insert(handle, key);
        let mut out = Vec::with_capacity(5);
        out.push(1);
        out.extend_from_slice(&le_u32(handle));
        Ok(out)
    })();
    match result {
        Ok(bytes) => finish(bytes),
        Err(e) => fail(&e),
    }
}

#[no_mangle]
pub extern "C" fn qrd_stego_key_free(handle: u32) {
    if handle == 0 {
        return;
    }
    if let Ok(mut map) = stego_keys().lock() {
        map.remove(&handle);
    }
}

#[no_mangle]
pub unsafe extern "C" fn qrd_stego_part_embed(
    width: u32,
    height: u32,
    meta_ptr: *const u8,
    meta_len: u32,
    rgba_ptr: *mut u8,
    rgba_len: u32,
    slice_ptr: *const u8,
    slice_len: u32,
    key_handle: u32,
) -> u64 {
    let result: Result<Vec<u8>, String> = (|| {
        let meta = view(meta_ptr, meta_len)?;
        let meta_str = std::str::from_utf8(meta).map_err(|_| "stego part options not UTF-8".to_string())?;
        let rgba = view_mut(rgba_ptr, rgba_len)?;
        let slice = view(slice_ptr, slice_len)?;
        let key_copy = if key_handle != 0 {
            let map = stego_keys().lock().map_err(|_| "stego key table poisoned".to_string())?;
            Some(
                map.get(&key_handle)
                    .ok_or_else(|| "invalid stego key handle".to_string())?
                    .clone(),
            )
        } else {
            None
        };
        let info = stego_part_embed_rgba(
            rgba,
            width,
            height,
            meta_str,
            slice,
            key_copy.as_deref(),
        )?;
        let json = serde_json::to_vec(&info).map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(1 + json.len());
        out.push(1);
        out.extend_from_slice(&json);
        Ok(out)
    })();
    match result {
        Ok(bytes) => finish(bytes),
        Err(e) => fail(&e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn qrd_stego_part_extract(
    width: u32,
    height: u32,
    rgba_ptr: *const u8,
    rgba_len: u32,
    key_handle: u32,
    pass_ptr: *const u8,
    pass_len: u32,
) -> u64 {
    let result: Result<Vec<u8>, String> = (|| {
        let rgba = view(rgba_ptr, rgba_len)?;
        let pass = view(pass_ptr, pass_len)?;
        let password =
            std::str::from_utf8(pass).map_err(|_| "passphrase is not UTF-8".to_string())?;
        let key_copy = if key_handle != 0 {
            let map = stego_keys().lock().map_err(|_| "stego key table poisoned".to_string())?;
            Some(
                map.get(&key_handle)
                    .ok_or_else(|| "invalid stego key handle".to_string())?
                    .clone(),
            )
        } else {
            None
        };
        let res = stego_part_extract_rgba(rgba, width, height, key_copy.as_deref(), password)?;
        let meta = serde_json::json!({
            "format": res.format,
            "transferId": hex32(&res.transfer_id),
            "partIndex": res.part_index,
            "totalParts": res.total_parts,
            "name": res.name,
            "originalSize": res.original_size,
            "partPlainSize": res.bytes.len(),
            "compressed": res.compressed,
            "encrypted": res.encrypted,
            "bpc": res.bpc,
            "fileBlake3": hex32(&res.file_blake3),
        });
        let json = serde_json::to_vec(&meta).map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(1 + 4 + json.len() + 4 + res.bytes.len());
        out.push(1);
        out.extend_from_slice(&le_u32(json.len() as u32));
        out.extend_from_slice(&json);
        out.extend_from_slice(&le_u32(res.bytes.len() as u32));
        out.extend_from_slice(&res.bytes);
        Ok(out)
    })();
    match result {
        Ok(bytes) => finish(bytes),
        Err(e) => fail(&e),
    }
}

#[no_mangle]
pub extern "C" fn qrd_blake3_new() -> u32 {
    let handle = STEGO_NEXT_HANDLE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if let Ok(mut map) = stego_hashers().lock() {
        map.insert(handle, blake3::Hasher::new());
        handle
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn qrd_blake3_feed(handle: u32, ptr: *const u8, len: u32) -> u32 {
    let Ok(slice) = view(ptr, len) else {
        return 0;
    };
    if let Ok(mut map) = stego_hashers().lock() {
        if let Some(h) = map.get_mut(&handle) {
            h.update(slice);
            return 1;
        }
    }
    0
}

#[no_mangle]
pub extern "C" fn qrd_blake3_finish(handle: u32) -> u64 {
    let result: Result<Vec<u8>, String> = (|| {
        let mut map = stego_hashers().lock().map_err(|_| "hasher table poisoned".to_string())?;
        let h = map.remove(&handle).ok_or_else(|| "invalid blake3 handle".to_string())?;
        let digest = h.finalize();
        let mut out = Vec::with_capacity(33);
        out.push(1);
        out.extend_from_slice(digest.as_bytes());
        Ok(out)
    })();
    match result {
        Ok(bytes) => finish(bytes),
        Err(e) => fail(&e),
    }
}

#[no_mangle]
pub extern "C" fn qrd_blake3_free(handle: u32) {
    if let Ok(mut map) = stego_hashers().lock() {
        map.remove(&handle);
    }
}

#[no_mangle]
pub extern "C" fn qrd_selftest() -> u32 {
    match run_selftest() {
        Ok(()) => 1,
        Err(_) => 0,
    }
}

fn run_selftest() -> Result<(), String> {
    let meta = r#"{"name":"note.txt","mode":"single","ecc":"M","version":0,"versionMax":40,"compress":"auto","password":"","parityPermille":0,"transferIdHex":"00112233445566778899aabbccddeeff","saltHex":""}"#;
    let file = b"qrdrop selftest";
    let pkg = package_file(meta, file)?;
    let (gray, w, h) = render_gray(&pkg.chunks[0].payload, pkg.chunks[0].version, pkg.chunks[0].ecc, 8, 4)?;
    let decoded = decode_gray(&gray, w, h)?;
    if decoded.first().map(|d| d.as_slice()) != Some(pkg.chunks[0].payload.as_slice()) {
        return Err("selftest decode mismatch".into());
    }
    match assemble_payloads("", &decoded) {
        AssembleResult::File { bytes, .. } if bytes == file => Ok(()),
        _ => Err("selftest assemble mismatch".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(mode: &str, version: u8, compress: &str, parity: u32) -> String {
        format!(
            r#"{{"name":"demo.bin","mode":"{mode}","ecc":"M","version":{version},"versionMax":40,"versionLock":false,"compress":"{compress}","password":"","parityPermille":{parity},"transferIdHex":"00112233445566778899aabbccddeeff","saltHex":""}}"#
        )
    }

    #[test]
    fn single_roundtrip_binary() {
        let mut file = vec![0u8, 255, 10, 13, 0x80, 0xff];
        file.extend(std::iter::repeat(0xA5).take(40));
        let pkg = package_file(&meta("single", 10, "auto", 0), &file).unwrap();
        assert_eq!(pkg.chunks.len(), 1);
        let payloads = vec![pkg.chunks[0].payload.clone()];
        match assemble_payloads("", &payloads) {
            AssembleResult::File { bytes, name, .. } => {
                assert_eq!(name, "demo.bin");
                assert_eq!(bytes, file);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn single_does_not_truncate() {
        let file = vec![0xFFu8; 8000];
        let m = meta("single", 10, "off", 0).replace("\"versionLock\":false", "\"versionLock\":true");
        let err = package_file(&m, &file).unwrap_err();
        assert!(err.contains("does not fit"), "{err}");
        assert!(err.contains("Nothing was truncated"), "{err}");
    }

    #[test]
    fn compressible_bytes_use_zstd_only_when_smaller() {
        let file = vec![0u8; 4000];
        let pkg = package_file(&meta("single", 10, "auto", 0), &file).unwrap();
        assert_eq!(pkg.meta["compressed"], true);
        let mut state = *blake3::hash(b"qrdrop-incompressible").as_bytes();
        let mut random = Vec::new();
        while random.len() < 800 {
            random.extend_from_slice(&state);
            state = *blake3::hash(&state).as_bytes();
        }
        random.truncate(800);
        let pkg2 = package_file(&meta("single", 10, "on", 0), &random).unwrap();
        // High-entropy input should not be stored compressed.
        assert_eq!(pkg2.meta["compressed"], false);
        let back = match assemble_payloads("", &[pkg.chunks[0].payload.clone()]) {
            AssembleResult::File { bytes, .. } => bytes,
            other => panic!("{other:?}"),
        };
        assert_eq!(back, file);
    }

    #[test]
    fn multi_out_of_order_duplicate_and_missing() {
        let file: Vec<u8> = (0..2500u32).map(|i| (i.wrapping_mul(37) ^ 0x5a) as u8).collect();
        let m = meta("multi", 12, "off", 0);
        // version 8 may be too small; allow raise
        let _ = &m;
        let pkg = package_file(&m, &file).expect("package");
        assert!(pkg.chunks.len() > 1, "expected multiple codes, got {}", pkg.chunks.len());
        let mut payloads: Vec<Vec<u8>> = pkg.chunks.iter().map(|c| c.payload.clone()).collect();
        // missing last
        let last = payloads.pop().unwrap();
        match assemble_payloads("", &payloads) {
            AssembleResult::NeedMore { missing } => assert!(missing.contains(&(pkg.chunks.len() as u16 - 1))),
            other => panic!("{other:?}"),
        }
        // duplicate + out of order
        payloads.reverse();
        payloads.push(payloads[0].clone());
        payloads.push(last);
        match assemble_payloads("", &payloads) {
            AssembleResult::File { bytes, .. } => assert_eq!(bytes, file),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn parity_recovers_a_missing_shard() {
        let file: Vec<u8> = (0..1800u32).map(|i| (i.wrapping_mul(41) ^ 0xa5) as u8).collect();
        let pkg = package_file(&meta("multi", 12, "off", 500), &file).unwrap();
        assert!(pkg.meta["totalShards"].as_u64().unwrap() > pkg.meta["dataShards"].as_u64().unwrap());
        let mut payloads: Vec<Vec<u8>> = pkg.chunks.iter().map(|c| c.payload.clone()).collect();
        // drop the first data shard; parity should cover one erasure per group
        payloads.remove(0);
        match assemble_payloads("", &payloads) {
            AssembleResult::File { bytes, .. } => assert_eq!(bytes, file),
            other => panic!("recovery failed: {other:?} total {}", pkg.chunks.len()),
        }
    }

    #[test]
    fn corrupted_shard_is_rejected() {
        let file = b"integrity-check-file-contents".to_vec();
        let pkg = package_file(&meta("single", 10, "auto", 0), &file).unwrap();
        let mut bad = pkg.chunks[0].payload.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        let err = inspect_payload(&bad).unwrap_err();
        assert!(err.contains("integrity"), "{err}");
    }

    #[test]
    fn encrypted_roundtrip_and_wrong_password() {
        let file = b"secret-bytes-\xff\xfe".to_vec();
        let m = r#"{"name":"secret.bin","mode":"multi","ecc":"Q","version":8,"versionMax":40,"compress":"off","password":"correct horse","parityPermille":250,"transferIdHex":"abcdeffedcba00112233445566778899","saltHex":"0123456789abcdeffedcba9876543210"}"#;
        let pkg = package_file(m, &file).unwrap();
        assert_eq!(pkg.meta["encrypted"], true);
        let payloads: Vec<_> = pkg.chunks.iter().map(|c| c.payload.clone()).collect();
        match assemble_payloads("nope", &payloads) {
            AssembleResult::Failed { code: 4, .. } => {}
            other => panic!("{other:?}"),
        }
        match assemble_payloads("correct horse", &payloads) {
            AssembleResult::File { bytes, .. } => assert_eq!(bytes, file),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn camera_style_image_roundtrip() {
        let file = vec![1u8, 2, 3, 4, 250, 0, 9];
        let pkg = package_file(&meta("single", 10, "auto", 0), &file).unwrap();
        let (gray, w, h) = render_gray(&pkg.chunks[0].payload, pkg.chunks[0].version, pkg.chunks[0].ecc, 8, 4).unwrap();
        let found = decode_gray(&gray, w, h).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0], pkg.chunks[0].payload);
        match assemble_payloads("", &found) {
            AssembleResult::File { bytes, blake3, .. } => {
                assert_eq!(bytes, file);
                assert_eq!(blake3, *blake3::hash(&file).as_bytes());
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn rejects_bad_magic() {
        let err = inspect_payload(b"not-a-qrdrop-code").unwrap_err();
        assert!(err.contains("not a QRDrop") || err.contains("shorter"), "{err}");
    }

    #[test]
    fn ffi_single_roundtrip() {
        let meta_json = meta("single", 10, "auto", 0);
        let file = b"ffi-bytes";
        unsafe {
            let mp = qrd_alloc(meta_json.len() as u32);
            std::ptr::copy_nonoverlapping(meta_json.as_ptr(), mp, meta_json.len());
            let fp = qrd_alloc(file.len() as u32);
            std::ptr::copy_nonoverlapping(file.as_ptr(), fp, file.len());
            let ret = qrd_package(mp, meta_json.len() as u32, fp, file.len() as u32);
            qrd_free(mp, meta_json.len() as u32);
            qrd_free(fp, file.len() as u32);
            let ret_len = qrd_out_len();
            let ret_ptr = qrd_out_ptr();
            assert!(ret_len > 0);
            let _ = ret;
            let blob = std::slice::from_raw_parts(ret_ptr, ret_len as usize).to_vec();
            qrd_free(ret_ptr, ret_len);
            assert_eq!(blob[0], 1, "{}", String::from_utf8_lossy(&blob));
            assert_eq!(qrd_selftest(), 1);
            assert!(qrd_capacity(10, 1) > qrd_header_len());
        }
    }

    #[test]
    fn empty_and_long_name_are_errors() {
        assert!(package_file(&meta("single", 10, "auto", 0), b"").unwrap_err().contains("empty"));
        let long = "a".repeat(120);
        let m = format!(
            r#"{{"name":"{long}","mode":"single","ecc":"L","version":10,"compress":"off","password":"","parityPermille":0,"transferIdHex":"00112233445566778899aabbccddeeff","saltHex":""}}"#
        );
        let err = package_file(&m, b"hi").unwrap_err();
        assert!(err.contains("not shortened") || err.contains("longer"), "{err}");
    }
}
