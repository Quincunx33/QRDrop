//! QRDrop Steganography (`QST1`) — Rust/WASM lossless RGB LSB steganography
//! with BLAKE3-XOF payload whitening, keyed 4-round Feistel PRP pixel scattering,
//! Zstandard compression, Argon2id key derivation, and XChaCha20-Poly1305 AEAD.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::{
    ct_eq, decode_hex, derive_key_argon2id, hex32, validate_name_cap, FLAG_COMPRESS, FLAG_ENCRYPT,
    V2_ARGON2_M_KIB, V2_ARGON2_P, V2_ARGON2_T,
};

pub const STEGO_MAGIC: &[u8; 4] = b"QST1";
pub const STEGO_MULTI_MAGIC: &[u8; 4] = b"QST2";
pub const STEGO_ENV_MAGIC: &[u8; 4] = b"ENV1";
pub const STEGO_PART_MAGIC: &[u8; 4] = b"PRT2";
pub const STEGO_PREAMBLE_LEN: usize = 16;
pub const STEGO_PREAMBLE_PIXELS: usize = 43; // 43 * 3 = 129 channels (>= 128 bits)
pub const STEGO_ENV_FIXED_LEN: usize = 102;
pub const STEGO_PART_FIXED_LEN: usize = 128;
pub const STEGO_NAME_CAP: usize = 255;
pub const STEGO_MAX_PIXELS: u64 = 36_000_000; // 36 MP (~144 MB RGBA) WASM linear memory safety cap
pub const STEGO_MAX_PAYLOAD: usize = 64 * 1024 * 1024; // 64 MiB single-image cap
const AEAD_TAG_LEN: usize = 16;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StegoEmbedMeta {
    pub name: String,
    #[serde(default)]
    pub password: String,
    #[serde(default = "default_compress")]
    pub compress: String,
    #[serde(default)]
    pub bpc: u8, // 0 = auto (1 else 2), 1 or 2
    #[serde(default)]
    pub salt_hex: String,
    pub nonce_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StegoPartEmbedMeta {
    pub transfer_id_hex: String,
    pub part_index: u32,
    pub total_parts: u32,
    pub name: String,
    pub original_size: u64,
    pub file_blake3_hex: String,
    #[serde(default = "default_compress")]
    pub compress: String,
    #[serde(default)]
    pub bpc: u8, // 0 = auto, 1 or 2
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default)]
    pub salt_hex: String,
    pub nonce_hex: String,
    #[serde(default)]
    pub kdf_m_kib: u32,
    #[serde(default)]
    pub kdf_t: u8,
    #[serde(default)]
    pub kdf_p: u8,
}

fn default_compress() -> String {
    "auto".into()
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StegoEmbedInfo {
    pub name: String,
    pub original_size: u64,
    pub stored_size: u64,
    pub envelope_bytes: usize,
    pub compressed: bool,
    pub encrypted: bool,
    pub bpc: u8,
    pub capacity_bytes: usize,
    pub utilization_pct: f64,
    pub file_blake3_hex: String,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StegoPartEmbedInfo {
    pub format: String,
    pub transfer_id: String,
    pub part_index: u32,
    pub total_parts: u32,
    pub name: String,
    pub original_size: u64,
    pub part_plain_size: u32,
    pub part_stored_size: u32,
    pub compressed: bool,
    pub encrypted: bool,
    pub bpc: u8,
    pub capacity_bytes: usize,
    pub utilization_pct: f64,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StegoInspectInfo {
    pub found: bool,
    pub format: String,
    pub transfer_id: String,
    pub part_index: u32,
    pub total_parts: u32,
    pub name: String,
    pub original_size: u64,
    pub part_plain_size: u64,
    pub stored_size: u64,
    pub compressed: bool,
    pub encrypted: bool,
    pub bpc: u8,
    pub file_blake3_hex: String,
    pub kdf_m_kib: u32,
    pub kdf_t: u8,
    pub kdf_p: u8,
    pub salt_hex: String,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Debug)]
pub struct StegoExtractResult {
    pub name: String,
    pub bytes: Vec<u8>,
    pub blake3: [u8; 32],
    pub compressed: bool,
    pub encrypted: bool,
    pub bpc: u8,
}

#[derive(Clone, Debug)]
pub struct StegoPartExtractResult {
    pub format: String,
    pub transfer_id: [u8; 16],
    pub part_index: u32,
    pub total_parts: u32,
    pub name: String,
    pub original_size: u64,
    pub file_blake3: [u8; 32],
    pub bytes: Vec<u8>,
    pub compressed: bool,
    pub encrypted: bool,
    pub bpc: u8,
}

fn put_u16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_be_bytes());
}
fn put_u32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_be_bytes());
}
fn put_u64(buf: &mut [u8], at: usize, v: u64) {
    buf[at..at + 8].copy_from_slice(&v.to_be_bytes());
}
fn get_u16(buf: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([buf[at], buf[at + 1]])
}
fn get_u32(buf: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}
fn get_u64(buf: &[u8], at: usize) -> u64 {
    u64::from_be_bytes([
        buf[at],
        buf[at + 1],
        buf[at + 2],
        buf[at + 3],
        buf[at + 4],
        buf[at + 5],
        buf[at + 6],
        buf[at + 7],
    ])
}

struct FeistelPrp {
    m: u64,
    half_bits: u32,
    half_mask: u64,
    keys: [u64; 4],
}

impl FeistelPrp {
    fn new(preamble: &[u8; STEGO_PREAMBLE_LEN], usable_channels: usize) -> Self {
        let m = usable_channels as u64;
        let total_bits = (u64::BITS - m.saturating_sub(1).leading_zeros()).max(4);
        let half_bits = total_bits.div_ceil(2);
        let half_mask = (1u64 << half_bits) - 1;
        let mut h = blake3::Hasher::new();
        h.update(b"QST1-FEISTEL-PRP");
        h.update(preamble);
        let seed = h.finalize();
        let b = seed.as_bytes();
        let keys = [
            u64::from_le_bytes(b[0..8].try_into().unwrap()),
            u64::from_le_bytes(b[8..16].try_into().unwrap()),
            u64::from_le_bytes(b[16..24].try_into().unwrap()),
            u64::from_le_bytes(b[24..32].try_into().unwrap()),
        ];
        Self {
            m,
            half_bits,
            half_mask,
            keys,
        }
    }

    #[inline]
    fn round_fn(v: u64, rk: u64, half_mask: u64) -> u64 {
        let mut x = v ^ rk;
        x = x.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        x ^= x >> 30;
        x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x ^= x >> 27;
        x & half_mask
    }

    #[inline]
    fn map(&self, index: usize) -> usize {
        let mut x = index as u64;
        loop {
            let mut l = (x >> self.half_bits) & self.half_mask;
            let mut r = x & self.half_mask;
            for &rk in &self.keys {
                let nr = l ^ Self::round_fn(r, rk, self.half_mask);
                l = r;
                r = nr;
            }
            x = (l << self.half_bits) | r;
            if x < self.m {
                return x as usize;
            }
        }
    }
}

fn validate_image_dims(width: u32, height: u32) -> Result<usize, String> {
    if width == 0 || height == 0 {
        return Err("image width and height must be non-zero".into());
    }
    let pixels = (width as u64)
        .checked_mul(height as u64)
        .ok_or_else(|| "image pixel count overflow".to_string())?;
    if pixels > STEGO_MAX_PIXELS {
        return Err(format!("image exceeds {STEGO_MAX_PIXELS} pixel safety limit"));
    }
    if (pixels as usize) <= STEGO_PREAMBLE_PIXELS + 64 {
        return Err("image is too small to carry a QRDrop stego envelope (minimum ~120 pixels)".into());
    }
    Ok(pixels as usize)
}

pub fn stego_raw_capacity_bytes(width: u32, height: u32, bpc: u8) -> Result<usize, String> {
    if bpc != 1 && bpc != 2 {
        return Err("bits per channel (bpc) must be 1 or 2".into());
    }
    let pixels = validate_image_dims(width, height)?;
    let usable_channels = (pixels - STEGO_PREAMBLE_PIXELS) * 3;
    Ok((usable_channels * (bpc as usize)) / 8)
}

pub fn stego_max_file_bytes(
    width: u32,
    height: u32,
    bpc: u8,
    name_len: usize,
    encrypted: bool,
) -> Result<usize, String> {
    let raw = stego_raw_capacity_bytes(width, height, bpc)?;
    let overhead = STEGO_ENV_FIXED_LEN + name_len.min(STEGO_NAME_CAP) + if encrypted { AEAD_TAG_LEN } else { 0 };
    Ok(raw.saturating_sub(overhead))
}

pub fn stego_part_max_plain_bytes(
    width: u32,
    height: u32,
    bpc: u8,
    name_len: usize,
    encrypted: bool,
) -> Result<usize, String> {
    let raw = stego_raw_capacity_bytes(width, height, bpc)?;
    let overhead = STEGO_PART_FIXED_LEN + name_len.min(STEGO_NAME_CAP) + if encrypted { AEAD_TAG_LEN } else { 0 };
    Ok(raw.saturating_sub(overhead))
}

fn preamble_tag(prefix12: &[u8]) -> [u8; 4] {
    let mut h = blake3::Hasher::new();
    h.update(b"QST1-PRE");
    h.update(prefix12);
    let d = h.finalize();
    [d.as_bytes()[0], d.as_bytes()[1], d.as_bytes()[2], d.as_bytes()[3]]
}

fn xor_whiten_inplace(preamble: &[u8; STEGO_PREAMBLE_LEN], data: &mut [u8]) {
    let mut h = blake3::Hasher::new_derive_key("QST1-WHITEN");
    h.update(preamble);
    let mut reader = h.finalize_xof();
    let mut mask = [0u8; 4096];
    for chunk in data.chunks_mut(mask.len()) {
        let slice = &mut mask[..chunk.len()];
        reader.fill(slice);
        for (d, m) in chunk.iter_mut().zip(slice.iter()) {
            *d ^= *m;
        }
    }
    mask.zeroize();
}

#[inline]
fn channel_byte_index(global_rgb_channel: usize) -> usize {
    let px = global_rgb_channel / 3;
    let ch = global_rgb_channel % 3;
    px * 4 + ch
}

fn write_preamble(rgba: &mut [u8], preamble: &[u8; STEGO_PREAMBLE_LEN]) {
    for byte_idx in 0..STEGO_PREAMBLE_LEN {
        let byte = preamble[byte_idx];
        for bit_in_byte in 0..8 {
            let bit = (byte >> (7 - bit_in_byte)) & 1;
            let ch_idx = byte_idx * 8 + bit_in_byte;
            let idx = channel_byte_index(ch_idx);
            rgba[idx] = (rgba[idx] & !1) | bit;
        }
    }
}

fn read_preamble(rgba: &[u8]) -> [u8; STEGO_PREAMBLE_LEN] {
    let mut out = [0u8; STEGO_PREAMBLE_LEN];
    for byte_idx in 0..STEGO_PREAMBLE_LEN {
        let mut byte = 0u8;
        for bit_in_byte in 0..8 {
            let ch_idx = byte_idx * 8 + bit_in_byte;
            let bit = rgba[channel_byte_index(ch_idx)] & 1;
            byte = (byte << 1) | bit;
        }
        out[byte_idx] = byte;
    }
    out
}

fn embed_scattered(
    rgba: &mut [u8],
    preamble: &[u8; STEGO_PREAMBLE_LEN],
    bpc: u8,
    envelope: &mut [u8],
) {
    xor_whiten_inplace(preamble, envelope);

    let pixels = rgba.len() / 4;
    let base_channel = STEGO_PREAMBLE_PIXELS * 3;
    let usable_channels = (pixels - STEGO_PREAMBLE_PIXELS) * 3;
    let prp = FeistelPrp::new(preamble, usable_channels);

    let mut k = 0usize;
    if bpc == 1 {
        for &byte in envelope.iter() {
            for shift in (0..8).rev() {
                let sym = (byte >> shift) & 1;
                let slot = prp.map(k);
                let idx = channel_byte_index(base_channel + slot);
                rgba[idx] = (rgba[idx] & !1) | sym;
                k += 1;
            }
        }
    } else {
        for &byte in envelope.iter() {
            for shift in [6u8, 4, 2, 0] {
                let sym = (byte >> shift) & 0b11;
                let slot = prp.map(k);
                let idx = channel_byte_index(base_channel + slot);
                rgba[idx] = (rgba[idx] & !0b11) | sym;
                k += 1;
            }
        }
    }
}

fn extract_scattered(
    rgba: &[u8],
    preamble: &[u8; STEGO_PREAMBLE_LEN],
    bpc: u8,
    env_len: usize,
) -> Vec<u8> {
    let pixels = rgba.len() / 4;
    let base_channel = STEGO_PREAMBLE_PIXELS * 3;
    let usable_channels = (pixels - STEGO_PREAMBLE_PIXELS) * 3;
    let prp = FeistelPrp::new(preamble, usable_channels);

    let mut out = vec![0u8; env_len];
    let mut k = 0usize;
    if bpc == 1 {
        for out_byte in &mut out {
            let mut b = 0u8;
            for _ in 0..8 {
                let slot = prp.map(k);
                let bit = rgba[channel_byte_index(base_channel + slot)] & 1;
                b = (b << 1) | bit;
                k += 1;
            }
            *out_byte = b;
        }
    } else {
        for out_byte in &mut out {
            let mut b = 0u8;
            for _ in 0..4 {
                let slot = prp.map(k);
                let sym = rgba[channel_byte_index(base_channel + slot)] & 0b11;
                b = (b << 2) | sym;
                k += 1;
            }
            *out_byte = b;
        }
    }
    xor_whiten_inplace(preamble, &mut out);
    out
}

pub fn stego_embed_rgba(
    rgba: &mut [u8],
    width: u32,
    height: u32,
    meta_json: &str,
    secret_file: &[u8],
) -> Result<StegoEmbedInfo, String> {
    let pixels = validate_image_dims(width, height)?;
    let expect_rgba = pixels
        .checked_mul(4)
        .ok_or_else(|| "RGBA buffer size overflow".to_string())?;
    if rgba.len() != expect_rgba {
        return Err(format!(
            "RGBA pixel buffer length ({}) does not match {width}x{height} ({expect_rgba})",
            rgba.len()
        ));
    }
    if secret_file.is_empty() {
        return Err("secret file is empty".into());
    }
    if secret_file.len() > STEGO_MAX_PAYLOAD {
        return Err(format!(
            "secret file exceeds {} MiB single-image stego limit",
            STEGO_MAX_PAYLOAD / (1024 * 1024)
        ));
    }

    let req: StegoEmbedMeta =
        serde_json::from_str(meta_json).map_err(|e| format!("invalid stego options JSON: {e}"))?;
    validate_name_cap(&req.name, STEGO_NAME_CAP)?;
    if !matches!(req.compress.as_str(), "auto" | "on" | "off") {
        return Err("compress must be auto, on, or off".into());
    }
    if !matches!(req.bpc, 0 | 1 | 2) {
        return Err("bpc must be 0 (auto), 1, or 2".into());
    }

    let nonce_vec = decode_hex(&req.nonce_hex, 24).map_err(|_| "stego requires a 24-byte nonce".to_string())?;
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_vec);
    if nonce.iter().all(|&b| b == 0) {
        return Err("stego nonce must be non-zero random bytes".into());
    }

    let encrypted = !req.password.is_empty();
    let mut salt = [0u8; 16];
    let (kdf_id, kdf_m_kib, kdf_t, kdf_p) = if encrypted {
        let s = decode_hex(&req.salt_hex, 16).map_err(|_| "encryption requires a 16-byte salt".to_string())?;
        salt.copy_from_slice(&s);
        (1u8, V2_ARGON2_M_KIB, V2_ARGON2_T, V2_ARGON2_P)
    } else {
        (0u8, 0u32, 0u8, 0u8)
    };

    let file_blake3 = *blake3::hash(secret_file).as_bytes();
    let mut payload = secret_file.to_vec();
    let mut compressed = false;
    if req.compress != "off" {
        let packed = rusty_zstd::compress(secret_file, rusty_zstd::DEFAULT_CLEVEL)
            .map_err(|e| format!("zstd compression failed: {e}"))?;
        if packed.len() < secret_file.len() {
            payload = packed;
            compressed = true;
        }
    }

    let mut flags = 0u8;
    if compressed {
        flags |= FLAG_COMPRESS;
    }
    if encrypted {
        flags |= FLAG_ENCRYPT;
    }

    let stored_size = if encrypted {
        payload
            .len()
            .checked_add(AEAD_TAG_LEN)
            .ok_or_else(|| "ciphertext length overflow".to_string())?
    } else {
        payload.len()
    };

    let name_bytes = req.name.as_bytes();
    let env_header_len = STEGO_ENV_FIXED_LEN + name_bytes.len();
    let env_total_len = env_header_len
        .checked_add(stored_size)
        .ok_or_else(|| "envelope size overflow".to_string())?;

    let cap1 = stego_raw_capacity_bytes(width, height, 1)?;
    let cap2 = stego_raw_capacity_bytes(width, height, 2)?;
    let chosen_bpc = match req.bpc {
        1 => {
            if env_total_len > cap1 {
                return Err(format!(
                    "Payload needs {env_total_len} bytes, but this {width}x{height} image holds {cap1} bytes at 1 bpc (max {cap2} bytes at 2 bpc)."
                ));
            }
            1u8
        }
        2 => {
            if env_total_len > cap2 {
                return Err(format!(
                    "Payload needs {env_total_len} bytes, but this {width}x{height} image holds at most {cap2} bytes at 2 bpc."
                ));
            }
            2u8
        }
        _ => {
            if env_total_len <= cap1 {
                1u8
            } else if env_total_len <= cap2 {
                2u8
            } else {
                return Err(format!(
                    "Payload needs {env_total_len} bytes, but this {width}x{height} cover image holds at most {cap2} bytes at 2 bpc. Choose a larger image or smaller file."
                ));
            }
        }
    };

    let mut env_header = vec![0u8; env_header_len];
    env_header[0..4].copy_from_slice(STEGO_ENV_MAGIC);
    env_header[4] = flags;
    env_header[5] = kdf_id;
    put_u32(&mut env_header, 6, kdf_m_kib);
    env_header[10] = kdf_t;
    env_header[11] = kdf_p;
    env_header[12..28].copy_from_slice(&salt);
    env_header[28..52].copy_from_slice(&nonce);
    put_u64(&mut env_header, 52, secret_file.len() as u64);
    put_u64(&mut env_header, 60, stored_size as u64);
    env_header[68..100].copy_from_slice(&file_blake3);
    put_u16(&mut env_header, 100, name_bytes.len() as u16);
    env_header[102..env_header_len].copy_from_slice(name_bytes);

    let body = if encrypted {
        let key = derive_key_argon2id(&req.password, &salt, kdf_m_kib, kdf_t, kdf_p)?;
        let cipher = XChaCha20Poly1305::new((&*key).into());
        cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &payload,
                    aad: &env_header,
                },
            )
            .map_err(|_| "stego encryption failed".to_string())?
    } else {
        payload
    };

    let mut envelope = Vec::with_capacity(env_total_len);
    envelope.extend_from_slice(&env_header);
    envelope.extend_from_slice(&body);

    let envelope_len = envelope.len();
    let mut preamble = [0u8; STEGO_PREAMBLE_LEN];
    preamble[0..4].copy_from_slice(STEGO_MAGIC);
    preamble[4] = chosen_bpc;
    preamble[5] = flags;
    put_u16(&mut preamble, 6, 0);
    put_u32(&mut preamble, 8, envelope_len as u32);
    let tag = preamble_tag(&preamble[0..12]);
    preamble[12..16].copy_from_slice(&tag);

    // Enforce Alpha = 255 across the entire image so browser PNG writers never premultiply RGB
    for px in rgba.chunks_exact_mut(4) {
        px[3] = 255;
    }

    write_preamble(rgba, &preamble);
    embed_scattered(rgba, &preamble, chosen_bpc, &mut envelope);
    envelope.zeroize();

    let cap = if chosen_bpc == 1 { cap1 } else { cap2 };
    let utilization_pct = ((envelope_len as f64) / (cap.max(1) as f64)) * 100.0;

    Ok(StegoEmbedInfo {
        name: req.name,
        original_size: secret_file.len() as u64,
        stored_size: stored_size as u64,
        envelope_bytes: envelope_len,
        compressed,
        encrypted,
        bpc: chosen_bpc,
        capacity_bytes: cap,
        utilization_pct: (utilization_pct * 100.0).round() / 100.0,
        file_blake3_hex: hex32(&file_blake3),
        width,
        height,
    })
}

struct ParsedEnvelope {
    flags: u8,
    kdf_id: u8,
    kdf_m_kib: u32,
    kdf_t: u8,
    kdf_p: u8,
    salt: [u8; 16],
    nonce: [u8; 24],
    original_size: u64,
    stored_size: u64,
    file_blake3: [u8; 32],
    name: String,
    header_len: usize,
    bpc: u8,
    envelope: Vec<u8>,
}

fn read_and_parse_envelope(rgba: &[u8], width: u32, height: u32) -> Result<ParsedEnvelope, String> {
    let pixels = validate_image_dims(width, height)?;
    let expect_rgba = pixels
        .checked_mul(4)
        .ok_or_else(|| "RGBA buffer size overflow".to_string())?;
    if rgba.len() != expect_rgba {
        return Err("RGBA buffer size does not match image dimensions".into());
    }

    let preamble = read_preamble(rgba);
    if &preamble[0..4] != STEGO_MAGIC {
        return Err("No hidden QRDrop payload found in this image".into());
    }
    let expected_tag = preamble_tag(&preamble[0..12]);
    if !ct_eq(&preamble[12..16], &expected_tag) {
        return Err("No valid QRDrop stego preamble found (or image was lossily re-compressed)".into());
    }
    let bpc = preamble[4];
    if bpc != 1 && bpc != 2 {
        return Err(format!("unsupported stego bit density {bpc}"));
    }
    let pre_flags = preamble[5];
    if preamble[6] != 0 || preamble[7] != 0 {
        return Err("unsupported stego preamble header bits".into());
    }
    let env_len = get_u32(&preamble, 8) as usize;
    let cap = stego_raw_capacity_bytes(width, height, bpc)?;
    if env_len < STEGO_ENV_FIXED_LEN + 1 || env_len > cap || env_len > STEGO_MAX_PAYLOAD + 1024 {
        return Err("corrupted stego envelope length".into());
    }

    let envelope = extract_scattered(rgba, &preamble, bpc, env_len);
    if &envelope[0..4] != STEGO_ENV_MAGIC {
        return Err("stego envelope header invalid or image was modified".into());
    }
    let flags = envelope[4];
    if flags != pre_flags {
        return Err("stego preamble flags do not match envelope header".into());
    }
    let kdf_id = envelope[5];
    let kdf_m_kib = get_u32(&envelope, 6);
    let kdf_t = envelope[10];
    let kdf_p = envelope[11];
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&envelope[12..28]);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&envelope[28..52]);
    let original_size = get_u64(&envelope, 52);
    let stored_size = get_u64(&envelope, 60);
    let mut file_blake3 = [0u8; 32];
    file_blake3.copy_from_slice(&envelope[68..100]);
    let name_len = get_u16(&envelope, 100) as usize;
    if name_len == 0 || name_len > STEGO_NAME_CAP {
        return Err("invalid embedded file name length".into());
    }
    let header_len = STEGO_ENV_FIXED_LEN + name_len;
    if header_len > envelope.len() {
        return Err("stego envelope truncated inside filename".into());
    }
    let expect_env = header_len
        .checked_add(stored_size as usize)
        .ok_or_else(|| "stego size overflow".to_string())?;
    if expect_env != envelope.len() {
        return Err("stego envelope length mismatch".into());
    }
    if original_size == 0 || original_size > STEGO_MAX_PAYLOAD as u64 {
        return Err("declared hidden file size is out of safe bounds".into());
    }
    let name = std::str::from_utf8(&envelope[102..header_len])
        .map_err(|_| "embedded file name is not UTF-8".to_string())?
        .to_string();
    validate_name_cap(&name, STEGO_NAME_CAP)?;

    Ok(ParsedEnvelope {
        flags,
        kdf_id,
        kdf_m_kib,
        kdf_t,
        kdf_p,
        salt,
        nonce,
        original_size,
        stored_size,
        file_blake3,
        name,
        header_len,
        bpc,
        envelope,
    })
}

struct ParsedPartEnvelope {
    flags: u8,
    kdf_id: u8,
    kdf_m_kib: u32,
    kdf_t: u8,
    kdf_p: u8,
    salt: [u8; 16],
    nonce: [u8; 24],
    transfer_id: [u8; 16],
    part_index: u32,
    total_parts: u32,
    original_size: u64,
    file_blake3: [u8; 32],
    part_plain_len: u32,
    part_stored_len: u32,
    name: String,
    header_len: usize,
    bpc: u8,
    envelope: Vec<u8>,
}

fn validate_rgba_slice(rgba: &[u8], width: u32, height: u32) -> Result<(), String> {
    let pixels = validate_image_dims(width, height)?;
    let expect_rgba = pixels
        .checked_mul(4)
        .ok_or_else(|| "RGBA buffer size overflow".to_string())?;
    if rgba.len() != expect_rgba {
        return Err(format!(
            "RGBA pixel buffer length ({}) does not match {width}x{height} ({expect_rgba})",
            rgba.len()
        ));
    }
    Ok(())
}

pub fn stego_part_embed_rgba(
    rgba: &mut [u8],
    width: u32,
    height: u32,
    meta_json: &str,
    slice: &[u8],
    key_opt: Option<&[u8; 32]>,
) -> Result<StegoPartEmbedInfo, String> {
    validate_rgba_slice(rgba, width, height)?;
    if slice.is_empty() {
        return Err("stego part slice cannot be empty".into());
    }
    if slice.len() > STEGO_MAX_PAYLOAD {
        return Err("single stego part slice exceeds 64 MiB limit".into());
    }
    let req: StegoPartEmbedMeta =
        serde_json::from_str(meta_json).map_err(|e| format!("invalid stego part options JSON: {e}"))?;
    validate_name_cap(&req.name, STEGO_NAME_CAP)?;
    if !matches!(req.compress.as_str(), "auto" | "on" | "off") {
        return Err("compress must be auto, on, or off".into());
    }
    if !matches!(req.bpc, 0 | 1 | 2) {
        return Err("bpc must be 0 (auto), 1, or 2".into());
    }
    if req.total_parts == 0 || req.part_index >= req.total_parts {
        return Err("invalid stego part index or total_parts".into());
    }
    if req.original_size < slice.len() as u64 {
        return Err("original_size cannot be smaller than part slice".into());
    }

    let tid_vec = decode_hex(&req.transfer_id_hex, 16).map_err(|_| "invalid transferIdHex".to_string())?;
    let mut transfer_id = [0u8; 16];
    transfer_id.copy_from_slice(&tid_vec);

    let hash_vec = decode_hex(&req.file_blake3_hex, 32).map_err(|_| "invalid fileBlake3Hex".to_string())?;
    let mut file_blake3 = [0u8; 32];
    file_blake3.copy_from_slice(&hash_vec);

    let nonce_vec = decode_hex(&req.nonce_hex, 24).map_err(|_| "stego part requires a 24-byte nonce".to_string())?;
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_vec);
    if nonce.iter().all(|&b| b == 0) {
        return Err("stego part nonce must be non-zero".into());
    }

    let mut salt = [0u8; 16];
    let (kdf_id, kdf_m_kib, kdf_t, kdf_p) = if req.encrypted {
        if key_opt.is_none() {
            return Err("derived encryption key missing for encrypted QST2 part".into());
        }
        let s = decode_hex(&req.salt_hex, 16).map_err(|_| "encrypted QST2 part requires 16-byte salt".to_string())?;
        salt.copy_from_slice(&s);
        let m = if req.kdf_m_kib == 0 { V2_ARGON2_M_KIB } else { req.kdf_m_kib };
        let t = if req.kdf_t == 0 { V2_ARGON2_T } else { req.kdf_t };
        let p = if req.kdf_p == 0 { V2_ARGON2_P } else { req.kdf_p };
        (1u8, m, t, p)
    } else {
        (0u8, 0u32, 0u8, 0u8)
    };

    let mut payload = slice.to_vec();
    let mut compressed = false;
    if req.compress != "off" {
        let packed = rusty_zstd::compress(slice, rusty_zstd::DEFAULT_CLEVEL)
            .map_err(|e| format!("zstd compression failed: {e}"))?;
        if packed.len() < slice.len() {
            payload = packed;
            compressed = true;
        }
    }

    let mut flags = 0u8;
    if compressed {
        flags |= FLAG_COMPRESS;
    }
    if req.encrypted {
        flags |= FLAG_ENCRYPT;
    }

    let stored_size = if req.encrypted {
        payload
            .len()
            .checked_add(AEAD_TAG_LEN)
            .ok_or_else(|| "ciphertext length overflow".to_string())?
    } else {
        payload.len()
    };

    let name_bytes = req.name.as_bytes();
    let env_header_len = STEGO_PART_FIXED_LEN + name_bytes.len();
    let env_total_len = env_header_len
        .checked_add(stored_size)
        .ok_or_else(|| "part envelope size overflow".to_string())?;

    let cap1 = stego_raw_capacity_bytes(width, height, 1)?;
    let cap2 = stego_raw_capacity_bytes(width, height, 2)?;
    let chosen_bpc = match req.bpc {
        1 => {
            if env_total_len > cap1 {
                return Err(format!("Part needs {env_total_len} bytes, cover holds {cap1} bytes at 1 bpc."));
            }
            1u8
        }
        2 => {
            if env_total_len > cap2 {
                return Err(format!("Part needs {env_total_len} bytes, cover holds {cap2} bytes at 2 bpc."));
            }
            2u8
        }
        _ => {
            if env_total_len <= cap1 {
                1u8
            } else if env_total_len <= cap2 {
                2u8
            } else {
                return Err(format!(
                    "Part needs {env_total_len} bytes, cover holds at most {cap2} bytes at 2 bpc."
                ));
            }
        }
    };

    let mut env_header = vec![0u8; env_header_len];
    env_header[0..4].copy_from_slice(STEGO_PART_MAGIC);
    env_header[4] = flags;
    env_header[5] = kdf_id;
    put_u32(&mut env_header, 6, kdf_m_kib);
    env_header[10] = kdf_t;
    env_header[11] = kdf_p;
    env_header[12..28].copy_from_slice(&salt);
    env_header[28..52].copy_from_slice(&nonce);
    env_header[52..68].copy_from_slice(&transfer_id);
    put_u32(&mut env_header, 68, req.part_index);
    put_u32(&mut env_header, 72, req.total_parts);
    put_u64(&mut env_header, 76, req.original_size);
    env_header[84..116].copy_from_slice(&file_blake3);
    put_u32(&mut env_header, 116, slice.len() as u32);
    put_u32(&mut env_header, 120, stored_size as u32);
    put_u16(&mut env_header, 124, 0);
    put_u16(&mut env_header, 126, name_bytes.len() as u16);
    env_header[128..env_header_len].copy_from_slice(name_bytes);

    let body = if let Some(key) = key_opt.filter(|_| req.encrypted) {
        let cipher = XChaCha20Poly1305::new(key.into());
        cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &payload,
                    aad: &env_header,
                },
            )
            .map_err(|_| "stego part encryption failed".to_string())?
    } else {
        payload
    };

    let mut envelope = Vec::with_capacity(env_total_len);
    envelope.extend_from_slice(&env_header);
    envelope.extend_from_slice(&body);
    let envelope_len = envelope.len();

    let mut preamble = [0u8; STEGO_PREAMBLE_LEN];
    preamble[0..4].copy_from_slice(STEGO_MULTI_MAGIC);
    preamble[4] = chosen_bpc;
    preamble[5] = flags;
    put_u16(&mut preamble, 6, 0);
    put_u32(&mut preamble, 8, envelope_len as u32);
    let tag = preamble_tag(&preamble[0..12]);
    preamble[12..16].copy_from_slice(&tag);

    for px in rgba.chunks_exact_mut(4) {
        px[3] = 255;
    }

    write_preamble(rgba, &preamble);
    embed_scattered(rgba, &preamble, chosen_bpc, &mut envelope);
    envelope.zeroize();

    let cap = if chosen_bpc == 1 { cap1 } else { cap2 };
    let utilization_pct = ((envelope_len as f64) / (cap.max(1) as f64)) * 100.0;

    Ok(StegoPartEmbedInfo {
        format: "QST2".into(),
        transfer_id: hex32(&transfer_id),
        part_index: req.part_index,
        total_parts: req.total_parts,
        name: req.name,
        original_size: req.original_size,
        part_plain_size: slice.len() as u32,
        part_stored_size: stored_size as u32,
        compressed,
        encrypted: req.encrypted,
        bpc: chosen_bpc,
        capacity_bytes: cap,
        utilization_pct: (utilization_pct * 100.0).round() / 100.0,
        width,
        height,
    })
}

fn read_preamble_checked(rgba: &[u8], width: u32, height: u32) -> Result<([u8; STEGO_PREAMBLE_LEN], [u8; 4], u8, u8, usize), String> {
    validate_rgba_slice(rgba, width, height)?;
    let preamble = read_preamble(rgba);
    let mut magic = [0u8; 4];
    magic.copy_from_slice(&preamble[0..4]);
    if &magic != STEGO_MAGIC && &magic != STEGO_MULTI_MAGIC {
        return Err("No hidden QRDrop payload found in this image".into());
    }
    let expected_tag = preamble_tag(&preamble[0..12]);
    if !ct_eq(&preamble[12..16], &expected_tag) {
        return Err("No valid QRDrop stego preamble found (or image was lossily re-compressed)".into());
    }
    let bpc = preamble[4];
    if bpc != 1 && bpc != 2 {
        return Err(format!("unsupported stego bit density {bpc}"));
    }
    let pre_flags = preamble[5];
    if preamble[6] != 0 || preamble[7] != 0 {
        return Err("unsupported stego preamble header bits".into());
    }
    let env_len = get_u32(&preamble, 8) as usize;
    let min_len = if &magic == STEGO_MAGIC {
        STEGO_ENV_FIXED_LEN + 1
    } else {
        STEGO_PART_FIXED_LEN + 1
    };
    let cap = stego_raw_capacity_bytes(width, height, bpc)?;
    if env_len < min_len || env_len > cap || env_len > STEGO_MAX_PAYLOAD + 1024 {
        return Err("corrupted stego envelope length".into());
    }
    Ok((preamble, magic, bpc, pre_flags, env_len))
}

fn parse_part_envelope(
    rgba: &[u8],
    width: u32,
    height: u32,
    preamble: &[u8; STEGO_PREAMBLE_LEN],
    bpc: u8,
    pre_flags: u8,
    env_len: usize,
) -> Result<ParsedPartEnvelope, String> {
    let _ = (width, height);
    let envelope = extract_scattered(rgba, preamble, bpc, env_len);
    if &envelope[0..4] != STEGO_PART_MAGIC {
        return Err("stego part header invalid or image was modified".into());
    }
    let flags = envelope[4];
    if flags != pre_flags {
        return Err("stego preamble flags do not match part header".into());
    }
    let kdf_id = envelope[5];
    let kdf_m_kib = get_u32(&envelope, 6);
    let kdf_t = envelope[10];
    let kdf_p = envelope[11];
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&envelope[12..28]);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&envelope[28..52]);
    let mut transfer_id = [0u8; 16];
    transfer_id.copy_from_slice(&envelope[52..68]);
    let part_index = get_u32(&envelope, 68);
    let total_parts = get_u32(&envelope, 72);
    if total_parts == 0 || part_index >= total_parts {
        return Err("stego part index is outside declared total parts".into());
    }
    let original_size = get_u64(&envelope, 76);
    let mut file_blake3 = [0u8; 32];
    file_blake3.copy_from_slice(&envelope[84..116]);
    let part_plain_len = get_u32(&envelope, 116);
    let part_stored_len = get_u32(&envelope, 120);
    if get_u16(&envelope, 124) != 0 {
        return Err("unsupported stego part header flags".into());
    }
    let name_len = get_u16(&envelope, 126) as usize;
    if name_len == 0 || name_len > STEGO_NAME_CAP {
        return Err("invalid embedded file name length".into());
    }
    let header_len = STEGO_PART_FIXED_LEN + name_len;
    if header_len > envelope.len() {
        return Err("stego part envelope truncated inside filename".into());
    }
    let expect_env = header_len
        .checked_add(part_stored_len as usize)
        .ok_or_else(|| "stego part size overflow".to_string())?;
    if expect_env != envelope.len() {
        return Err("stego part envelope length mismatch".into());
    }
    if part_plain_len == 0 || (part_plain_len as usize) > STEGO_MAX_PAYLOAD || original_size < part_plain_len as u64 {
        return Err("declared stego part size is invalid".into());
    }
    let name = std::str::from_utf8(&envelope[128..header_len])
        .map_err(|_| "embedded file name is not UTF-8".to_string())?
        .to_string();
    validate_name_cap(&name, STEGO_NAME_CAP)?;

    Ok(ParsedPartEnvelope {
        flags,
        kdf_id,
        kdf_m_kib,
        kdf_t,
        kdf_p,
        salt,
        nonce,
        transfer_id,
        part_index,
        total_parts,
        original_size,
        file_blake3,
        part_plain_len,
        part_stored_len,
        name,
        header_len,
        bpc,
        envelope,
    })
}

pub fn stego_inspect_rgba(rgba: &[u8], width: u32, height: u32) -> Result<StegoInspectInfo, String> {
    let (preamble, magic, bpc, pre_flags, env_len) = read_preamble_checked(rgba, width, height)?;
    if &magic == STEGO_MULTI_MAGIC {
        let p = parse_part_envelope(rgba, width, height, &preamble, bpc, pre_flags, env_len)?;
        return Ok(StegoInspectInfo {
            found: true,
            format: "QST2".into(),
            transfer_id: hex32(&p.transfer_id),
            part_index: p.part_index,
            total_parts: p.total_parts,
            name: p.name,
            original_size: p.original_size,
            part_plain_size: p.part_plain_len as u64,
            stored_size: p.part_stored_len as u64,
            compressed: (p.flags & FLAG_COMPRESS) != 0,
            encrypted: (p.flags & FLAG_ENCRYPT) != 0,
            bpc: p.bpc,
            file_blake3_hex: hex32(&p.file_blake3),
            kdf_m_kib: p.kdf_m_kib,
            kdf_t: p.kdf_t,
            kdf_p: p.kdf_p,
            salt_hex: hex32(&p.salt),
            width,
            height,
        });
    }

    let parsed = read_and_parse_envelope(rgba, width, height)?;
    Ok(StegoInspectInfo {
        found: true,
        format: "QST1".into(),
        transfer_id: String::new(),
        part_index: 0,
        total_parts: 1,
        name: parsed.name,
        original_size: parsed.original_size,
        part_plain_size: parsed.original_size,
        stored_size: parsed.stored_size,
        compressed: (parsed.flags & FLAG_COMPRESS) != 0,
        encrypted: (parsed.flags & FLAG_ENCRYPT) != 0,
        bpc: parsed.bpc,
        file_blake3_hex: hex32(&parsed.file_blake3),
        kdf_m_kib: parsed.kdf_m_kib,
        kdf_t: parsed.kdf_t,
        kdf_p: parsed.kdf_p,
        salt_hex: hex32(&parsed.salt),
        width,
        height,
    })
}

pub fn stego_extract_rgba(
    rgba: &[u8],
    width: u32,
    height: u32,
    password: &str,
) -> Result<StegoExtractResult, String> {
    let parsed = read_and_parse_envelope(rgba, width, height)?;
    let encrypted = (parsed.flags & FLAG_ENCRYPT) != 0;
    let compressed = (parsed.flags & FLAG_COMPRESS) != 0;
    let header_slice = &parsed.envelope[..parsed.header_len];
    let body_slice = &parsed.envelope[parsed.header_len..];

    let mut plain = if encrypted {
        if password.is_empty() {
            return Err("Passphrase required to unlock hidden file".into());
        }
        if parsed.kdf_id != 1 {
            return Err(format!("unsupported stego KDF id {}", parsed.kdf_id));
        }
        let key = derive_key_argon2id(
            password,
            &parsed.salt,
            parsed.kdf_m_kib,
            parsed.kdf_t,
            parsed.kdf_p,
        )?;
        let cipher = XChaCha20Poly1305::new((&*key).into());
        cipher
            .decrypt(
                XNonce::from_slice(&parsed.nonce),
                Payload {
                    msg: body_slice,
                    aad: header_slice,
                },
            )
            .map_err(|_| "Wrong passphrase or damaged stego image".to_string())?
    } else {
        body_slice.to_vec()
    };

    if compressed {
        plain = rusty_zstd::decompress_with_limit(
            &plain,
            rusty_zstd::DecompressOptions::default(),
            parsed.original_size as usize,
        )
        .map_err(|e| format!("hidden payload zstd decompression failed: {e}"))?;
    }

    if plain.len() as u64 != parsed.original_size {
        return Err(format!(
            "extracted length ({}) does not match header ({})",
            plain.len(),
            parsed.original_size
        ));
    }

    let got_hash = *blake3::hash(&plain).as_bytes();
    if !ct_eq(&got_hash, &parsed.file_blake3) {
        return Err("extracted file failed BLAKE3 integrity verification".into());
    }

    Ok(StegoExtractResult {
        name: parsed.name,
        bytes: plain,
        blake3: got_hash,
        compressed,
        encrypted,
        bpc: parsed.bpc,
    })
}

pub fn stego_part_extract_rgba(
    rgba: &[u8],
    width: u32,
    height: u32,
    key_opt: Option<&[u8; 32]>,
    password: &str,
) -> Result<StegoPartExtractResult, String> {
    let (preamble, magic, bpc, pre_flags, env_len) = read_preamble_checked(rgba, width, height)?;
    if &magic == STEGO_MAGIC {
        let single = stego_extract_rgba(rgba, width, height, password)?;
        return Ok(StegoPartExtractResult {
            format: "QST1".into(),
            transfer_id: [0u8; 16],
            part_index: 0,
            total_parts: 1,
            name: single.name,
            original_size: single.bytes.len() as u64,
            file_blake3: single.blake3,
            bytes: single.bytes,
            compressed: single.compressed,
            encrypted: single.encrypted,
            bpc: single.bpc,
        });
    }

    let parsed = parse_part_envelope(rgba, width, height, &preamble, bpc, pre_flags, env_len)?;
    let encrypted = (parsed.flags & FLAG_ENCRYPT) != 0;
    let compressed = (parsed.flags & FLAG_COMPRESS) != 0;
    let header_slice = &parsed.envelope[..parsed.header_len];
    let body_slice = &parsed.envelope[parsed.header_len..];

    let mut plain = if encrypted {
        if parsed.kdf_id != 1 {
            return Err(format!("unsupported stego KDF id {}", parsed.kdf_id));
        }
        let derived;
        let key_ref: &[u8; 32] = if let Some(k) = key_opt {
            k
        } else {
            if password.is_empty() {
                return Err("Passphrase required to unlock hidden stego pack".into());
            }
            derived = derive_key_argon2id(
                password,
                &parsed.salt,
                parsed.kdf_m_kib,
                parsed.kdf_t,
                parsed.kdf_p,
            )?;
            &*derived
        };
        let cipher = XChaCha20Poly1305::new(key_ref.into());
        cipher
            .decrypt(
                XNonce::from_slice(&parsed.nonce),
                Payload {
                    msg: body_slice,
                    aad: header_slice,
                },
            )
            .map_err(|_| "Wrong passphrase or damaged stego part image".to_string())?
    } else {
        body_slice.to_vec()
    };

    if compressed {
        plain = rusty_zstd::decompress_with_limit(
            &plain,
            rusty_zstd::DecompressOptions::default(),
            parsed.part_plain_len as usize,
        )
        .map_err(|e| format!("stego part zstd decompression failed: {e}"))?;
    }

    if plain.len() != parsed.part_plain_len as usize {
        return Err(format!(
            "extracted part length ({}) does not match header ({})",
            plain.len(),
            parsed.part_plain_len
        ));
    }

    Ok(StegoPartExtractResult {
        format: "QST2".into(),
        transfer_id: parsed.transfer_id,
        part_index: parsed.part_index,
        total_parts: parsed.total_parts,
        name: parsed.name,
        original_size: parsed.original_size,
        file_blake3: parsed.file_blake3,
        bytes: plain,
        compressed,
        encrypted,
        bpc: parsed.bpc,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cover(w: u32, h: u32) -> Vec<u8> {
        let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
        for y in 0..h {
            for x in 0..w {
                let i = ((y * w + x) as usize) * 4;
                rgba[i] = ((x * 7 + y * 3) & 0xff) as u8;
                rgba[i + 1] = ((x * 11 + y * 5) & 0xff) as u8;
                rgba[i + 2] = ((x * 13 + y * 17) & 0xff) as u8;
                rgba[i + 3] = 128; // ensure embed forces A=255
            }
        }
        rgba
    }

    #[test]
    fn stego_unencrypted_roundtrip() {
        let mut rgba = sample_cover(128, 128);
        let secret = b"QRDrop hidden secret payload bytes 12345\x00\xff".repeat(80);
        let meta = r#"{"name":"secret.bin","password":"","compress":"auto","bpc":0,"saltHex":"","nonceHex":"00112233445566778899aabbccddeeff0011223344556677"}"#;
        let info = stego_embed_rgba(&mut rgba, 128, 128, meta, &secret).unwrap();
        assert_eq!(info.bpc, 1);
        assert!(info.compressed);
        assert_eq!(rgba[3], 255);

        let inspected = stego_inspect_rgba(&rgba, 128, 128).unwrap();
        assert!(inspected.found);
        assert_eq!(inspected.name, "secret.bin");
        assert!(!inspected.encrypted);

        let out = stego_extract_rgba(&rgba, 128, 128, "").unwrap();
        assert_eq!(out.name, "secret.bin");
        assert_eq!(out.bytes, secret);
    }

    #[test]
    fn stego_encrypted_roundtrip_and_wrong_password() {
        let mut rgba = sample_cover(160, 120);
        let secret: Vec<u8> = (0..1800u32).map(|i| ((i * 53) ^ 0x3c) as u8).collect();
        let meta = r#"{"name":"vault.key","password":"correct horse","compress":"auto","bpc":1,"saltHex":"0123456789abcdeffedcba9876543210","nonceHex":"ffeeddccbbaa99887766554433221100ffeeddccbbaa9988"}"#;
        let info = stego_embed_rgba(&mut rgba, 160, 120, meta, &secret).unwrap();
        assert!(info.encrypted);

        let inspected = stego_inspect_rgba(&rgba, 160, 120).unwrap();
        assert!(inspected.encrypted);
        assert_eq!(inspected.name, "vault.key");

        let err_empty = stego_extract_rgba(&rgba, 160, 120, "").unwrap_err();
        assert!(err_empty.contains("Passphrase required"), "{err_empty}");

        let err_wrong = stego_extract_rgba(&rgba, 160, 120, "wrong-pass").unwrap_err();
        assert!(err_wrong.contains("Wrong passphrase"), "{err_wrong}");

        let out = stego_extract_rgba(&rgba, 160, 120, "correct horse").unwrap();
        assert_eq!(out.bytes, secret);
    }

    #[test]
    fn stego_auto_upgrades_to_2bpc_and_guards_capacity() {
        let mut rgba = sample_cover(80, 80); // 6400 - 43 = 6357 px => 2383 B at 1bpc, 4767 B at 2bpc
        let mut secret = vec![0u8; 3000];
        let mut s = *blake3::hash(b"rand").as_bytes();
        for chunk in secret.chunks_mut(32) {
            let n = chunk.len();
            chunk.copy_from_slice(&s[..n]);
            s = *blake3::hash(&s).as_bytes();
        }
        let meta = r#"{"name":"dense.bin","password":"","compress":"off","bpc":0,"saltHex":"","nonceHex":"00112233445566778899aabbccddeeff0011223344556677"}"#;
        let info = stego_embed_rgba(&mut rgba, 80, 80, meta, &secret).unwrap();
        assert_eq!(info.bpc, 2);
        let out = stego_extract_rgba(&rgba, 80, 80, "").unwrap();
        assert_eq!(out.bytes, secret);

        // Over capacity rejects cleanly
        let huge = vec![7u8; 6000];
        let err = stego_embed_rgba(&mut rgba, 80, 80, meta, &huge).unwrap_err();
        assert!(err.contains("holds at most"), "{err}");
    }

    #[test]
    fn stego_plain_photo_rejected_cleanly() {
        let rgba = sample_cover(128, 128);
        let err = stego_inspect_rgba(&rgba, 128, 128).unwrap_err();
        assert!(err.contains("No hidden QRDrop"), "{err}");
    }

    #[test]
    fn stego_feistel_prp_is_bijective_for_arbitrary_sizes() {
        let preamble = [0x42u8; STEGO_PREAMBLE_LEN];
        for usable in [120usize, 512, 1023, 4097, 9999] {
            let prp = FeistelPrp::new(&preamble, usable);
            let mut seen = vec![false; usable];
            for k in 0..usable {
                let slot = prp.map(k);
                assert!(slot < usable, "slot {slot} >= {usable}");
                assert!(!seen[slot], "duplicate slot {slot} at k={k} (usable={usable})");
                seen[slot] = true;
            }
            assert!(seen.into_iter().all(|v| v), "missing slot for usable={usable}");
        }
    }

    #[test]
    fn stego_exact_capacity_boundary_fit() {
        let name = "exact.bin";
        for (bpc, encrypted) in [(1u8, false), (1, true), (2, false), (2, true)] {
            let max_bytes = stego_max_file_bytes(96, 64, bpc, name.len(), encrypted).unwrap();
            let secret: Vec<u8> = (0..max_bytes).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
            let pass = if encrypted { "pass123" } else { "" };
            let salt = if encrypted { "0123456789abcdeffedcba9876543210" } else { "" };
            let meta = format!(
                r#"{{"name":"{name}","password":"{pass}","compress":"off","bpc":{bpc},"saltHex":"{salt}","nonceHex":"11223344556677889900aabbccddeeff1122334455667788"}}"#
            );

            let mut rgba = sample_cover(96, 64);
            let info = stego_embed_rgba(&mut rgba, 96, 64, &meta, &secret).unwrap();
            assert_eq!(info.bpc, bpc);
            assert_eq!(info.utilization_pct, 100.0);

            let out = stego_extract_rgba(&rgba, 96, 64, pass).unwrap();
            assert_eq!(out.bytes, secret);

            // 1 byte over capacity MUST be rejected
            let mut over = secret.clone();
            over.push(0xAA);
            let mut rgba2 = sample_cover(96, 64);
            assert!(stego_embed_rgba(&mut rgba2, 96, 64, &meta, &over).is_err());
        }
    }

    #[test]
    fn stego_tamper_and_zero_nonce_rejected() {
        let mut rgba = sample_cover(128, 96);
        let secret = b"Critical audit payload for bit-flip and nonce validation".repeat(20);

        // Zero nonce must be rejected
        let zero_meta = r#"{"name":"z.bin","password":"","compress":"off","bpc":1,"saltHex":"","nonceHex":"000000000000000000000000000000000000000000000000"}"#;
        let z_err = stego_embed_rgba(&mut rgba, 128, 96, zero_meta, &secret).unwrap_err();
        assert!(z_err.contains("non-zero"), "{z_err}");

        // Encrypted tamper detection (flip a pixel LSB in body area)
        let enc_meta = r#"{"name":"enc.bin","password":"pw","compress":"off","bpc":1,"saltHex":"0123456789abcdeffedcba9876543210","nonceHex":"11223344556677889900aabbccddeeff1122334455667788"}"#;
        stego_embed_rgba(&mut rgba, 128, 96, enc_meta, &secret).unwrap();
        let mut corrupted = rgba.clone();
        // Flip every channel LSB in pixel 500 (guaranteed inside body or header)
        for px in 43..4000 {
            corrupted[px * 4] ^= 1;
        }
        assert!(stego_extract_rgba(&corrupted, 128, 96, "pw").is_err());

        // Preamble bit flip must be rejected by preamble_tag
        let mut bad_pre = rgba.clone();
        bad_pre[10 * 4] ^= 1;
        let pre_err = stego_inspect_rgba(&bad_pre, 128, 96).unwrap_err();
        assert!(pre_err.contains("preamble") || pre_err.contains("No hidden") || pre_err.contains("corrupted"), "{pre_err}");
    }

    #[test]
    fn stego_qst2_multipart_encrypted_roundtrip() {
        let full_file: Vec<u8> = (0..12_000u32).map(|i| ((i * 31 + 7) ^ (i >> 4)) as u8).collect();
        let file_hash = *blake3::hash(&full_file).as_bytes();
        let file_hash_hex = hex32(&file_hash);
        let salt: [u8; 16] = [0x12; 16];
        let salt_hex = hex32(&salt);
        let tid_hex = "00112233445566778899aabbccddeeff";
        let key = derive_key_argon2id("multi-pass", &salt, V2_ARGON2_M_KIB, V2_ARGON2_T, V2_ARGON2_P).unwrap();

        let part_cap = stego_part_max_plain_bytes(128, 128, 2, "huge-video.bin".len(), true).unwrap();
        assert!(part_cap > 4000);
        let chunks: Vec<&[u8]> = full_file.chunks(4000).collect();
        assert_eq!(chunks.len(), 3);

        let mut stego_png_rgbas = Vec::new();
        for (idx, chunk) in chunks.iter().enumerate() {
            let mut rgba = sample_cover(128, 128);
            let nonce_hex = format!("aa11223344556677889900aabbccddeeff112233445566{:02x}", idx + 1);
            let meta = format!(
                r#"{{"transferIdHex":"{tid_hex}","partIndex":{idx},"totalParts":3,"name":"huge-video.bin","originalSize":{},"fileBlake3Hex":"{file_hash_hex}","compress":"auto","bpc":2,"encrypted":true,"saltHex":"{salt_hex}","nonceHex":"{nonce_hex}"}}"#,
                full_file.len()
            );
            let info = stego_part_embed_rgba(&mut rgba, 128, 128, &meta, chunk, Some(&*key)).unwrap();
            assert_eq!(info.format, "QST2");
            assert_eq!(info.part_index, idx as u32);
            stego_png_rgbas.push(rgba);
        }

        // Wrong key must reject
        let wrong_key = derive_key_argon2id("wrong", &salt, V2_ARGON2_M_KIB, V2_ARGON2_T, V2_ARGON2_P).unwrap();
        assert!(stego_part_extract_rgba(&stego_png_rgbas[0], 128, 128, Some(&*wrong_key), "").is_err());

        // Inspect + Extract out of order with shared Argon2id key & verify full BLAKE3
        let mut rebuilt = vec![0u8; full_file.len()];
        let mut cursor = 0usize;
        for idx in 0..3 {
            let insp = stego_inspect_rgba(&stego_png_rgbas[idx], 128, 128).unwrap();
            assert_eq!(insp.format, "QST2");
            assert_eq!(insp.total_parts, 3);
            assert_eq!(insp.part_index, idx as u32);
            let part = stego_part_extract_rgba(&stego_png_rgbas[idx], 128, 128, Some(&*key), "").unwrap();
            rebuilt[cursor..cursor + part.bytes.len()].copy_from_slice(&part.bytes);
            cursor += part.bytes.len();
        }
        assert_eq!(rebuilt, full_file);
        assert_eq!(*blake3::hash(&rebuilt).as_bytes(), file_hash);
    }
}
