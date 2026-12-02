//! QRDrop Steganography (`QST1`) — Rust/WASM lossless RGB LSB steganography
//! with BLAKE3-XOF payload whitening, coprime affine pixel scattering,
//! Zstandard compression, Argon2id key derivation, and XChaCha20-Poly1305 AEAD.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};

use crate::{
    ct_eq, decode_hex, derive_key_argon2id, hex32, validate_name_cap, FLAG_COMPRESS, FLAG_ENCRYPT,
    V2_ARGON2_M_KIB, V2_ARGON2_P, V2_ARGON2_T,
};

pub const STEGO_MAGIC: &[u8; 4] = b"QST1";
pub const STEGO_ENV_MAGIC: &[u8; 4] = b"ENV1";
pub const STEGO_PREAMBLE_LEN: usize = 16;
pub const STEGO_PREAMBLE_PIXELS: usize = 43; // 43 * 3 = 129 channels (>= 128 bits)
pub const STEGO_ENV_FIXED_LEN: usize = 102;
pub const STEGO_NAME_CAP: usize = 255;
pub const STEGO_MAX_PIXELS: u64 = 100_000_000; // 100 MP cap
pub const STEGO_MAX_PAYLOAD: usize = 64 * 1024 * 1024; // 64 MiB cap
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
pub struct StegoInspectInfo {
    pub found: bool,
    pub name: String,
    pub original_size: u64,
    pub stored_size: u64,
    pub compressed: bool,
    pub encrypted: bool,
    pub bpc: u8,
    pub file_blake3_hex: String,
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

fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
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

fn preamble_tag(prefix12: &[u8]) -> [u8; 4] {
    let mut h = blake3::Hasher::new();
    h.update(b"QST1-PRE");
    h.update(prefix12);
    let d = h.finalize();
    [d.as_bytes()[0], d.as_bytes()[1], d.as_bytes()[2], d.as_bytes()[3]]
}

fn scatter_params(preamble: &[u8; STEGO_PREAMBLE_LEN], usable_channels: usize) -> (u64, u64) {
    let m = usable_channels as u64;
    let mut h = blake3::Hasher::new();
    h.update(b"QST1-STRIDE");
    h.update(preamble);
    let seed = h.finalize();
    let b = seed.as_bytes();
    let offset = u64::from_le_bytes(b[0..8].try_into().unwrap()) % m;
    let mut stride = (u64::from_le_bytes(b[8..16].try_into().unwrap()) % (m - 1)).max(1) | 1;
    while gcd_u64(stride, m) != 1 {
        stride += 1;
        if stride >= m {
            stride = 1;
        }
    }
    (offset, stride)
}

fn xor_whiten_inplace(preamble: &[u8; STEGO_PREAMBLE_LEN], data: &mut [u8]) {
    let mut h = blake3::Hasher::new_derive_key("QST1-WHITEN");
    h.update(preamble);
    let mut reader = h.finalize_xof();
    let mut mask = vec![0u8; data.len()];
    reader.fill(&mut mask);
    for (d, m) in data.iter_mut().zip(mask.iter()) {
        *d ^= *m;
    }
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
    envelope: &[u8],
) {
    let mut whitened = envelope.to_vec();
    xor_whiten_inplace(preamble, &mut whitened);

    let pixels = rgba.len() / 4;
    let base_channel = STEGO_PREAMBLE_PIXELS * 3;
    let usable_channels = (pixels - STEGO_PREAMBLE_PIXELS) * 3;
    let m = usable_channels as u128;
    let (offset, stride) = scatter_params(preamble, usable_channels);
    let offset128 = offset as u128;
    let stride128 = stride as u128;

    let mut k = 0u128;
    if bpc == 1 {
        for &byte in &whitened {
            for shift in (0..8).rev() {
                let sym = (byte >> shift) & 1;
                let slot = ((offset128 + k * stride128) % m) as usize;
                let idx = channel_byte_index(base_channel + slot);
                rgba[idx] = (rgba[idx] & !1) | sym;
                k += 1;
            }
        }
    } else {
        for &byte in &whitened {
            for shift in [6u8, 4, 2, 0] {
                let sym = (byte >> shift) & 0b11;
                let slot = ((offset128 + k * stride128) % m) as usize;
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
    let m = usable_channels as u128;
    let (offset, stride) = scatter_params(preamble, usable_channels);
    let offset128 = offset as u128;
    let stride128 = stride as u128;

    let mut out = vec![0u8; env_len];
    let mut k = 0u128;
    if bpc == 1 {
        for out_byte in &mut out {
            let mut b = 0u8;
            for _ in 0..8 {
                let slot = ((offset128 + k * stride128) % m) as usize;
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
                let slot = ((offset128 + k * stride128) % m) as usize;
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

    let mut preamble = [0u8; STEGO_PREAMBLE_LEN];
    preamble[0..4].copy_from_slice(STEGO_MAGIC);
    preamble[4] = chosen_bpc;
    preamble[5] = flags;
    put_u16(&mut preamble, 6, 0);
    put_u32(&mut preamble, 8, envelope.len() as u32);
    let tag = preamble_tag(&preamble[0..12]);
    preamble[12..16].copy_from_slice(&tag);

    // Enforce Alpha = 255 across the entire image so browser PNG writers never premultiply RGB
    for px in rgba.chunks_exact_mut(4) {
        px[3] = 255;
    }

    write_preamble(rgba, &preamble);
    embed_scattered(rgba, &preamble, chosen_bpc, &envelope);

    let cap = if chosen_bpc == 1 { cap1 } else { cap2 };
    let utilization_pct = ((envelope.len() as f64) / (cap.max(1) as f64)) * 100.0;

    Ok(StegoEmbedInfo {
        name: req.name,
        original_size: secret_file.len() as u64,
        stored_size: stored_size as u64,
        envelope_bytes: envelope.len(),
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

pub fn stego_inspect_rgba(rgba: &[u8], width: u32, height: u32) -> Result<StegoInspectInfo, String> {
    let parsed = read_and_parse_envelope(rgba, width, height)?;
    Ok(StegoInspectInfo {
        found: true,
        name: parsed.name,
        original_size: parsed.original_size,
        stored_size: parsed.stored_size,
        compressed: (parsed.flags & FLAG_COMPRESS) != 0,
        encrypted: (parsed.flags & FLAG_ENCRYPT) != 0,
        bpc: parsed.bpc,
        file_blake3_hex: hex32(&parsed.file_blake3),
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
}
