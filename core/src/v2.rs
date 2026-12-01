//! QRDrop V2 protocol — 32-bit shard indices, 64-bit file sizes,
//! Argon2id KDF, unique per-block XChaCha20-Poly1305 AEAD with metadata AAD,
//! bounded-memory streaming compression/encryption, and group-by-group Reed-Solomon.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};

use argon2::{Algorithm, Argon2, Params, Version as ArgonVersion};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use reed_solomon_erasure::galois_8::ReedSolomon;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::{
    ct_eq, decode_hex, ecc_from_str, ecc_level, ecc_name, encode_qr, hex32, pack_modules,
    parity_for, qr_capacity, validate_name_cap, FLAG_COMPRESS, FLAG_ENCRYPT, FLAG_PARITY,
};

pub const MAGIC_V2: &[u8; 4] = b"QRD2";
pub const PROTO_V2: u8 = 2;
pub const V2_FIXED_HEADER_LEN: usize = 126;
pub const V2_NAME_CAP: usize = 128;
pub const V2_GROUP_CAP_DEFAULT: usize = 64;
pub const V2_DEFAULT_BLOCK_SIZE: usize = 256 * 1024; // 256 KiB bounded chunk size
pub const V2_MIN_BLOCK_SIZE: usize = 4 * 1024;
pub const V2_MAX_BLOCK_SIZE: usize = 2 * 1024 * 1024;
pub const V2_MAX_FILE_SIZE: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB protocol ceiling (tested >= 500 MiB)

pub const V2_KDF_NONE: u8 = 0;
pub const V2_KDF_ARGON2ID: u8 = 1;
pub const V2_ARGON2_M_KIB: u32 = 16 * 1024; // 16 MiB
pub const V2_ARGON2_T: u8 = 3;
pub const V2_ARGON2_P: u8 = 1;

const V2_ARGON2_MIN_M_KIB: u32 = 1024;
const V2_ARGON2_MAX_M_KIB: u32 = 131_072; // 128 MiB DoS cap
const V2_ARGON2_MAX_T: u8 = 16;
const V2_ARGON2_MAX_P: u8 = 4;

const BLOCK_FLAG_COMPRESSED: u8 = 0x01;
const BLOCK_FRAME_HDR_LEN: usize = 9; // flags(1) + plain_len(4) + body_len(4)
const AEAD_TAG_LEN: usize = 16;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V2RequestMeta {
    pub name: String,
    #[serde(default = "default_mode")]
    pub mode: String,
    pub ecc: String,
    #[serde(default)]
    pub version: u8,
    #[serde(default = "default_vmax")]
    pub version_max: u8,
    #[serde(default)]
    pub version_lock: bool,
    #[serde(default = "default_compress")]
    pub compress: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub parity_permille: u32,
    pub transfer_id_hex: String,
    #[serde(default)]
    pub salt_hex: String,
    #[serde(default)]
    pub block_size: u32,
    #[serde(default)]
    pub group_cap: u16,
    #[serde(default)]
    pub original_size: Option<u64>,
}

fn default_mode() -> String {
    "multi".into()
}
fn default_vmax() -> u8 {
    40
}
fn default_compress() -> String {
    "auto".into()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V2ParsedHeader {
    pub flags: u8,
    pub ecc: u8,
    pub qr_version: u8,
    pub transfer_id: [u8; 16],
    pub index: u32,
    pub global_data: u32,
    pub global_total: u32,
    pub shard_len: u16,
    pub group_cap: u16,
    pub parity_permille: u16,
    pub original_size: u64,
    pub stored_size: u64,
    pub block_size: u32,
    pub file_blake3: [u8; 32],
    pub mac: [u8; 8],
    pub salt: [u8; 16],
    pub kdf_id: u8,
    pub kdf_m_kib: u32,
    pub kdf_t: u8,
    pub kdf_p: u8,
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V2TransferSpec {
    pub transfer_id_hex: String,
    pub name: String,
    pub mode: String,
    pub ecc: String,
    pub ecc_idx: u8,
    pub qr_version: u8,
    pub version_max: u8,
    pub version_lock: bool,
    pub shard_len: u16,
    pub header_len: usize,
    pub group_cap: u16,
    pub parity_permille: u16,
    pub original_size: u64,
    pub stored_size: u64,
    pub block_size: u32,
    pub compressed: bool,
    pub encrypted: bool,
    pub data_shards: u32,
    pub total_shards: u32,
    pub file_blake3_hex: String,
    pub salt_hex: String,
    pub kdf_id: u8,
    pub kdf_m_kib: u32,
    pub kdf_t: u8,
    pub kdf_p: u8,
    pub plan: Vec<(u32, u32)>,
    pub warnings: Vec<String>,
}

pub fn v2_header_len(name: &str) -> usize {
    V2_FIXED_HEADER_LEN + name.as_bytes().len()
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

/// Computes the V2 integrity MAC covering BOTH all immutable header bytes (excluding `mac` slot 94..102)
/// and the shard payload bytes.
fn header_and_shard_mac(header_prefix: &[u8], shard: &[u8]) -> [u8; 8] {
    let mut h = blake3::Hasher::new();
    h.update(b"QRD2-SHARD-MAC");
    h.update(&header_prefix[..94]);
    h.update(&header_prefix[102..]);
    h.update(shard);
    let digest = h.finalize();
    let mut m = [0u8; 8];
    m.copy_from_slice(&digest.as_bytes()[..8]);
    m
}

pub fn derive_key_argon2id(
    password: &str,
    salt: &[u8; 16],
    m_kib: u32,
    t_cost: u8,
    p_cost: u8,
) -> Result<Zeroizing<[u8; 32]>, String> {
    if !(V2_ARGON2_MIN_M_KIB..=V2_ARGON2_MAX_M_KIB).contains(&m_kib)
        || !(1..=V2_ARGON2_MAX_T).contains(&t_cost)
        || !(1..=V2_ARGON2_MAX_P).contains(&p_cost)
    {
        return Err("Argon2id parameters out of safe bounds".into());
    }
    let params = Params::new(m_kib, u32::from(t_cost), u32::from(p_cost), Some(32))
        .map_err(|e| format!("invalid Argon2id params: {e}"))?;
    let a2 = Argon2::new(Algorithm::Argon2id, ArgonVersion::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    a2.hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|e| format!("Argon2id key derivation failed: {e}"))?;
    Ok(key)
}

fn block_nonce(transfer_id: &[u8; 16], salt: &[u8; 16], block_index: u64) -> [u8; 24] {
    let mut h = blake3::Hasher::new_derive_key("qrdrop v2 block nonce prefix");
    h.update(transfer_id);
    h.update(salt);
    let digest = h.finalize();
    let mut nonce = [0u8; 24];
    nonce[..16].copy_from_slice(&digest.as_bytes()[..16]);
    nonce[16..24].copy_from_slice(&block_index.to_be_bytes());
    nonce
}

#[allow(clippy::too_many_arguments)]
fn build_block_aad(
    transfer_id: &[u8; 16],
    salt: &[u8; 16],
    kdf_id: u8,
    kdf_m_kib: u32,
    kdf_t: u8,
    kdf_p: u8,
    original_size: u64,
    name_bytes: &[u8],
    block_index: u64,
    block_flags: u8,
    plain_len: u32,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(68 + name_bytes.len());
    aad.extend_from_slice(b"QRD2-BLK");
    aad.extend_from_slice(transfer_id);
    aad.extend_from_slice(salt);
    aad.push(kdf_id);
    aad.extend_from_slice(&kdf_m_kib.to_be_bytes());
    aad.push(kdf_t);
    aad.push(kdf_p);
    aad.extend_from_slice(&original_size.to_be_bytes());
    aad.push(name_bytes.len() as u8);
    aad.extend_from_slice(name_bytes);
    aad.extend_from_slice(&block_index.to_be_bytes());
    aad.push(block_flags);
    aad.extend_from_slice(&plain_len.to_be_bytes());
    aad
}

pub fn write_header_v2(h: &V2ParsedHeader, shard: &[u8]) -> Result<Vec<u8>, String> {
    if shard.len() != h.shard_len as usize {
        return Err("shard length does not match header".into());
    }
    let name_bytes = h.name.as_bytes();
    if name_bytes.is_empty() || name_bytes.len() > V2_NAME_CAP {
        return Err(format!("file name length must be 1..={V2_NAME_CAP} bytes"));
    }
    let hlen = V2_FIXED_HEADER_LEN + name_bytes.len();
    let mut buf = vec![0u8; hlen + shard.len()];
    buf[0..4].copy_from_slice(MAGIC_V2);
    buf[4] = PROTO_V2;
    buf[5] = h.flags;
    buf[6] = h.ecc;
    buf[7] = h.qr_version;
    buf[8..24].copy_from_slice(&h.transfer_id);
    put_u32(&mut buf, 24, h.index);
    put_u32(&mut buf, 28, h.global_data);
    put_u32(&mut buf, 32, h.global_total);
    put_u16(&mut buf, 36, h.shard_len);
    put_u16(&mut buf, 38, h.group_cap);
    put_u16(&mut buf, 40, h.parity_permille);
    put_u64(&mut buf, 42, h.original_size);
    put_u64(&mut buf, 50, h.stored_size);
    put_u32(&mut buf, 58, h.block_size);
    buf[62..94].copy_from_slice(&h.file_blake3);
    // slot 94..102 populated after header fields
    buf[102..118].copy_from_slice(&h.salt);
    buf[118] = h.kdf_id;
    put_u32(&mut buf, 119, h.kdf_m_kib);
    buf[123] = h.kdf_t;
    buf[124] = h.kdf_p;
    buf[125] = name_bytes.len() as u8;
    buf[126..hlen].copy_from_slice(name_bytes);
    let mac = header_and_shard_mac(&buf[..hlen], shard);
    buf[94..102].copy_from_slice(&mac);
    buf[hlen..].copy_from_slice(shard);
    Ok(buf)
}

pub fn parse_header_v2(payload: &[u8]) -> Result<(V2ParsedHeader, Vec<u8>), String> {
    if payload.len() < V2_FIXED_HEADER_LEN + 1 {
        return Err("QR payload is shorter than the QRDrop v2 header".into());
    }
    if &payload[0..4] != MAGIC_V2 {
        return Err("not a QRDrop v2 code".into());
    }
    if payload[4] != PROTO_V2 {
        return Err(format!("unsupported QRDrop v2 minor/proto {}", payload[4]));
    }
    let name_len = payload[125] as usize;
    if name_len == 0 || name_len > V2_NAME_CAP {
        return Err("file name length in v2 header is invalid".into());
    }
    let hlen = V2_FIXED_HEADER_LEN + name_len;
    if payload.len() < hlen {
        return Err("QR payload truncated inside v2 filename".into());
    }
    let shard_len = get_u16(payload, 36) as usize;
    if shard_len == 0 {
        return Err("v2 header declares empty shard".into());
    }
    let expect_len = hlen
        .checked_add(shard_len)
        .ok_or_else(|| "v2 payload length overflow".to_string())?;
    if payload.len() != expect_len {
        return Err("QR payload length does not match declared v2 header + shard".into());
    }
    let name = std::str::from_utf8(&payload[126..hlen])
        .map_err(|_| "file name in v2 header is not UTF-8".to_string())?
        .to_string();
    validate_name_cap(&name, V2_NAME_CAP)?;

    let shard = payload[hlen..].to_vec();
    let mut mac = [0u8; 8];
    mac.copy_from_slice(&payload[94..102]);
    let expected_mac = header_and_shard_mac(&payload[..hlen], &shard);
    if !ct_eq(&mac, &expected_mac) {
        return Err("v2 header or shard integrity check failed".into());
    }

    let ecc = payload[6];
    let qr_version = payload[7];
    if ecc > 3 || !(1..=40).contains(&qr_version) {
        return Err("invalid QR version or ECC in v2 header".into());
    }
    let index = get_u32(payload, 24);
    let global_data = get_u32(payload, 28);
    let global_total = get_u32(payload, 32);
    if global_data == 0 || global_total < global_data || index >= global_total {
        return Err("v2 chunk index or shard count is invalid".into());
    }
    let group_cap = get_u16(payload, 38);
    let parity_permille = get_u16(payload, 40);
    if group_cap == 0 || group_cap > 200 || parity_permille > 500 {
        return Err("v2 Reed-Solomon parameters out of bounds".into());
    }
    let original_size = get_u64(payload, 42);
    let stored_size = get_u64(payload, 50);
    if original_size == 0 || original_size > V2_MAX_FILE_SIZE || stored_size == 0 {
        return Err("v2 file size metadata is invalid".into());
    }
    let max_stored = original_size
        .saturating_mul(2)
        .saturating_add(16 * 1024 * 1024);
    if stored_size > max_stored {
        return Err("v2 stored size exceeds plausible upper bound".into());
    }
    let total_cap_bytes = u64::from(global_data)
        .checked_mul(u64::from(shard_len as u16))
        .ok_or_else(|| "shard byte capacity overflow".to_string())?;
    let prev_cap_bytes = u64::from(global_data - 1)
        .checked_mul(u64::from(shard_len as u16))
        .ok_or_else(|| "shard capacity underflow".to_string())?;
    if stored_size > total_cap_bytes || stored_size <= prev_cap_bytes {
        return Err("v2 declared data shards inconsistent with stored size".into());
    }

    let block_size = get_u32(payload, 58);
    if !(V2_MIN_BLOCK_SIZE as u32..=V2_MAX_BLOCK_SIZE as u32).contains(&block_size) {
        return Err("v2 block size out of safe bounds".into());
    }

    let flags = payload[5];
    let kdf_id = payload[118];
    let kdf_m_kib = get_u32(payload, 119);
    let kdf_t = payload[123];
    let kdf_p = payload[124];
    if flags & FLAG_ENCRYPT != 0 {
        if kdf_id != V2_KDF_ARGON2ID {
            return Err("unsupported v2 KDF algorithm".into());
        }
        if !(V2_ARGON2_MIN_M_KIB..=V2_ARGON2_MAX_M_KIB).contains(&kdf_m_kib)
            || !(1..=V2_ARGON2_MAX_T).contains(&kdf_t)
            || !(1..=V2_ARGON2_MAX_P).contains(&kdf_p)
        {
            return Err("v2 Argon2id parameters out of safe bounds".into());
        }
    } else if kdf_id != V2_KDF_NONE {
        return Err("unencrypted transfer must specify kdf_id=0".into());
    }

    let mut transfer_id = [0u8; 16];
    transfer_id.copy_from_slice(&payload[8..24]);
    let mut file_blake3 = [0u8; 32];
    file_blake3.copy_from_slice(&payload[62..94]);
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&payload[102..118]);

    Ok((
        V2ParsedHeader {
            flags,
            ecc,
            qr_version,
            transfer_id,
            index,
            global_data,
            global_total,
            shard_len: shard_len as u16,
            group_cap,
            parity_permille,
            original_size,
            stored_size,
            block_size,
            file_blake3,
            mac,
            salt,
            kdf_id,
            kdf_m_kib,
            kdf_t,
            kdf_p,
            name,
        },
        shard,
    ))
}

pub fn v2_header_json(h: &V2ParsedHeader) -> Value {
    json!({
        "protoVersion": 2,
        "transferId": hex32(&h.transfer_id),
        "index": h.index,
        "dataShards": h.global_data,
        "totalShards": h.global_total,
        "shardLen": h.shard_len,
        "originalSize": h.original_size,
        "storedSize": h.stored_size,
        "blockSize": h.block_size,
        "compressed": h.flags & FLAG_COMPRESS != 0,
        "encrypted": h.flags & FLAG_ENCRYPT != 0,
        "parity": h.flags & FLAG_PARITY != 0,
        "fileBlake3": hex32(&h.file_blake3),
        "name": h.name,
        "qrVersion": h.qr_version,
        "ecc": ecc_name(h.ecc),
        "groupCap": h.group_cap,
        "parityPermille": h.parity_permille,
        "saltHex": if h.flags & FLAG_ENCRYPT != 0 { hex32(&h.salt) } else { "".to_string() },
        "kdf": if h.kdf_id == V2_KDF_ARGON2ID {
            json!({ "algorithm": "argon2id", "memoryKiB": h.kdf_m_kib, "iterations": h.kdf_t, "parallelism": h.kdf_p })
        } else {
            Value::Null
        }
    })
}

/// Choose optimal QR version + shard payload budget for V2 packaging.
pub fn choose_v2_layout(
    mode: &str,
    ecc_idx: u8,
    ecc_label: &str,
    req_version: u8,
    version_max: u8,
    version_lock: bool,
    header_len: usize,
    stored_size: u64,
    parity_permille: u32,
    group_cap: usize,
) -> Result<(u8, u16, u32, Vec<(u32, u32)>, Vec<String>), String> {
    let mut warnings = Vec::new();
    let max_v = version_max.clamp(1, 40);

    if mode == "single" {
        if stored_size > u64::from(u16::MAX) {
            return Err(format!(
                "file is too large for a single QR ({stored_size} stored bytes). Use QR sequence mode."
            ));
        }
        let need = header_len + stored_size as usize;
        let chosen = if version_lock {
            let v = if req_version == 0 { max_v } else { req_version };
            let cap = qr_capacity(v, ecc_idx);
            if cap < need {
                return Err(format!(
                    "file does not fit in one QR. Need {need} bytes (header {header_len} + stored {stored_size}), version {v} {ecc_label} holds {cap}. Nothing was truncated."
                ));
            }
            v
        } else {
            let mut found = None;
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
                        "file does not fit in one QR. Need {need} bytes (header {header_len} + stored {stored_size}), the largest version {max_v} {ecc_label} holds {cap}. Nothing was truncated."
                    ));
                }
            }
        };
        return Ok((chosen, stored_size as u16, 1, vec![(1, 0)], warnings));
    }

    // Multi-QR mode: if req_version == 0 (Auto), scale up cleanly by file size
    let mut version = if req_version == 0 {
        if stored_size <= 8 * 1024 {
            15.min(max_v)
        } else if stored_size <= 128 * 1024 {
            25.min(max_v)
        } else {
            max_v
        }
    } else {
        req_version.clamp(1, 40)
    };

    if !version_lock {
        let floor = version;
        while version < max_v && qr_capacity(version, ecc_idx) < header_len + 48 {
            version += 1;
        }
        if version != floor && req_version != 0 {
            warnings.push(format!(
                "QR version was raised from {floor} to {version} so each code can hold the v2 header plus data."
            ));
        }
    }

    let cap = qr_capacity(version, ecc_idx);
    if cap <= header_len + 16 {
        return Err(format!(
            "version {version} {ecc_label} holds {cap} bytes, which is not enough for the {header_len}-byte v2 header. Raise the QR version. Nothing was truncated."
        ));
    }
    let budget = cap - header_len;
    let data_count_u64 = stored_size.div_ceil(budget as u64);
    if data_count_u64 == 0 || data_count_u64 > u32::MAX as u64 {
        return Err("shard count exceeds 32-bit v2 limit".into());
    }
    let data_count = data_count_u64 as usize;

    let plan_usize = plan_groups_large(data_count, parity_permille, group_cap)?;
    let mut total_u64: u64 = 0;
    let mut plan = Vec::with_capacity(plan_usize.len());
    for (d, p) in plan_usize {
        total_u64 = total_u64
            .checked_add((d + p) as u64)
            .ok_or_else(|| "total shard count overflow".to_string())?;
        if total_u64 > u32::MAX as u64 {
            return Err("total shard count exceeds 32-bit v2 limit".into());
        }
        plan.push((d as u32, p as u32));
    }

    Ok((version, budget as u16, data_count as u32, plan, warnings))
}

/// Same deterministic GF(256) grouping as `plan_groups`, supporting very large `data_count`
/// without unnecessary reallocation bloat.
pub fn plan_groups_large(
    data_count: usize,
    permille: u32,
    group_cap: usize,
) -> Result<Vec<(usize, usize)>, String> {
    if data_count == 0 {
        return Err("no data shards".into());
    }
    if group_cap == 0 || group_cap > 200 {
        return Err("invalid Reed-Solomon group size".into());
    }
    let est_groups = data_count.div_ceil(group_cap);
    let mut out = Vec::with_capacity(est_groups.min(4096));
    let mut left = data_count;
    while left > 0 {
        let mut n = left.min(group_cap);
        let mut p = parity_for(n, permille);
        while n + p > 255 {
            if n == 1 {
                return Err("Reed-Solomon group does not fit in GF(2^8)".into());
            }
            n -= 1;
            p = parity_for(n, permille);
        }
        out.push((n, p));
        left -= n;
    }
    Ok(out)
}

/// Accurate pre-flight plan & QR count estimator using actual capacity, ECC, V2 header length,
/// compression estimate, and parity settings.
pub fn estimate_v2_plan(meta_json: &str) -> Result<Value, String> {
    let req: V2RequestMeta = serde_json::from_str(meta_json)
        .map_err(|e| format!("invalid estimate options: {e}"))?;
    validate_name_cap(&req.name, V2_NAME_CAP)?;
    let original_size = req.original_size.unwrap_or(0);
    if original_size == 0 || original_size > V2_MAX_FILE_SIZE {
        return Err("file size must be between 1 byte and 4 GiB".into());
    }
    let (_, ecc_idx, ecc_label) = ecc_from_str(&req.ecc)?;
    let mode = match req.mode.as_str() {
        "single" | "multi" => req.mode.as_str(),
        _ => return Err("mode must be single or multi".into()),
    };
    if req.parity_permille > 500 {
        return Err("parity cannot exceed 50%".into());
    }
    let permille = if mode == "single" { 0 } else { req.parity_permille };
    let block_size = if req.block_size == 0 {
        V2_DEFAULT_BLOCK_SIZE
    } else {
        (req.block_size as usize).clamp(V2_MIN_BLOCK_SIZE, V2_MAX_BLOCK_SIZE)
    };
    let group_cap = if mode == "single" {
        1
    } else if req.group_cap == 0 {
        V2_GROUP_CAP_DEFAULT
    } else {
        (req.group_cap as usize).clamp(1, 200)
    };
    let encrypted = !req.password.is_empty();
    let header_len = v2_header_len(&req.name);
    let block_count = original_size.div_ceil(block_size as u64);
    let overhead_per_block = BLOCK_FRAME_HDR_LEN as u64 + if encrypted { AEAD_TAG_LEN as u64 } else { 0 };
    // Uncompressed upper-bound stored size (compression can only reduce it, never increase!)
    let worst_stored_size = original_size
        .checked_add(block_count.saturating_mul(overhead_per_block))
        .ok_or_else(|| "size overflow".to_string())?;

    let (version, shard_len, data_shards, plan, warnings) = choose_v2_layout(
        mode,
        ecc_idx,
        ecc_label,
        req.version,
        req.version_max,
        req.version_lock,
        header_len,
        worst_stored_size,
        permille,
        group_cap,
    )?;
    let total_shards: u64 = plan.iter().map(|(d, p)| u64::from(*d) + u64::from(*p)).sum();
    let cap = qr_capacity(version, ecc_idx);
    let payload_total_bytes = total_shards.saturating_mul((header_len + shard_len as usize) as u64);
    let estimated_storage_bytes = worst_stored_size.saturating_add(payload_total_bytes);

    Ok(json!({
        "protoVersion": 2,
        "originalSize": original_size,
        "worstCaseStoredSize": worst_stored_size,
        "headerLen": header_len,
        "qrVersion": version,
        "ecc": ecc_label,
        "capacity": cap,
        "shardLen": shard_len,
        "groupCap": group_cap,
        "parityPermille": permille,
        "blockSize": block_size,
        "estimatedDataShards": data_shards,
        "estimatedTotalShards": total_shards,
        "estimatedStorageBytes": estimated_storage_bytes,
        "exactUntilCompressed": req.compress == "off",
        "warnings": warnings,
    }))
}

pub struct StreamingV2Encoder {
    name: String,
    mode: String,
    ecc_idx: u8,
    ecc_label: &'static str,
    req_version: u8,
    version_max: u8,
    version_lock: bool,
    compress_mode: String,
    encrypted: bool,
    parity_permille: u16,
    transfer_id: [u8; 16],
    salt: [u8; 16],
    block_size: usize,
    group_cap: u16,
    original_size: u64,
    bytes_in: u64,
    stored_size: u64,
    block_index: u64,
    any_compressed: bool,
    pending: Vec<u8>,
    hasher: blake3::Hasher,
    cipher: Option<XChaCha20Poly1305>,
    finished: bool,
}

impl StreamingV2Encoder {
    pub fn new(meta_json: &str, original_size: u64) -> Result<Self, String> {
        if original_size == 0 || original_size > V2_MAX_FILE_SIZE {
            return Err(format!("file size must be 1..={V2_MAX_FILE_SIZE} bytes"));
        }
        let req: V2RequestMeta = serde_json::from_str(meta_json)
            .map_err(|e| format!("v2 package options invalid JSON: {e}"))?;
        validate_name_cap(&req.name, V2_NAME_CAP)?;
        let (_, ecc_idx, ecc_label) = ecc_from_str(&req.ecc)?;
        let mode = match req.mode.as_str() {
            "single" => "single".to_string(),
            "multi" => "multi".to_string(),
            _ => return Err("mode must be single or multi".into()),
        };
        let compress_mode = match req.compress.as_str() {
            "auto" | "on" | "off" => req.compress.clone(),
            _ => return Err("compress must be auto, on, or off".into()),
        };
        if req.parity_permille > 500 {
            return Err("parity cannot exceed 50%".into());
        }
        let parity_permille = if mode == "single" { 0 } else { req.parity_permille as u16 };
        let transfer = decode_hex(&req.transfer_id_hex, 16)?;
        let mut transfer_id = [0u8; 16];
        transfer_id.copy_from_slice(&transfer);

        let block_size = if req.block_size == 0 {
            V2_DEFAULT_BLOCK_SIZE
        } else {
            (req.block_size as usize).clamp(V2_MIN_BLOCK_SIZE, V2_MAX_BLOCK_SIZE)
        };
        let group_cap = if mode == "single" {
            1
        } else if req.group_cap == 0 {
            V2_GROUP_CAP_DEFAULT as u16
        } else {
            req.group_cap.clamp(1, 200)
        };

        let mut salt = [0u8; 16];
        let encrypted = !req.password.is_empty();
        let cipher = if encrypted {
            let s = decode_hex(&req.salt_hex, 16)
                .map_err(|_| "encryption requires a 16-byte CSPRNG salt".to_string())?;
            salt.copy_from_slice(&s);
            let key = derive_key_argon2id(
                &req.password,
                &salt,
                V2_ARGON2_M_KIB,
                V2_ARGON2_T,
                V2_ARGON2_P,
            )?;
            Some(XChaCha20Poly1305::new((&*key).into()))
        } else {
            None
        };

        Ok(Self {
            name: req.name,
            mode,
            ecc_idx,
            ecc_label,
            req_version: req.version,
            version_max: req.version_max.clamp(1, 40),
            version_lock: req.version_lock,
            compress_mode,
            encrypted,
            parity_permille,
            transfer_id,
            salt,
            block_size,
            group_cap,
            original_size,
            bytes_in: 0,
            stored_size: 0,
            block_index: 0,
            any_compressed: false,
            pending: Vec::with_capacity(block_size.min(262_144)),
            hasher: blake3::Hasher::new(),
            cipher,
            finished: false,
        })
    }

    fn emit_block(&mut self, slice: &[u8]) -> Result<Vec<u8>, String> {
        let mut block_flags = 0u8;
        let mut body = if self.compress_mode != "off" {
            let packed = rusty_zstd::compress(slice, rusty_zstd::DEFAULT_CLEVEL)
                .map_err(|e| format!("zstd block compress failed: {e}"))?;
            if packed.len() < slice.len() {
                block_flags |= BLOCK_FLAG_COMPRESSED;
                self.any_compressed = true;
                packed
            } else {
                slice.to_vec()
            }
        } else {
            slice.to_vec()
        };

        let plain_len = slice.len() as u32;
        if let Some(cipher) = &self.cipher {
            let nonce = block_nonce(&self.transfer_id, &self.salt, self.block_index);
            let aad = build_block_aad(
                &self.transfer_id,
                &self.salt,
                V2_KDF_ARGON2ID,
                V2_ARGON2_M_KIB,
                V2_ARGON2_T,
                V2_ARGON2_P,
                self.original_size,
                self.name.as_bytes(),
                self.block_index,
                block_flags,
                plain_len,
            );
            body = cipher
                .encrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: &body,
                        aad: &aad,
                    },
                )
                .map_err(|_| "block encryption failed".to_string())?;
        }

        let body_len = body.len() as u32;
        let mut frame = Vec::with_capacity(BLOCK_FRAME_HDR_LEN + body.len());
        frame.push(block_flags);
        frame.extend_from_slice(&plain_len.to_le_bytes());
        frame.extend_from_slice(&body_len.to_le_bytes());
        frame.extend_from_slice(&body);

        self.block_index += 1;
        self.stored_size = self
            .stored_size
            .checked_add(frame.len() as u64)
            .ok_or_else(|| "stored stream size overflow".to_string())?;
        Ok(frame)
    }

    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<u8>, String> {
        if self.finished {
            return Err("encoder already finished".into());
        }
        let next_total = self
            .bytes_in
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| "input size overflow".to_string())?;
        if next_total > self.original_size {
            return Err("input bytes exceed declared originalSize".into());
        }
        self.hasher.update(chunk);
        self.bytes_in = next_total;

        let mut out = Vec::new();
        let mut rest = chunk;

        // Complete pending buffer first if non-empty
        if !self.pending.is_empty() {
            let need = self.block_size - self.pending.len();
            let take = rest.len().min(need);
            self.pending.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            if self.pending.len() == self.block_size {
                let buf = std::mem::take(&mut self.pending);
                out.extend_from_slice(&self.emit_block(&buf)?);
            }
        }

        while rest.len() >= self.block_size {
            let (blk, tail) = rest.split_at(self.block_size);
            out.extend_from_slice(&self.emit_block(blk)?);
            rest = tail;
        }

        if !rest.is_empty() {
            self.pending.extend_from_slice(rest);
        }

        Ok(out)
    }

    pub fn finish(&mut self) -> Result<(Vec<u8>, V2TransferSpec), String> {
        if self.finished {
            return Err("encoder already finished".into());
        }
        if self.bytes_in != self.original_size {
            return Err(format!(
                "received {} bytes, expected {}",
                self.bytes_in, self.original_size
            ));
        }
        let mut tail_bytes = Vec::new();
        if !self.pending.is_empty() {
            let buf = std::mem::take(&mut self.pending);
            tail_bytes = self.emit_block(&buf)?;
        }
        self.finished = true;

        let file_blake3 = *self.hasher.finalize().as_bytes();
        let header_len = v2_header_len(&self.name);
        let (version, shard_len, data_shards, plan, mut warnings) = choose_v2_layout(
            &self.mode,
            self.ecc_idx,
            self.ecc_label,
            self.req_version,
            self.version_max,
            self.version_lock,
            header_len,
            self.stored_size,
            u32::from(self.parity_permille),
            usize::from(self.group_cap),
        )?;
        if self.compress_mode == "on" && !self.any_compressed {
            warnings.push("Zstandard did not shrink blocks in this file, so blocks were stored uncompressed.".into());
        }
        let total_shards: u32 = plan.iter().map(|(d, p)| d + p).sum();

        let spec = V2TransferSpec {
            transfer_id_hex: hex32(&self.transfer_id),
            name: self.name.clone(),
            mode: self.mode.clone(),
            ecc: self.ecc_label.to_string(),
            ecc_idx: self.ecc_idx,
            qr_version: version,
            version_max: self.version_max,
            version_lock: self.version_lock,
            shard_len,
            header_len,
            group_cap: self.group_cap,
            parity_permille: self.parity_permille,
            original_size: self.original_size,
            stored_size: self.stored_size,
            block_size: self.block_size as u32,
            compressed: self.any_compressed,
            encrypted: self.encrypted,
            data_shards,
            total_shards,
            file_blake3_hex: hex32(&file_blake3),
            salt_hex: if self.encrypted { hex32(&self.salt) } else { String::new() },
            kdf_id: if self.encrypted { V2_KDF_ARGON2ID } else { V2_KDF_NONE },
            kdf_m_kib: if self.encrypted { V2_ARGON2_M_KIB } else { 0 },
            kdf_t: if self.encrypted { V2_ARGON2_T } else { 0 },
            kdf_p: if self.encrypted { V2_ARGON2_P } else { 0 },
            plan,
            warnings,
        };
        Ok((tail_bytes, spec))
    }
}

pub struct EncodedShard {
    pub index: u32,
    pub flags: u8,
    pub version: u8,
    pub ecc: u8,
    pub width: u16,
    pub payload: Vec<u8>,
    pub bitmap: Vec<u8>,
}

/// Encodes ONLY one Reed-Solomon group (`gdata` data shards + `gparity` parity shards)
/// from `group_data_bytes` (length <= `gdata * shard_len`).
pub fn rs_encode_v2_group(
    spec: &V2TransferSpec,
    gdata: usize,
    gparity: usize,
    start_index: u32,
    group_data_bytes: &[u8],
    render_bitmaps: bool,
) -> Result<Vec<EncodedShard>, String> {
    if gdata == 0 || gdata + gparity > 255 {
        return Err("invalid RS group dimensions".into());
    }
    let shard_len = spec.shard_len as usize;
    let max_data = gdata * shard_len;
    if group_data_bytes.len() > max_data {
        return Err("group data slice exceeds group capacity".into());
    }
    let transfer = decode_hex(&spec.transfer_id_hex, 16)?;
    let mut transfer_id = [0u8; 16];
    transfer_id.copy_from_slice(&transfer);
    let file_b3 = decode_hex(&spec.file_blake3_hex, 32)?;
    let mut file_blake3 = [0u8; 32];
    file_blake3.copy_from_slice(&file_b3);
    let mut salt = [0u8; 16];
    if spec.encrypted {
        let s = decode_hex(&spec.salt_hex, 16)?;
        salt.copy_from_slice(&s);
    }

    let mut shards: Vec<Vec<u8>> = Vec::with_capacity(gdata + gparity);
    let mut cursor = 0usize;
    for _ in 0..gdata {
        let mut s = vec![0u8; shard_len];
        if cursor < group_data_bytes.len() {
            let n = (group_data_bytes.len() - cursor).min(shard_len);
            s[..n].copy_from_slice(&group_data_bytes[cursor..cursor + n]);
            cursor += n;
        }
        shards.push(s);
    }
    for _ in 0..gparity {
        shards.push(vec![0u8; shard_len]);
    }
    if gparity > 0 {
        let rs = ReedSolomon::new(gdata, gparity)
            .map_err(|e| format!("Reed-Solomon setup failed: {e}"))?;
        rs.encode(&mut shards)
            .map_err(|e| format!("Reed-Solomon encode failed: {e}"))?;
    }

    let mut base_flags = 0u8;
    if spec.compressed {
        base_flags |= FLAG_COMPRESS;
    }
    if spec.encrypted {
        base_flags |= FLAG_ENCRYPT;
    }
    let ecc = ecc_level(spec.ecc_idx);

    let mut out = Vec::with_capacity(shards.len());
    for (i, shard) in shards.into_iter().enumerate() {
        let idx = start_index + i as u32;
        let flags = if i >= gdata { base_flags | FLAG_PARITY } else { base_flags };
        let hdr = V2ParsedHeader {
            flags,
            ecc: spec.ecc_idx,
            qr_version: spec.qr_version,
            transfer_id,
            index: idx,
            global_data: spec.data_shards,
            global_total: spec.total_shards,
            shard_len: spec.shard_len,
            group_cap: spec.group_cap,
            parity_permille: spec.parity_permille,
            original_size: spec.original_size,
            stored_size: spec.stored_size,
            block_size: spec.block_size,
            file_blake3,
            mac: [0u8; 8],
            salt,
            kdf_id: spec.kdf_id,
            kdf_m_kib: spec.kdf_m_kib,
            kdf_t: spec.kdf_t,
            kdf_p: spec.kdf_p,
            name: spec.name.clone(),
        };
        let payload = write_header_v2(&hdr, &shard)?;
        let (width, bitmap) = if render_bitmaps {
            let code = encode_qr(&payload, spec.qr_version, ecc)
                .map_err(|e| format!("{e} on chunk {idx}"))?;
            (code.width() as u16, pack_modules(&code))
        } else {
            (0u16, Vec::new())
        };
        out.push(EncodedShard {
            index: idx,
            flags,
            version: spec.qr_version,
            ecc: spec.ecc_idx,
            width,
            payload,
            bitmap,
        });
    }
    Ok(out)
}

/// Renders one or more raw QR payloads (with explicit version/ecc) into packed bitmaps.
pub fn render_qr_batch(items: &[(u8, u8, &[u8])]) -> Result<Vec<(u16, Vec<u8>)>, String> {
    let mut out = Vec::with_capacity(items.len());
    for &(version, ecc_idx, payload) in items {
        let code = encode_qr(payload, version, ecc_level(ecc_idx))?;
        out.push((code.width() as u16, pack_modules(&code)));
    }
    Ok(out)
}

/// Reconstructs missing shards for ONE Reed-Solomon group (`d` data + `p` parity slots),
/// returning ONLY the `d * shard_len` data bytes.
pub fn rs_reconstruct_v2_group(
    gdata: usize,
    gparity: usize,
    shard_len: usize,
    mut slots: Vec<Option<Vec<u8>>>,
) -> Result<Vec<u8>, String> {
    if gdata == 0 || gdata + gparity > 255 || slots.len() != gdata + gparity {
        return Err("invalid group slot count".into());
    }
    let mut have = 0usize;
    for slot in &slots {
        if let Some(s) = slot {
            if s.len() != shard_len {
                return Err("shard size mismatch inside RS group".into());
            }
            have += 1;
        }
    }
    if have < gdata {
        return Err(format!("RS group missing too many shards ({have} < {gdata})"));
    }
    if gparity > 0 && have < gdata + gparity {
        let rs = ReedSolomon::new(gdata, gparity)
            .map_err(|e| format!("Reed-Solomon setup failed: {e}"))?;
        rs.reconstruct(&mut slots)
            .map_err(|_| "Reed-Solomon could not rebuild damaged group".to_string())?;
    }
    let mut out = Vec::with_capacity(gdata * shard_len);
    for item in slots.into_iter().take(gdata) {
        let s = item.ok_or_else(|| "missing data shard after RS reconstruct".to_string())?;
        out.extend_from_slice(&s);
    }
    Ok(out)
}

pub struct StreamingV2Decoder {
    head: V2ParsedHeader,
    stored_consumed: u64,
    decoded_bytes: u64,
    block_index: u64,
    buf: Vec<u8>,
    hasher: blake3::Hasher,
    cipher: Option<XChaCha20Poly1305>,
}

impl StreamingV2Decoder {
    pub fn new(head: V2ParsedHeader, password: &str) -> Result<Self, String> {
        let cipher = if head.flags & FLAG_ENCRYPT != 0 {
            if password.is_empty() {
                return Err("this transfer is encrypted; a passphrase is required".into());
            }
            if head.kdf_id != V2_KDF_ARGON2ID {
                return Err("unsupported v2 KDF algorithm".into());
            }
            let key = derive_key_argon2id(
                password,
                &head.salt,
                head.kdf_m_kib,
                head.kdf_t,
                head.kdf_p,
            )?;
            Some(XChaCha20Poly1305::new((&*key).into()))
        } else {
            None
        };

        Ok(Self {
            head,
            stored_consumed: 0,
            decoded_bytes: 0,
            block_index: 0,
            buf: Vec::new(),
            hasher: blake3::Hasher::new(),
            cipher,
        })
    }

    pub fn feed_stored(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        // Ignore padding bytes beyond head.stored_size in the final shard
        let remaining_stored = self.head.stored_size.saturating_sub(self.stored_consumed);
        if remaining_stored == 0 {
            return Ok(Vec::new());
        }
        let take = (data.len() as u64).min(remaining_stored) as usize;
        self.stored_consumed += take as u64;
        self.buf.extend_from_slice(&data[..take]);

        let mut plain_out = Vec::new();
        let mut cursor = 0usize;

        while self.buf.len() - cursor >= BLOCK_FRAME_HDR_LEN {
            let block_flags = self.buf[cursor];
            let plain_len = u32::from_le_bytes([
                self.buf[cursor + 1],
                self.buf[cursor + 2],
                self.buf[cursor + 3],
                self.buf[cursor + 4],
            ]);
            let body_len = u32::from_le_bytes([
                self.buf[cursor + 5],
                self.buf[cursor + 6],
                self.buf[cursor + 7],
                self.buf[cursor + 8],
            ]);

            if plain_len == 0 || plain_len > self.head.block_size {
                return Err("corrupted block header: plain_len out of bounds".into());
            }
            let max_body = self.head.block_size as usize + 64 + AEAD_TAG_LEN;
            if body_len == 0 || (body_len as usize) > max_body {
                return Err("corrupted block header: body_len out of bounds".into());
            }
            let frame_total = BLOCK_FRAME_HDR_LEN + body_len as usize;
            if self.buf.len() - cursor < frame_total {
                break;
            }

            let body = &self.buf[cursor + BLOCK_FRAME_HDR_LEN..cursor + frame_total];
            let decrypted = if let Some(cipher) = &self.cipher {
                let nonce = block_nonce(&self.head.transfer_id, &self.head.salt, self.block_index);
                let aad = build_block_aad(
                    &self.head.transfer_id,
                    &self.head.salt,
                    self.head.kdf_id,
                    self.head.kdf_m_kib,
                    self.head.kdf_t,
                    self.head.kdf_p,
                    self.head.original_size,
                    self.head.name.as_bytes(),
                    self.block_index,
                    block_flags,
                    plain_len,
                );
                cipher
                    .decrypt(
                        XNonce::from_slice(&nonce),
                        Payload {
                            msg: body,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| "wrong password or damaged/tampered block ciphertext".to_string())?
            } else {
                body.to_vec()
            };

            let block_plain = if block_flags & BLOCK_FLAG_COMPRESSED != 0 {
                let out = rusty_zstd::decompress_with_limit(
                    &decrypted,
                    rusty_zstd::DecompressOptions::default(),
                    plain_len as usize,
                )
                .map_err(|e| format!("zstd block decompress failed: {e}"))?;
                if out.len() != plain_len as usize {
                    return Err("decompressed block length mismatch".into());
                }
                out
            } else {
                if decrypted.len() != plain_len as usize {
                    return Err("uncompressed block length mismatch".into());
                }
                decrypted
            };

            let next_decoded = self
                .decoded_bytes
                .checked_add(block_plain.len() as u64)
                .ok_or_else(|| "decoded size overflow".to_string())?;
            if next_decoded > self.head.original_size {
                return Err("decoded output exceeds header originalSize".into());
            }

            self.hasher.update(&block_plain);
            self.decoded_bytes = next_decoded;
            self.block_index += 1;
            plain_out.extend_from_slice(&block_plain);
            cursor += frame_total;
        }

        if cursor > 0 {
            self.buf.drain(..cursor);
        }
        Ok(plain_out)
    }

    pub fn finish(&self) -> Result<[u8; 32], String> {
        if self.stored_consumed != self.head.stored_size || !self.buf.is_empty() {
            return Err("truncated or trailing block bytes at end of stream".into());
        }
        if self.decoded_bytes != self.head.original_size {
            return Err(format!(
                "length after decode is {}, header says {}",
                self.decoded_bytes, self.head.original_size
            ));
        }
        let digest = *self.hasher.finalize().as_bytes();
        if !ct_eq(&digest, &self.head.file_blake3) {
            return Err("BLAKE3 of the rebuilt file does not match the header".into());
        }
        Ok(digest)
    }
}

/// Handle tables for stateful streaming WASM calls.
static NEXT_HANDLE: AtomicU32 = AtomicU32::new(1);
static ENC_HANDLES: OnceLock<Mutex<HashMap<u32, StreamingV2Encoder>>> = OnceLock::new();
static DEC_HANDLES: OnceLock<Mutex<HashMap<u32, StreamingV2Decoder>>> = OnceLock::new();

fn enc_handles() -> &'static Mutex<HashMap<u32, StreamingV2Encoder>> {
    ENC_HANDLES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn dec_handles() -> &'static Mutex<HashMap<u32, StreamingV2Decoder>> {
    DEC_HANDLES.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn insert_encoder(enc: StreamingV2Encoder) -> u32 {
    let id = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    enc_handles().lock().unwrap().insert(id, enc);
    id
}

pub fn with_encoder<R>(
    id: u32,
    f: impl FnOnce(&mut StreamingV2Encoder) -> Result<R, String>,
) -> Result<R, String> {
    let mut map = enc_handles().lock().unwrap();
    let enc = map.get_mut(&id).ok_or_else(|| "invalid encoder handle".to_string())?;
    f(enc)
}

pub fn remove_encoder(id: u32) {
    enc_handles().lock().unwrap().remove(&id);
}

pub fn insert_decoder(dec: StreamingV2Decoder) -> u32 {
    let id = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    dec_handles().lock().unwrap().insert(id, dec);
    id
}

pub fn with_decoder<R>(
    id: u32,
    f: impl FnOnce(&mut StreamingV2Decoder) -> Result<R, String>,
) -> Result<R, String> {
    let mut map = dec_handles().lock().unwrap();
    let dec = map.get_mut(&id).ok_or_else(|| "invalid decoder handle".to_string())?;
    f(dec)
}

pub fn remove_decoder(id: u32) {
    dec_handles().lock().unwrap().remove(&id);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v2_meta(name: &str, mode: &str, compress: &str, password: &str, parity: u32) -> String {
        json!({
            "name": name,
            "mode": mode,
            "ecc": "L",
            "version": 0,
            "versionMax": 40,
            "versionLock": false,
            "compress": compress,
            "password": password,
            "parityPermille": parity,
            "transferIdHex": "00112233445566778899aabbccddeeff",
            "saltHex": if password.is_empty() { "" } else { "fedcba98765432100123456789abcdef" },
            "blockSize": 65536,
            "groupCap": 32
        })
        .to_string()
    }

    #[test]
    fn v2_streaming_encrypted_roundtrip_with_parity_recovery() {
        let mut input = Vec::with_capacity(220_000);
        for i in 0..220_000u32 {
            input.push(((i.wrapping_mul(29)) ^ (i >> 5)) as u8);
        }
        let meta = v2_meta("stream-test.bin", "multi", "auto", "correct-horse-battery", 200);
        let mut enc = StreamingV2Encoder::new(&meta, input.len() as u64).unwrap();
        let mut stored = Vec::new();
        for chunk in input.chunks(50_000) {
            stored.extend_from_slice(&enc.feed(chunk).unwrap());
        }
        let (tail, spec) = enc.finish().unwrap();
        stored.extend_from_slice(&tail);
        assert_eq!(stored.len() as u64, spec.stored_size);

        // Encode group-by-group without allocating all groups simultaneously
        let mut all_payloads: Vec<Vec<u8>> = Vec::new();
        let mut stored_cursor = 0usize;
        let mut idx = 0u32;
        let shard_len = spec.shard_len as usize;
        for &(gdata, gparity) in &spec.plan {
            let need = (gdata as usize * shard_len).min(stored.len() - stored_cursor);
            let group_slice = &stored[stored_cursor..stored_cursor + need];
            stored_cursor += need;
            let shards = rs_encode_v2_group(&spec, gdata as usize, gparity as usize, idx, group_slice, false).unwrap();
            for s in shards {
                all_payloads.push(s.payload);
            }
            idx += gdata + gparity;
        }
        assert_eq!(all_payloads.len() as u32, spec.total_shards);

        // Drop up to gparity shards in group 0 + shuffle
        all_payloads.remove(0);
        all_payloads.remove(3);

        let mut parsed: Vec<(V2ParsedHeader, Vec<u8>)> = all_payloads
            .iter()
            .map(|p| parse_header_v2(p).unwrap())
            .collect();
        let head = parsed[0].0.clone();

        // Group-by-group streaming decode + reconstruct
        let mut dec = StreamingV2Decoder::new(head.clone(), "correct-horse-battery").unwrap();
        let plan = plan_groups_large(head.global_data as usize, u32::from(head.parity_permille), head.group_cap as usize).unwrap();
        let mut by_idx: HashMap<u32, Vec<u8>> = HashMap::new();
        for (h, s) in parsed.drain(..) {
            by_idx.insert(h.index, s);
        }
        let mut output = Vec::new();
        let mut gstart = 0u32;
        for (d, p) in plan {
            let mut slots = Vec::with_capacity(d + p);
            for i in 0..(d + p) {
                slots.push(by_idx.remove(&(gstart + i as u32)));
            }
            let rec = rs_reconstruct_v2_group(d, p, head.shard_len as usize, slots).unwrap();
            output.extend_from_slice(&dec.feed_stored(&rec).unwrap());
            gstart += (d + p) as u32;
        }
        dec.finish().unwrap();
        assert_eq!(output, input);
    }

    #[test]
    fn v2_wrong_password_and_tampered_header_fail() {
        let input = b"top secret v2 payload bytes for integrity testing!".repeat(100);
        let meta = v2_meta("secret.txt", "multi", "on", "hunter2", 100);
        let mut enc = StreamingV2Encoder::new(&meta, input.len() as u64).unwrap();
        let mut stored = enc.feed(&input).unwrap();
        let (tail, spec) = enc.finish().unwrap();
        stored.extend_from_slice(&tail);

        let shards = rs_encode_v2_group(&spec, spec.plan[0].0 as usize, spec.plan[0].1 as usize, 0, &stored, false).unwrap();
        // Tamper header byte (e.g., original_size byte) -> MAC catches immediately
        let mut bad_hdr = shards[0].payload.clone();
        bad_hdr[45] ^= 0x01;
        assert!(parse_header_v2(&bad_hdr).is_err());

        let (head, _) = parse_header_v2(&shards[0].payload).unwrap();
        let mut dec_wrong = StreamingV2Decoder::new(head, "wrong-password").unwrap();
        let mut rec = Vec::new();
        for s in shards.iter().take(spec.plan[0].0 as usize) {
            let (_, body) = parse_header_v2(&s.payload).unwrap();
            rec.extend_from_slice(&body);
        }
        assert!(dec_wrong.feed_stored(&rec).is_err());
    }

    #[test]
    fn v2_supports_over_65535_shards_and_500mib_plan() {
        let est = estimate_v2_plan(
            &json!({
                "name": "large-archive.bin",
                "mode": "multi",
                "ecc": "L",
                "version": 0,
                "versionMax": 40,
                "compress": "auto",
                "password": "pw",
                "parityPermille": 100,
                "transferIdHex": "00112233445566778899aabbccddeeff",
                "saltHex": "00112233445566778899aabbccddeeff",
                "originalSize": 524_288_000u64, // exact 500 MiB
            })
            .to_string(),
        )
        .unwrap();
        let data_shards = est["estimatedDataShards"].as_u64().unwrap();
        let total_shards = est["estimatedTotalShards"].as_u64().unwrap();
        assert!(data_shards > 65_535, "expected >65535 shards for 500 MiB, got {data_shards}");
        assert!(total_shards > data_shards);
        assert_eq!(est["qrVersion"], 40);
    }

    #[test]
    fn v2_rejects_malformed_bounds_and_path_names() {
        let mut good = vec![0u8; V2_FIXED_HEADER_LEN + 4 + 10];
        let hdr = V2ParsedHeader {
            flags: 0,
            ecc: 0,
            qr_version: 10,
            transfer_id: [1; 16],
            index: 0,
            global_data: 1,
            global_total: 1,
            shard_len: 10,
            group_cap: 1,
            parity_permille: 0,
            original_size: 10,
            stored_size: 10,
            block_size: V2_DEFAULT_BLOCK_SIZE as u32,
            file_blake3: [2; 32],
            mac: [0; 8],
            salt: [0; 16],
            kdf_id: V2_KDF_NONE,
            kdf_m_kib: 0,
            kdf_t: 0,
            kdf_p: 0,
            name: "a.tx".into(),
        };
        good = write_header_v2(&hdr, &[9u8; 10]).unwrap();
        assert!(parse_header_v2(&good).is_ok());

        // Path traversal in filename rejected even if MAC recomputed
        let mut bad_name = hdr.clone();
        bad_name.name = "../etc".into();
        let payload = write_header_v2(&bad_name, &[9u8; 10]).unwrap();
        assert!(parse_header_v2(&payload).is_err());

        // Inflated global_data rejected
        let mut bad_shards = hdr;
        bad_shards.global_data = 99999;
        bad_shards.global_total = 99999;
        let payload2 = write_header_v2(&bad_shards, &[9u8; 10]).unwrap();
        assert!(parse_header_v2(&payload2).is_err());
    }
}
