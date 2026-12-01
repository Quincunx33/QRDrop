use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::time::Instant;

use qrdrop_core::v2::{
    estimate_v2_plan, parse_header_v2, rs_encode_v2_group, rs_reconstruct_v2_group, v2_header_len,
    StreamingV2Decoder, StreamingV2Encoder,
};

fn read_vm_hwm_mib() -> f64 {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:") {
                if let Some(kb) = rest.split_whitespace().next().and_then(|s| s.parse::<f64>().ok()) {
                    return kb / 1024.0;
                }
            }
        }
    }
    0.0
}

fn fill_pattern(buf: &mut [u8], offset: u64, incompressible: bool) {
    if !incompressible {
        for (i, b) in buf.iter_mut().enumerate() {
            let g = offset + i as u64;
            *b = ((g / 64) % 16) as u8 ^ b'A';
        }
        return;
    }
    // Deterministic high-entropy xorshift64* stream (incompressible by zstd)
    let mut x = offset.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xBF58_476D_1CE4_E5B9;
    if x == 0 {
        x = 0x1234_5678_9ABC_DEF0;
    }
    for chunk in buf.chunks_mut(8) {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        let val = x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&val[..n]);
    }
}

fn run_streaming_benchmark(size_mib: usize, incompressible: bool) {
    let total_bytes: u64 = (size_mib as u64) * 1024 * 1024;
    let kind = if incompressible { "random" } else { "compressible" };
    let transfer_id = format!("{size_mib:08x}{:024x}", if incompressible { 1 } else { 2 });
    let meta_json = serde_json::json!({
        "name": format!("bench-{size_mib}m-{kind}.bin"),
        "mode": "multi",
        "ecc": "L",
        "version": 40,
        "versionMax": 40,
        "versionLock": true,
        "compress": "auto",
        "password": "",
        "parityPermille": 100,
        "transferIdHex": transfer_id,
        "saltHex": "",
        "blockSize": 256 * 1024,
        "groupCap": 64,
        "originalSize": total_bytes
    })
    .to_string();

    let plan_est = estimate_v2_plan(&meta_json).expect("plan estimate");

    let tmp_path = std::env::temp_dir().join(format!("qrdrop-bench-{size_mib}-{kind}.bin"));
    let t0 = Instant::now();
    let mut enc = StreamingV2Encoder::new(&meta_json, total_bytes).expect("enc new");
    let mut writer = BufWriter::with_capacity(1024 * 1024, File::create(&tmp_path).expect("tmp create"));
    let mut slice = vec![0u8; 256 * 1024];
    let mut offset = 0u64;
    let mut expected_hasher = blake3::Hasher::new();

    while offset < total_bytes {
        let len = ((total_bytes - offset) as usize).min(slice.len());
        fill_pattern(&mut slice[..len], offset, incompressible);
        expected_hasher.update(&slice[..len]);
        let framed = enc.feed(&slice[..len]).expect("enc feed");
        if !framed.is_empty() {
            writer.write_all(&framed).expect("write framed");
        }
        offset += len as u64;
    }
    let (tail, spec) = enc.finish().expect("enc finish");
    if !tail.is_empty() {
        writer.write_all(&tail).expect("write tail");
    }
    writer.flush().expect("flush");
    drop(writer);
    let expected_blake3 = *expected_hasher.finalize().as_bytes();
    let stage1_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // Stage 2: Group-by-group Reed-Solomon encoding + simulated loss on first 16 groups
    // Stage 3: Group-by-group RS reconstruction + streaming decrypt/decompress/BLAKE3 verify
    let t_rs = Instant::now();
    let mut reader = BufReader::with_capacity(1024 * 1024, File::open(&tmp_path).expect("open tmp"));
    let shard_len = spec.shard_len as usize;
    let hdr_len = v2_header_len(&spec.name);
    let mut cursor = 0u32;
    let mut decoder_initialized = false;
    let mut dec: Option<StreamingV2Decoder> = None;
    let mut rs_ms_accum = 0.0f64;
    let mut dec_ms_accum = 0.0f64;
    let mut recovered_bytes = 0u64;

    for (g_idx, (d, p)) in spec.plan.iter().enumerate() {
        let d = *d as usize;
        let p = *p as usize;
        let max_buf = d * shard_len;
        let mut group_buf = vec![0u8; max_buf];
        let mut read_so_far = 0usize;
        while read_so_far < max_buf {
            let n = reader.read(&mut group_buf[read_so_far..]).expect("read tmp");
            if n == 0 {
                break;
            }
            read_so_far += n;
        }
        let tg0 = Instant::now();
        let shards = rs_encode_v2_group(&spec, d, p, cursor, &group_buf[..read_so_far], false)
            .expect("rs encode group");
        cursor += (d + p) as u32;

        if !decoder_initialized {
            let (hdr, _shard) = parse_header_v2(&shards[0].payload).expect("parse v2 hdr");
            assert_eq!(hdr.name, spec.name);
            dec = Some(StreamingV2Decoder::new(hdr, "").expect("dec new"));
            decoder_initialized = true;
        }

        // Simulate missing shards in parity-capable groups (drop shard 0 when p >= 1)
        let mut slots: Vec<Option<Vec<u8>>> = shards
            .iter()
            .map(|s| Some(s.payload[hdr_len..].to_vec()))
            .collect();
        if p >= 1 && g_idx % 8 == 0 {
            slots[0] = None;
        }
        let data_out = rs_reconstruct_v2_group(d, p, shard_len, slots).expect("rs reconstruct");
        rs_ms_accum += tg0.elapsed().as_secs_f64() * 1000.0;

        let td0 = Instant::now();
        let plain = dec.as_mut().unwrap().feed_stored(&data_out).expect("dec feed");
        recovered_bytes += plain.len() as u64;
        dec_ms_accum += td0.elapsed().as_secs_f64() * 1000.0;
    }

    let td_fin = Instant::now();
    let got_b3 = dec.unwrap().finish().expect("dec finish");
    dec_ms_accum += td_fin.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(recovered_bytes, total_bytes);
    assert_eq!(got_b3, expected_blake3);

    // Measure sample Version 40 ECC L QR matrix rendering speed (20 codes)
    let qr_t0 = Instant::now();
    let _ = reader.seek(SeekFrom::Start(0));
    let mut sample_group = vec![0u8; spec.plan[0].0 as usize * shard_len];
    let _ = reader.read(&mut sample_group).expect("read sample");
    let rendered = rs_encode_v2_group(
        &spec,
        spec.plan[0].0.min(20) as usize,
        0,
        0,
        &sample_group[..(spec.plan[0].0.min(20) as usize * shard_len)],
        true,
    )
    .expect("qr bitmap batch");
    assert!(!rendered.is_empty());
    let qr_20_ms = qr_t0.elapsed().as_secs_f64() * 1000.0;

    let _ = std::fs::remove_file(&tmp_path);
    let total_ms = stage1_ms + t_rs.elapsed().as_secs_f64() * 1000.0;
    let peak_rss_mib = read_vm_hwm_mib();

    println!(
        "BENCH {size_mib}MiB ({kind}): shards={} (est={}) stored={:.2}MiB stage1={:.1}ms rs_rt={:.1}ms dec={:.1}ms qr20_v40={:.1}ms total={:.1}ms peak_rss={:.1}MiB",
        spec.total_shards,
        plan_est["estimatedTotalShards"],
        spec.stored_size as f64 / (1024.0 * 1024.0),
        stage1_ms,
        rs_ms_accum,
        dec_ms_accum,
        qr_20_ms,
        total_ms,
        peak_rss_mib,
    );
}

#[test]
#[ignore = "Heavyweight streaming benchmark across 32, 100, 250, and 500 MiB (run explicitly with --ignored)"]
fn benchmark_v2_streaming_pipeline() {
    for &size in &[32usize, 100, 250, 500] {
        run_streaming_benchmark(size, false);
        run_streaming_benchmark(size, true);
    }
}
