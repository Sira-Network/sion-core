#![cfg(all(feature = "sqlcipher", not(target_arch = "wasm32")))]

use civic_storage_duress::prelude::*;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

fn temp_db(tag: &str) -> PathBuf {
    let mut nonce = [0_u8; 8];
    getrandom::fill(&mut nonce).expect("rng");
    std::env::temp_dir().join(format!("sion-wave27-{tag}-{}.db", hex::encode(nonce)))
}

fn mk_event(i: usize) -> PendingEvent {
    let ward = if i % 100 == 42 {
        "IN-KA-BLR-W042"
    } else {
        "IN-MH-MUM-W011"
    };
    let word = if i % 100 == 42 {
        "transformer_outage_special"
    } else {
        "streetlight_repair_routine"
    };
    PendingEvent {
        event_id: format!("{i:064x}"),
        kind: 1,
        pubkey: "aa".repeat(32),
        created_at: 1_800_000_000 + i as i64,
        raw_json: format!(
            r#"{{"id":"{i:064x}","kind":1,"tags":[["ward","{ward}"],["t","civic"]],"content":"Ward report #{i}: {word} near bus stop"}}"#
        ),
    }
}

#[test]
fn wave27_sqlcipher_batching_speedup_and_encrypted_fts5_search() {
    let key = [0x57_u8; 32];
    let p_unbatched = temp_db("unbatched");
    let p_batched = temp_db("batched");

    // 1. Measure 500 unbatched individual commits vs 500 coalesced batch commits
    let s1 = SqlCipherVaultStore::open(&p_unbatched, &key).expect("open unbatched");
    let t0 = Instant::now();
    for i in 0..500 {
        let ev = mk_event(i);
        s1.put_event(&ev.event_id, ev.kind, &ev.pubkey, ev.created_at, &ev.raw_json)
            .expect("put unbatched");
    }
    let unbatched_ms = t0.elapsed().as_secs_f64() * 1000.0;
    s1.shred_and_close().expect("shred 1");

    let s2 = SqlCipherVaultStore::open(&p_batched, &key).expect("open batched");
    let mut coalescer = EventWriteCoalescer::default_mobile(s2, 1_800_000_000);
    let t1 = Instant::now();
    for i in 0..500 {
        coalescer.enqueue(mk_event(i), 1_800_000_000).expect("enqueue");
    }
    coalescer.flush(1_800_000_001).expect("flush");
    let batched_ms = t1.elapsed().as_secs_f64() * 1000.0;
    println!("BENCH_SQLCIPHER_500: unbatched={unbatched_ms:.2}ms batched={batched_ms:.2}ms speedup={:.2}x", unbatched_ms / batched_ms.max(0.01));
    assert!(batched_ms < unbatched_ms, "coalesced batch must beat individual fsync commits");

    // 2. Insert up to 2,000 events and measure encrypted FTS5 search latency
    for i in 500..2_000 {
        coalescer.enqueue(mk_event(i), 1_800_000_002).expect("enqueue 2k");
    }
    coalescer.flush(1_800_000_003).expect("flush 2k");

    let t2 = Instant::now();
    let hits = coalescer
        .store()
        .search_events_fts("transformer_outage_special IN-KA-BLR-W042", 50)
        .expect("fts search");
    let search_ms = t2.elapsed().as_secs_f64() * 1000.0;
    println!("BENCH_FTS5_2000: hits={} latency={search_ms:.2}ms", hits.len());
    assert_eq!(hits.len(), 20);
    assert!(search_ms < 50.0, "encrypted FTS5 search took {search_ms:.2}ms");

    // 3. Delete removes from both table and FTS5 index
    assert!(coalescer.store().delete_event(&format!("{:064x}", 42)).expect("del"));
    let hits_after = coalescer
        .store()
        .search_events_fts("transformer_outage_special", 50)
        .expect("fts after del");
    assert_eq!(hits_after.len(), 19);

    // 4. Hostile FTS5 queries fail closed or quote safely without crashing / leaking all rows
    assert!(coalescer.store().search_events_fts("", 10).is_err());
    assert!(coalescer.store().search_events_fts("bad\0query", 10).is_err());
    assert!(coalescer.store().search_events_fts(&"a".repeat(257), 10).is_err());
    assert!(coalescer.store().search_events_fts("* OR 1=1", 10).expect("quoted safe").is_empty());
    assert!(coalescer.store().search_events_fts("\"NEAR/0\"", 10).expect("quoted near").is_empty());

    // 5. Verify zero plaintext FTS tokens leak on disk + wrong key fails closed
    coalescer.store().checkpoint().expect("checkpoint");
    let raw_db = fs::read(&p_batched).expect("read raw");
    assert!(!raw_db.windows(b"transformer_outage_special".len()).any(|w| w == b"transformer_outage_special"));
    assert!(SqlCipherVaultStore::open(&p_batched, &[0x99_u8; 32]).is_err());

    coalescer.discard_and_shred().expect("shred 2");
    assert!(!p_batched.exists());
}
