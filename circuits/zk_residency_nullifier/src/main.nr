// Nostr Civic V2 — Anonymous Ward Residency & Scope Nullifier Circuit (`zk_residency_nullifier_v2`)
//
// Proves that a citizen's offline Electoral Roll leaf `(ward_id_hash, epic_commitment, citizen_trapdoor)`
// is included in the depth-16 `ward_merkle_root` (up to 65,536 registered ward residents) and
// derives a deterministic `scope_nullifier` for `scope_id_hash` (a NIP-88 poll or `kind: 30880` issue)
// without revealing which resident leaf cast the vote or co-sign.

use std::hash::sha256;

global WARD_MERKLE_DEPTH: u32 = 16;

fn hash_pair(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut buf: [u8; 64] = [0; 64];
    for i in 0..32 {
        buf[i] = left[i];
        buf[32 + i] = right[i];
    }
    sha256(buf)
}

fn main(
    // --- Private Witnesses (never leave the citizen's smartphone) ---
    epic_commitment: [u8; 32],
    citizen_trapdoor: [u8; 32],
    merkle_path_bits: [u1; 16],
    merkle_siblings: [[u8; 32]; 16],

    // --- Public Inputs (published on Nostr event) ---
    ward_id_hash: pub [u8; 32],
    scope_id_hash: pub [u8; 32],
    ward_merkle_root: pub [u8; 32],
    scope_nullifier: pub [u8; 32],
) {
    // 1. Compute citizen leaf commitment: H(ward_id_hash || epic_commitment || citizen_trapdoor)
    let mut leaf_preimage: [u8; 96] = [0; 96];
    for i in 0..32 {
        leaf_preimage[i] = ward_id_hash[i];
        leaf_preimage[32 + i] = epic_commitment[i];
        leaf_preimage[64 + i] = citizen_trapdoor[i];
    }
    let mut current = sha256(leaf_preimage);

    // 2. Fold depth-16 Ward Merkle inclusion path
    for lvl in 0..WARD_MERKLE_DEPTH {
        let sib = merkle_siblings[lvl];
        if merkle_path_bits[lvl] == 0 {
            current = hash_pair(current, sib);
        } else {
            current = hash_pair(sib, current);
        }
    }
    assert(current == ward_merkle_root);

    // 3. Derive deterministic 1-Person-1-Vote nullifier for (ward_id_hash, scope_id_hash)
    let mut nullifier_preimage: [u8; 128] = [0; 128];
    for i in 0..32 {
        nullifier_preimage[i] = ward_id_hash[i];
        nullifier_preimage[32 + i] = scope_id_hash[i];
        nullifier_preimage[64 + i] = epic_commitment[i];
        nullifier_preimage[96 + i] = citizen_trapdoor[i];
    }
    let computed_nullifier = sha256(nullifier_preimage);
    assert(computed_nullifier == scope_nullifier);
}

#[test]
fn test_ward_merkle_and_nullifier_constraints() {
    let ward_hash: [u8; 32] = [0x11; 32];
    let scope_hash: [u8; 32] = [0x22; 32];
    let epic_commit: [u8; 32] = [0x33; 32];
    let trapdoor: [u8; 32] = [0x44; 32];

    let mut leaf_pre: [u8; 96] = [0; 96];
    for i in 0..32 {
        leaf_pre[i] = ward_hash[i];
        leaf_pre[32 + i] = epic_commit[i];
        leaf_pre[64 + i] = trapdoor[i];
    }
    let mut cur = sha256(leaf_pre);
    let siblings: [[u8; 32]; 16] = [[0xAA; 32]; 16];
    let bits: [u1; 16] = [0; 16];
    for lvl in 0..16 {
        cur = hash_pair(cur, siblings[lvl]);
    }

    let mut nul_pre: [u8; 128] = [0; 128];
    for i in 0..32 {
        nul_pre[i] = ward_hash[i];
        nul_pre[32 + i] = scope_hash[i];
        nul_pre[64 + i] = epic_commit[i];
        nul_pre[96 + i] = trapdoor[i];
    }
    let expected_nul = sha256(nul_pre);

    main(
        epic_commit,
        trapdoor,
        bits,
        siblings,
        ward_hash,
        scope_hash,
        cur,
        expected_nul,
    );
}
