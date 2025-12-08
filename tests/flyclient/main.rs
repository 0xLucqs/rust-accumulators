//! FlyClient MMR integration tests

use accumulators::{
    hasher::flyclient::{encode_node_data, ZcashFlyclientHasher},
    mmr::MMR,
    store::memory::InMemoryStore,
};
use primitive_types::U256;
use std::sync::Arc;
use zcash_history::NodeData;

fn test_node(i: u32) -> NodeData {
    NodeData {
        consensus_branch_id: 0xf5b9230b, // Heartwood
        subtree_commitment: [(i + 1) as u8; 32],
        start_time: 1000 + i,
        end_time: 1000 + i,
        start_target: 0x1d00ffff,
        end_target: 0x1d00ffff,
        start_sapling_root: [0u8; 32],
        end_sapling_root: [0u8; 32],
        subtree_total_work: U256::from(100),
        start_height: (903_000 + i) as u64,
        end_height: (903_000 + i) as u64,
        sapling_tx: i as u64,
    }
}

#[tokio::test]
async fn test_flyclient_mmr() {
    let store = Arc::new(InMemoryStore::new(Some("flyclient_test")));
    let hasher = Arc::new(ZcashFlyclientHasher);

    let mut mmr = MMR::new(store.clone(), hasher, Some("flyclient".to_string()));

    // Append 10 blocks
    for i in 0..10u32 {
        let node = test_node(i);
        let hex = encode_node_data(&node);
        mmr.append(hex).await.unwrap();
    }

    // Verify counts
    assert_eq!(mmr.leaves_count.get().await.unwrap(), 10);
    assert_eq!(mmr.elements_count.get().await.unwrap(), 18); // MMR size for 10 leaves

    println!("✓ Appended 10 blocks");

    // Get root
    let root = mmr.root_hash.get(accumulators::store::SubKey::None).await.unwrap();
    println!("Root hash: {}", root.unwrap());

    // Generate and verify proofs for all leaves
    // In rust-accumulators, element indices are 1-based
    // Leaf positions in MMR: 1, 2, 4, 5, 8, 9, 11, 12, 16, 17 (for 10 leaves)
    let leaf_indices = [1, 2, 4, 5, 8, 9, 11, 12, 16, 17];
    for (leaf_num, &elem_idx) in leaf_indices.iter().enumerate() {
        let proof = mmr.get_proof(elem_idx, None).await.unwrap();
        let node = test_node(leaf_num as u32);
        let value = encode_node_data(&node);

        let is_valid = mmr.verify_proof(proof.clone(), value, None).await.unwrap();
        assert!(is_valid, "Proof for leaf {leaf_num} (element {elem_idx}) should verify");
    }

    println!("✓ All proofs verified");
}

#[tokio::test]
async fn test_flyclient_root_matches_direct() {
    let store = Arc::new(InMemoryStore::new(Some("flyclient_root_test")));
    let hasher = Arc::new(ZcashFlyclientHasher);

    let mut mmr = MMR::new(store.clone(), hasher.clone(), Some("root_test".to_string()));

    // Build tree with a few blocks
    let node0 = test_node(0);
    let node1 = test_node(1);

    mmr.append(encode_node_data(&node0)).await.unwrap();
    mmr.append(encode_node_data(&node1)).await.unwrap();

    // Get the MMR's root hash (this is the commitment hash, not the NodeData)
    let mmr_root = mmr
        .root_hash
        .get(accumulators::store::SubKey::None)
        .await
        .unwrap()
        .unwrap();

    println!("MMR root (2 blocks): {mmr_root}");

    // Compute expected root directly using V1::combine
    use zcash_history::{Version, V1};
    let combined = V1::combine(&node0, &node1);
    let mut expected_root = V1::hash(&combined);
    expected_root.reverse();
    let expected_hex = hex::encode(expected_root);

    println!("Expected root: {expected_hex}");

    assert_eq!(mmr_root, expected_hex, "Root should match direct computation");
    println!("✓ Root matches direct V1 computation");
}

#[tokio::test]
async fn test_flyclient_proof_structure() {
    let store = Arc::new(InMemoryStore::new(Some("flyclient_proof_test")));
    let hasher = Arc::new(ZcashFlyclientHasher);

    let mut mmr = MMR::new(store.clone(), hasher, Some("proof_test".to_string()));

    // Build tree with 7 blocks (creates interesting structure)
    for i in 0..7u32 {
        let node = test_node(i);
        mmr.append(encode_node_data(&node)).await.unwrap();
    }

    // MMR with 7 leaves: size = 11, peaks at positions 7, 10, 11
    assert_eq!(mmr.elements_count.get().await.unwrap(), 11);

    // Get proof for leaf 3 (element index 4, which is a leaf in MMR)
    // Leaf positions for 7 leaves: 1, 2, 4, 5, 8, 9, 11
    let elem_idx = 4; // 3rd leaf (0-indexed leaf 2)
    let proof = mmr.get_proof(elem_idx, None).await.unwrap();

    println!("Proof for element {elem_idx}:");
    println!("  - Siblings: {}", proof.siblings_hashes.len());
    println!("  - Peaks: {}", proof.peaks_hashes.len());

    // Verify the proof - element 4 is leaf index 2 (0-based)
    let node = test_node(2);
    let is_valid = mmr
        .verify_proof(proof, encode_node_data(&node), None)
        .await
        .unwrap();
    assert!(is_valid, "Proof should verify");

    println!("✓ Proof structure is correct");
}

