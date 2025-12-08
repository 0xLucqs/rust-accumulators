//! Zcash FlyClient hasher (ZIP-221)
//!
//! This hasher wraps zcash_history's V1 protocol for use with the MMR.
//! Values are hex-encoded serialized NodeData structures.

use crate::hasher::{Hasher, HasherError, HashingFunction};
use zcash_history::{NodeData, Version, V1};

/// Zcash FlyClient hasher using V1 protocol
#[derive(Debug, Clone)]
pub struct ZcashFlyclientHasher;

impl Hasher for ZcashFlyclientHasher {
    /// Combines two NodeData values using V1::combine
    /// Input: Vec of exactly 2 hex-encoded NodeData strings
    /// Output: hex-encoded combined NodeData
    ///
    /// Special case: If first arg is a decimal number (elements_count from calculate_root_hash),
    /// we ignore it and just return the hash of the second arg (the bagged peaks).
    fn hash(&self, data: Vec<String>) -> Result<String, HasherError> {
        if data.len() != 2 {
            return Err(HasherError::InvalidElementsLength);
        }

        // Special case for calculate_root_hash: first arg is elements_count (decimal)
        // In this case, return the hash of the bagged peaks (second arg)
        if data[0].chars().all(|c| c.is_ascii_digit()) {
            return self.hash_single(&data[1]);
        }

        let left = decode_node_data(&data[0])?;
        let right = decode_node_data(&data[1])?;

        let combined = V1::combine(&left, &right);
        Ok(encode_node_data(&combined))
    }

    fn is_element_size_valid(&self, _element: &str) -> Result<bool, HasherError> {
        // NodeData has variable size depending on the content
        Ok(true)
    }

    /// Hash a single NodeData to produce its commitment hash
    fn hash_single(&self, data: &str) -> Result<String, HasherError> {
        let node = decode_node_data(data)?;
        let hash = V1::hash(&node);
        // Return big-endian hex (standard display format)
        let mut hash_be = hash;
        hash_be.reverse();
        Ok(hex::encode(hash_be))
    }

    fn get_genesis(&self) -> Result<String, HasherError> {
        // FlyClient doesn't have a genesis concept - trees start from first block
        Err(HasherError::InvalidHashingFunction)
    }

    fn get_name(&self) -> HashingFunction {
        HashingFunction::ZcashFlyclient
    }

    fn get_block_size_bits(&self) -> usize {
        // NodeData is ~200 bytes, we don't really have a fixed block size
        1600
    }
}

/// Encode NodeData to hex string (consensus_branch_id prefix + serialized data)
pub fn encode_node_data(node: &NodeData) -> String {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(&node.consensus_branch_id.to_le_bytes());
    node.write(&mut buf).expect("write to vec");
    hex::encode(buf)
}

/// Decode hex string to NodeData
pub fn decode_node_data(hex_str: &str) -> Result<NodeData, HasherError> {
    let bytes = hex::decode(hex_str).map_err(HasherError::HexDecodeError)?;
    if bytes.len() < 4 {
        return Err(HasherError::InvalidElementsLength);
    }
    let branch_id = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    NodeData::read(branch_id, &mut &bytes[4..]).map_err(|_| HasherError::InvalidElementsLength)
}

/// Get the root hash from a NodeData (for verification)
pub fn root_hash(node: &NodeData) -> [u8; 32] {
    V1::hash(node)
}

/// Get the root hash as hex string (big-endian)
pub fn root_hash_hex(node: &NodeData) -> String {
    let mut hash = V1::hash(node);
    hash.reverse();
    hex::encode(hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use primitive_types::U256;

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

    #[test]
    fn test_encode_decode_roundtrip() {
        let node = test_node(42);
        let encoded = encode_node_data(&node);
        let decoded = decode_node_data(&encoded).unwrap();

        assert_eq!(node.consensus_branch_id, decoded.consensus_branch_id);
        assert_eq!(node.subtree_commitment, decoded.subtree_commitment);
        assert_eq!(node.start_height, decoded.start_height);
    }

    #[test]
    fn test_combine() {
        let hasher = ZcashFlyclientHasher;
        let left = test_node(0);
        let right = test_node(1);

        let left_hex = encode_node_data(&left);
        let right_hex = encode_node_data(&right);

        let combined_hex = hasher.hash(vec![left_hex, right_hex]).unwrap();
        let combined = decode_node_data(&combined_hex).unwrap();

        // Combined node should have:
        // - start_height from left, end_height from right
        // - combined work
        assert_eq!(combined.start_height, left.start_height);
        assert_eq!(combined.end_height, right.end_height);
    }

    #[test]
    fn test_hash_single() {
        let hasher = ZcashFlyclientHasher;
        let node = test_node(0);
        let encoded = encode_node_data(&node);

        let hash = hasher.hash_single(&encoded).unwrap();
        assert_eq!(hash.len(), 64); // 32 bytes = 64 hex chars

        // Verify it matches direct computation
        let direct_hash = root_hash_hex(&node);
        assert_eq!(hash, direct_hash);
    }
}
