use std::str::FromStr;

use blake2::{
    digest::{
        core_api::{Buffer, UpdateCore, VariableOutputCore},
        Output,
    },
    Blake2bVarCore,
};
use num_bigint::BigInt;

use super::super::Hasher;
use crate::hasher::{byte_size, HasherError, HashingFunction};

/// Standard Blake2b hasher with configurable output length and personalization
#[derive(Debug, Clone)]
pub struct Blake2bHasher {
    /// Salt bytes for blake2b (up to 16 bytes)
    salt: [u8; 16],
    /// Personalization bytes for blake2b (up to 16 bytes)
    perso: [u8; 16],
    /// Output size in bytes (1-64, default 64 for Blake2b-512)
    output_size: usize,
}

/// Manual Blake2b implementation with personalization support
struct Blake2bWithParams {
    core: Blake2bVarCore,
    buffer: Buffer<Blake2bVarCore>,
    output_size: usize,
}

impl Blake2bWithParams {
    fn new(salt: &[u8; 16], perso: &[u8; 16], output_size: usize) -> Self {
        let core = Blake2bVarCore::new_with_params(salt, perso, 0, output_size);
        Self {
            core,
            buffer: Default::default(),
            output_size,
        }
    }

    fn update(&mut self, data: &[u8]) {
        let Self { core, buffer, .. } = self;
        buffer.digest_blocks(data, |blocks| {
            for block in blocks {
                core.update_blocks(std::slice::from_ref(block));
            }
        });
    }

    fn finalize(mut self) -> Vec<u8> {
        let Self {
            core,
            buffer,
            output_size,
        } = &mut self;
        let mut full_output: Output<Blake2bVarCore> = Default::default();
        core.finalize_variable_core(buffer, &mut full_output);
        full_output[..*output_size].to_vec()
    }
}

impl Hasher for Blake2bHasher {
    fn get_name(&self) -> HashingFunction {
        HashingFunction::Blake2b
    }

    /// Hashes a data which is a vector of strings
    ///
    /// NOTE: data have no limit in length of elements
    fn hash(&self, data: Vec<String>) -> Result<String, HasherError> {
        let mut hasher = Blake2bWithParams::new(&self.salt, &self.perso, self.output_size);

        for element in data {
            let bytes = match element.strip_prefix("0x") {
                Some(no_prefix) => {
                    hex::decode(no_prefix).map_err(|_| HasherError::InvalidElementsLength)?
                }
                None => {
                    // Parse decimal
                    let bigint = BigInt::from_str(&element).unwrap();
                    let hex = format!(
                        "{:0>width$}",
                        bigint.to_str_radix(16),
                        width = self.get_block_size_bits() / 4
                    );
                    hex::decode(hex).unwrap()
                }
            };
            hasher.update(&bytes);
        }

        let output = hasher.finalize();

        let hash = format!("0x{}", hex::encode(&output));
        Ok(hash)
    }

    fn is_element_size_valid(&self, element: &str) -> Result<bool, HasherError> {
        let size = byte_size(element);
        if size <= self.get_block_size_bits() / 8 {
            Ok(true)
        } else {
            Err(HasherError::InvalidElementSize {
                element_size: size,
                block_size_bits: self.get_block_size_bits(),
            })
        }
    }

    fn hash_single(&self, data: &str) -> Result<String, HasherError> {
        self.hash(vec![data.to_string()])
    }

    fn get_genesis(&self) -> Result<String, HasherError> {
        let genesis_str = "Chancellor on the brink of second bailout for banks.";
        let hex_str = format!("0x{}", hex::encode(genesis_str));
        self.hash_single(&hex_str)
    }

    fn get_block_size_bits(&self) -> usize {
        256
    }
}

impl Blake2bHasher {
    /// Create a new Blake2b hasher with full parameter control
    ///
    /// # Arguments
    /// * `salt` - Salt bytes (16 bytes)
    /// * `perso` - Personalization bytes (16 bytes)
    /// * `output_size` - Output size in bytes (1-64)
    ///
    /// # Panics
    /// Panics if `output_size` is 0 or greater than 64
    pub fn new(salt: [u8; 16], perso: [u8; 16], output_size: usize) -> Self {
        assert!(
            output_size > 0 && output_size <= 64,
            "output_size must be 1-64 bytes"
        );
        Self {
            salt,
            perso,
            output_size,
        }
    }

    /// Create a new Blake2b hasher with personalization only
    pub fn with_perso(perso: [u8; 16], output_size: usize) -> Self {
        Self::new([0; 16], perso, output_size)
    }

    /// Create a new Blake2b hasher with salt only
    pub fn with_salt(salt: [u8; 16], output_size: usize) -> Self {
        Self::new(salt, [0; 16], output_size)
    }

    /// Create a new Blake2b hasher with output size only (no salt/perso)
    pub fn with_output_size(output_size: usize) -> Self {
        Self::new([0; 16], [0; 16], output_size)
    }
}

impl Default for Blake2bHasher {
    /// Default Blake2b-512 hasher (64-byte output, no salt, no personalization)
    fn default() -> Self {
        Self::new([0; 16], [0; 16], 64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_blake2b_hasher_empty() {
        let hasher = Blake2bHasher::default();
        let hash = hasher.hash(vec![]).unwrap();
        // Standard Blake2b-512 empty hash
        assert_eq!(
            hash,
            "0x786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
        );
    }

    #[test]
    fn test_blake2b_hasher_zeros() {
        let hasher = Blake2bHasher::default();
        let hash = hasher
            .hash(vec![
                "0x0000000000000000000000000000000000000000000000000000000000000000".into(),
            ])
            .unwrap();
        // Standard Blake2b-512 hash of 32 zero bytes
        assert_eq!(
            hash,
            "0x9ab7a73a97a1a3031406b6c169634a9c06cfb81dec3323bb4de5ce6f4b7ca107de534442a7eaeafbaf366ccfdde1cb97d7c884e4344cd0a23039de71a56d630a"
        );
    }

    #[test]
    fn test_blake2b_hasher_consistency() {
        // Same input should produce same output
        let hasher = Blake2bHasher::default();
        let hash1 = hasher
            .hash(vec![
                "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef".into(),
            ])
            .unwrap();
        let hash2 = hasher
            .hash(vec![
                "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef".into(),
            ])
            .unwrap();
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn test_blake2b_hasher_pair_equals_concat() {
        let hasher = Blake2bHasher::default();
        // Hash of concatenated data
        let hash_long = hasher.hash(vec!["0xc713e33d89122b85e2f646cc518c2e6ef88b06d3b016104faa95f84f878dab66c713e33d89122b85e2f646cc518c2e6ef88b06d3b016104faa95f84f878dab66".into()]).unwrap();
        // Hash of two separate elements (should be same as concat)
        let hash_pair = hasher
            .hash(vec![
                "0xc713e33d89122b85e2f646cc518c2e6ef88b06d3b016104faa95f84f878dab66".into(),
                "0xc713e33d89122b85e2f646cc518c2e6ef88b06d3b016104faa95f84f878dab66".into(),
            ])
            .unwrap();
        assert_eq!(hash_long, hash_pair);
    }

    #[test]
    fn test_blake2b_hasher_multiple_elements() {
        let hasher = Blake2bHasher::default();
        let data1: Vec<String> = vec![
            "0x00000001".into(),
            "0x000000002a22cfee1f2c846adbd12b3e183d4f97683f85dad08a79780a84bd55".into(),
            "0x7dac2c5666815c17a3b36427de37bb9d2e2c5ccec3f8633eb91a4205cb4c10ff".into(),
            "0x496ab951".into(),
            "0x1d00ffff".into(),
            "0x709e3e28".into(),
        ];
        let hash1 = hasher.hash(data1.clone()).unwrap();
        let data2: String = data1
            .iter()
            .map(|e| e.strip_prefix("0x").unwrap_or(e).to_string())
            .reduce(|acc, e| format!("{acc}{e}"))
            .unwrap();
        let data2 = vec![format!("0x{}", data2)];
        let hash2 = hasher.hash(data2).unwrap();
        // Hashing multiple elements should equal hashing concatenated data
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn test_blake2b_8bytes_32() {
        // Input: [1, 2, 3, 4, 5, 6, 7, 8]
        let input = "0x0102030405060708";
        let outlen = 32;
        let perso = [0u8; 16];

        let hasher = Blake2bHasher::with_perso(perso, outlen);
        let hash = hasher.hash(vec![input.into()]).unwrap();

        // Expected from reference test
        let expected: [u8; 32] = [
            234, 45, 75, 194, 31, 83, 25, 252, 92, 151, 178, 38, 110, 80, 35, 185, 67, 150, 205,
            45, 26, 249, 1, 186, 205, 43, 229, 150, 42, 112, 180, 229,
        ];
        assert_eq!(hash, format!("0x{}", hex::encode(expected)));
    }

    #[test]
    fn test_blake2b_different_perso() {
        let hasher1 = Blake2bHasher::default();
        let hasher2 = Blake2bHasher::with_perso([1u8; 16], 64);

        let data = vec!["0x0102030405060708".into()];
        let hash1 = hasher1.hash(data.clone()).unwrap();
        let hash2 = hasher2.hash(data).unwrap();

        // Different personalization should produce different hashes
        assert_ne!(hash1, hash2);
    }

    #[test]
    fn test_blake2b_different_salt() {
        let hasher1 = Blake2bHasher::default();
        let hasher2 = Blake2bHasher::with_salt([1u8; 16], 64);

        let data = vec!["0x0102030405060708".into()];
        let hash1 = hasher1.hash(data.clone()).unwrap();
        let hash2 = hasher2.hash(data).unwrap();

        // Different salt should produce different hashes
        assert_ne!(hash1, hash2);
    }
}
