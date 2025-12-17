use crate::{QnsError, Result};
use crate::types::NameRecord;
use crate::schema::NameRecordSchema;
use poseidon_rs::{Poseidon, Fr};
use ff_ce::PrimeField;

/// Hash bytes using Poseidon sponge construction (iden3 implementation)
/// This matches the HashBytes function from go-iden3-crypto
fn hash_bytes(msg: &[u8]) -> Result<String> {
    const SPONGE_CHUNK_SIZE: usize = 31;
    const FRAME_SIZE: usize = 16;

    // Initialize frame with zeros
    let mut inputs: Vec<Fr> = vec![Fr::from_str("0").unwrap(); FRAME_SIZE];
    let mut dirty = false;
    let mut hash: Option<Fr> = None;
    let mut k = 0;

    let poseidon = Poseidon::new();

    // Process complete 31-byte chunks
    let num_chunks = msg.len() / SPONGE_CHUNK_SIZE;
    for i in 0..num_chunks {
        dirty = true;
        let chunk = &msg[SPONGE_CHUNK_SIZE * i..SPONGE_CHUNK_SIZE * (i + 1)];

        // Convert chunk to big integer (big-endian)
        let num = num_bigint::BigUint::from_bytes_be(chunk);
        inputs[k] = Fr::from_str(&num.to_string())
            .ok_or_else(|| QnsError::CryptoError("Failed to create field element".to_string()))?;

        if k == FRAME_SIZE - 1 {
            // Frame is full, hash it
            hash = Some(poseidon.hash(inputs.clone())
                .map_err(|e| QnsError::CryptoError(format!("Poseidon hash failed: {}", e)))?);
            dirty = false;

            // Start new frame with hash as first element
            inputs = vec![Fr::from_str("0").unwrap(); FRAME_SIZE];
            inputs[0] = hash.unwrap();
            k = 1;
        } else {
            k += 1;
        }
    }

    // Process remaining bytes (< 31 bytes) with zero padding
    if msg.len() % SPONGE_CHUNK_SIZE != 0 {
        let mut buf = [0u8; SPONGE_CHUNK_SIZE];
        let remaining_start = (msg.len() / SPONGE_CHUNK_SIZE) * SPONGE_CHUNK_SIZE;
        let remaining = &msg[remaining_start..];
        buf[..remaining.len()].copy_from_slice(remaining);

        let num = num_bigint::BigUint::from_bytes_be(&buf);
        inputs[k] = Fr::from_str(&num.to_string())
            .ok_or_else(|| QnsError::CryptoError("Failed to create field element".to_string()))?;
        dirty = true;
    }

    // Hash any remaining dirty frame
    if dirty {
        hash = Some(poseidon.hash(inputs)
            .map_err(|e| QnsError::CryptoError(format!("Poseidon hash failed: {}", e)))?);
    }

    // Convert final hash to hex (big-endian to match iden3)
    let final_hash = hash.ok_or_else(|| QnsError::CryptoError("No hash produced".to_string()))?;
    let hash_repr = final_hash.into_repr();

    // Convert to big-endian bytes (reverse of little-endian representation)
    let mut hash_bytes: Vec<u8> = hash_repr.0.iter()
        .flat_map(|&x| x.to_le_bytes())
        .collect();
    hash_bytes.reverse();

    Ok(format!("0x{}", hex::encode(&hash_bytes[..32])))
}

/// Normalize a domain name to lowercase and trim whitespace
pub fn normalize_name(name: &str) -> String {
    name.trim().to_lowercase()
}

/// Validate a domain name according to Quilibrium naming rules
pub fn validate_name(name: &str) -> Result<()> {
    let name = name.trim();

    if name.is_empty() {
        return Err(QnsError::InvalidName("Name cannot be empty".to_string()));
    }

    if name.len() > 253 {
        return Err(QnsError::InvalidName(
            "Name exceeds maximum length of 253 characters".to_string()
        ));
    }

    // Check for valid characters (alphanumeric, hyphens, dots)
    if !name.chars().all(|c| c.is_alphanumeric() || c == '-' || c == '.' || c == '_') {
        return Err(QnsError::InvalidName(
            "Name contains invalid characters. Only alphanumeric, hyphens, dots, and underscores allowed".to_string()
        ));
    }

    // Check that it doesn't start or end with hyphen or dot
    if name.starts_with('-') || name.ends_with('-') || name.starts_with('.') || name.ends_with('.') {
        return Err(QnsError::InvalidName(
            "Name cannot start or end with hyphen or dot".to_string()
        ));
    }

    // Validate each label (part between dots)
    for label in name.split('.') {
        if label.is_empty() {
            return Err(QnsError::InvalidName(
                "Name cannot have empty labels".to_string()
            ));
        }

        if label.len() > 63 {
            return Err(QnsError::InvalidName(
                "Label exceeds maximum length of 63 characters".to_string()
            ));
        }
    }

    Ok(())
}

/// Parse a full domain name into subdomain and parent parts
pub fn parse_domain(full_name: &str) -> Result<(Option<String>, String)> {
    validate_name(full_name)?;

    let normalized = normalize_name(full_name);
    let parts: Vec<&str> = normalized.split('.').collect();

    match parts.len() {
        1 => Ok((None, parts[0].to_string())),
        _ => {
            let subdomain = parts[0].to_string();
            let parent = parts[1..].join(".");
            Ok((Some(subdomain), parent))
        }
    }
}

/// Derive an address from a Quilibrium public key using Poseidon hash
///
/// # Hashing Implementation
/// Addresses in Quilibrium are generated using Poseidon hash (iden3 implementation).
/// Uses the same sponge construction as name hashing.
///
/// # Arguments
/// * `pubkey` - Hex-encoded public key (with or without 0x prefix)
///
/// # Returns
/// Hex-encoded address string with 0x prefix
pub fn derive_address_from_pubkey(pubkey: &str) -> Result<String> {
    // Remove 0x prefix if present
    let pubkey_clean = pubkey.strip_prefix("0x").unwrap_or(pubkey);

    // Decode hex
    let decoded = hex::decode(pubkey_clean)
        .map_err(|e| QnsError::InvalidAddress(format!("Invalid hex: {}", e)))?;

    // Hash using the same sponge construction
    hash_bytes(&decoded)
}

/// Derive an address from a NameRecord using verkle trie commitment
///
/// This is the full derivation process:
/// 1. Create a NameRecordSchema from the record (maps fields to verkle trie)
/// 2. Compute the verkle trie commitment (currently SHA512, will be KZG)
/// 3. Hash the commitment with Poseidon to get the final address
///
/// # Arguments
/// * `record` - The complete NameRecord with all fields
///
/// # Returns
/// Hex-encoded address string with 0x prefix
pub fn derive_record_address(record: &NameRecord) -> Result<String> {
    // Create schema and populate trie
    let mut schema = NameRecordSchema::from_record(record)?;

    // Get trie commitment
    let commitment = schema.commitment()
        .ok_or_else(|| QnsError::CryptoError("Failed to compute trie commitment".to_string()))?;

    // Hash commitment with Poseidon
    hash_bytes(&commitment)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_name() {
        assert!(validate_name("example").is_ok());
        assert!(validate_name("my-domain").is_ok());
        assert!(validate_name("sub.domain").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name("-invalid").is_err());
        assert!(validate_name("invalid-").is_err());
        assert!(validate_name(".invalid").is_err());
    }

    #[test]
    fn test_normalize_name() {
        assert_eq!(normalize_name("EXAMPLE"), "example");
        assert_eq!(normalize_name("  SpAcEs  "), "spaces");
    }

    #[test]
    fn test_parse_domain() {
        let (sub, parent) = parse_domain("example").unwrap();
        assert_eq!(sub, None);
        assert_eq!(parent, "example");

        let (sub, parent) = parse_domain("sub.example").unwrap();
        assert_eq!(sub, Some("sub".to_string()));
        assert_eq!(parent, "example");

        let (sub, parent) = parse_domain("deep.sub.example").unwrap();
        assert_eq!(sub, Some("deep".to_string()));
        assert_eq!(parent, "sub.example");
    }

    #[test]
    fn test_derive_record_address() {
        use crate::types::NameRecordHeader;

        let record = NameRecord {
            header: NameRecordHeader {
                authority_key: "0x1234".to_string(),
                name: "test".to_string(),
                parent: Some("q".to_string()),
                created_at: 1000000,
                updated_at: 1000000,
            },
            address: "".to_string(),
            metadata: None,
        };

        // Check commitment type
        let mut schema = NameRecordSchema::from_record(&record).unwrap();
        let commitment = schema.commitment().unwrap();
        eprintln!("Verkle commitment length: {} bytes", commitment.len());
        eprintln!("Verkle commitment type: {}", if commitment.len() == 74 { "KZG (branch)" } else { "SHA512 (leaf)" });

        let address = derive_record_address(&record).unwrap();

        // Should produce a valid hex address (Poseidon hash output)
        assert!(address.starts_with("0x"));
        assert_eq!(address.len(), 66); // 0x + 64 hex chars (32 bytes from Poseidon)

        // Same record should produce same address (deterministic)
        let address2 = derive_record_address(&record).unwrap();
        assert_eq!(address, address2);
    }

    #[test]
    fn test_derive_record_address_different_records() {
        use crate::types::NameRecordHeader;

        let record1 = NameRecord {
            header: NameRecordHeader {
                authority_key: "0x1234".to_string(),
                name: "test1".to_string(),
                parent: None,
                created_at: 1000000,
                updated_at: 1000000,
            },
            address: "".to_string(),
            metadata: None,
        };

        let record2 = NameRecord {
            header: NameRecordHeader {
                authority_key: "0x1234".to_string(),
                name: "test2".to_string(), // Different name
                parent: None,
                created_at: 1000000,
                updated_at: 1000000,
            },
            address: "".to_string(),
            metadata: None,
        };

        let address1 = derive_record_address(&record1).unwrap();
        let address2 = derive_record_address(&record2).unwrap();

        // Different records should produce different addresses
        assert_ne!(address1, address2);
    }

    #[test]
    fn test_full_derivation_flow() {
        use crate::types::NameRecordHeader;

        // Test the complete derivation flow:
        // NameRecord → NameRecordSchema → Verkle Trie → KZG Commitment → Poseidon Hash → Address

        eprintln!("\n=== Full Verkle-Based Derivation Flow Test ===\n");

        let record = NameRecord {
            header: NameRecordHeader {
                authority_key: "0x0123456789abcdef0123456789abcdef01234567".to_string(),
                name: "example".to_string(),
                parent: Some("q".to_string()),
                created_at: 1234567890,
                updated_at: 1234567890,
            },
            address: "".to_string(),
            metadata: Some(serde_json::json!({"ttl": 3600, "description": "Test record"})),
        };

        eprintln!("Step 1: Input NameRecord");
        eprintln!("  - Owner: {}", record.header.authority_key);
        eprintln!("  - Name: {}", record.header.name);
        eprintln!("  - Parent: {:?}", record.header.parent);

        // Step 2: Create schema and populate verkle trie
        eprintln!("\nStep 2: Create NameRecordSchema → Verkle Trie");
        let mut schema = NameRecordSchema::from_record(&record).unwrap();
        eprintln!("  - Schema created with 8 fields mapped to trie leaves");

        // Step 3: Compute verkle commitment
        eprintln!("\nStep 3: Compute Verkle Trie Commitment");
        let commitment = schema.commitment().unwrap();
        eprintln!("  - Commitment type: {}", if commitment.len() == 74 { "KZG (branch node)" } else { "SHA512 (leaf)" });
        eprintln!("  - Commitment length: {} bytes", commitment.len());
        eprintln!("  - Commitment (first 32 bytes): {}", hex::encode(&commitment[..32.min(commitment.len())]));

        // Verify it's KZG commitment
        assert_eq!(commitment.len(), 74, "Should use KZG commitment for multi-field record");

        // Step 4: Hash commitment with Poseidon
        eprintln!("\nStep 4: Hash Commitment with Poseidon");
        let address = derive_record_address(&record).unwrap();
        eprintln!("  - Final address: {}", address);

        // Verify properties
        assert!(address.starts_with("0x"));
        assert_eq!(address.len(), 66); // 0x + 64 hex chars

        // Step 5: Verify determinism
        eprintln!("\nStep 5: Verify Determinism");
        let address2 = derive_record_address(&record).unwrap();
        assert_eq!(address, address2);
        eprintln!("  ✓ Same record produces same address");

        // Step 6: Verify field sensitivity
        eprintln!("\nStep 6: Verify Field Sensitivity");
        let mut modified_record = record.clone();
        modified_record.header.name = "different".to_string();
        let modified_address2 = derive_record_address(&modified_record).unwrap();
        assert_ne!(address, modified_address2);
        eprintln!("  ✓ Changing name field changes address");

        eprintln!("\n=== Full Derivation Flow Test Complete ===\n");
    }

    #[test]
    fn test_derivation_field_independence() {
        use crate::types::NameRecordHeader;

        // Test that each field independently affects the final address
        let base_record = NameRecord {
            header: NameRecordHeader {
                authority_key: "0x1234".to_string(),
                name: "test.q".to_string(),
                parent: Some("q".to_string()),
                created_at: 1000000,
                updated_at: 1000000,
            },
            address: "".to_string(),
            metadata: None,
        };

        let base_address = derive_record_address(&base_record).unwrap();

        // Test owner field
        let mut test_record = base_record.clone();
        test_record.header.authority_key = "0x5678".to_string();
        assert_ne!(derive_record_address(&test_record).unwrap(), base_address);

        // Test name field
        let mut test_record = base_record.clone();
        test_record.header.name = "different.q".to_string();
        assert_ne!(derive_record_address(&test_record).unwrap(), base_address);

        // Test parent field
        let mut test_record = base_record.clone();
        test_record.header.parent = None;
        assert_ne!(derive_record_address(&test_record).unwrap(), base_address);

        // Test timestamp fields
        let mut test_record = base_record.clone();
        test_record.header.created_at = 2000000;
        assert_ne!(derive_record_address(&test_record).unwrap(), base_address);
    }

    #[test]
    fn test_known_address_vectors() {
        use crate::types::NameRecordHeader;

        // Test vector 1: Simple record without metadata
        let record1 = NameRecord {
            header: NameRecordHeader {
                authority_key: "0x1234567890abcdef1234567890abcdef12345678".to_string(),
                name: "alice".to_string(),
                parent: Some("q".to_string()),
                created_at: 1700000000,
                updated_at: 1700000000,
            },
            address: "".to_string(),
            metadata: None,
        };

        let address1 = derive_record_address(&record1).unwrap();

        // Test vector 2: Record with metadata
        let record2 = NameRecord {
            header: NameRecordHeader {
                authority_key: "0xfedcba9876543210fedcba9876543210fedcba98".to_string(),
                name: "bob".to_string(),
                parent: Some("q".to_string()),
                created_at: 1700000000,
                updated_at: 1700100000,
            },
            address: "".to_string(),
            metadata: Some(serde_json::json!({"ttl": 86400})),
        };

        let address2 = derive_record_address(&record2).unwrap();

        // Test vector 3: Top-level domain (no parent)
        let record3 = NameRecord {
            header: NameRecordHeader {
                authority_key: "0x1111111111111111111111111111111111111111".to_string(),
                name: "q".to_string(),
                parent: None,
                created_at: 1600000000,
                updated_at: 1600000000,
            },
            address: "".to_string(),
            metadata: None,
        };

        let address3 = derive_record_address(&record3).unwrap();

        eprintln!("\n=== Known Address Vectors ===");
        eprintln!("Record 1 (alice.q): {}", address1);
        eprintln!("Record 2 (bob.q with metadata): {}", address2);
        eprintln!("Record 3 (top-level q): {}", address3);

        // These are the expected addresses for these exact records using the RDF schema
        // If the derivation algorithm changes, these tests will fail (regression detection)
        let expected1 = "0x2c90457e788413ed49e31be7c91e8c902b456c46d172eb2aa20f5a9270193bed";
        let expected2 = "0x18c7901fa8c130a42837cec175f3ea9fe2f7d3871569347afb74f52220a9497e";
        let expected3 = "0x1952bc6e282588f9c0e765922be59c5dfd1076085c7c1d5294ef05cdea7d3a81";

        assert_eq!(address1, expected1, "Record 1 address mismatch - derivation may have changed");
        assert_eq!(address2, expected2, "Record 2 address mismatch - derivation may have changed");
        assert_eq!(address3, expected3, "Record 3 address mismatch - derivation may have changed");

        eprintln!("All vectors match expected values ✓");
    }
}
