use crate::{types::NameRecord, QnsError, Result};
use quilibrium_verkle::VectorCommitmentTrie;
use serde::{Deserialize, Serialize};

/// RDF schema for name records
pub const NAME_RECORD_RDF: &str = r#"
@prefix qcl: <https://types.quilibrium.com/qcl/> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix name: <https://types.quilibrium.com/schema-repository/name/> .

name:NameRecord a rdfs:Class ;
    rdfs:comment "Quilibrium name service record" .

name:Name a rdfs:Property ;
    rdfs:range name:NameRecord ;
    rdfs:domain qcl:String ;
    qcl:size 63 ;
    qcl:order 1 .

name:AuthorityKey a rdfs:Property ;
    rdfs:range name:NameRecord ;
    rdfs:domain qcl:ByteArray ;
    qcl:size 57 ;
    qcl:order 2 .

name:Parent a rdfs:Property ;
    rdfs:range name:NameRecord ;
    rdfs:domain qcl:ByteArray ;
    qcl:size 32 ;
    qcl:order 3 .

name:CreatedAt a rdfs:Property ;
    rdfs:range name:NameRecord ;
    rdfs:domain qcl:Uint ;
    qcl:size 64 ;
    qcl:order 4 .

name:UpdatedAt a rdfs:Property ;
    rdfs:range name:NameRecord ;
    rdfs:domain qcl:Uint ;
    qcl:size 64 ;
    qcl:order 5 .
"#;

/// RDF-like field mapping for name records
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldMapping {
    /// Field name (e.g., "Name", "AuthorityKey", "Parent")
    pub field_name: String,
    /// Field path in the trie (order << 2)
    pub field_path: Vec<u8>,
    /// Field value as bytes
    pub value: Vec<u8>,
}

/// Schema for mapping NameRecord to verkle trie
///
/// This follows the RDF schema specification exactly, using field order values
/// to determine trie keys (order << 2) and enforcing field size limits.
pub struct NameRecordSchema {
    trie: VectorCommitmentTrie,
}

impl NameRecordSchema {
    /// Create a new schema
    pub fn new() -> Self {
        Self {
            trie: VectorCommitmentTrie::new(),
        }
    }

    /// Populate trie from a NameRecord following the RDF schema
    pub fn from_record(record: &NameRecord) -> Result<Self> {
        let mut schema = Self::new();

        // Field 1: Name (order=1, size=63, key=1<<2=4)
        let name_bytes = Self::pad_or_truncate(record.header.name.as_bytes(), 63);
        schema.trie.insert(vec![1 << 2], name_bytes)
            .map_err(|e| QnsError::CryptoError(e.to_string()))?;

        // Field 2: AuthorityKey (order=2, size=57, key=2<<2=8)
        let authority_key_bytes = Self::pad_or_truncate(record.header.authority_key.as_bytes(), 57);
        schema.trie.insert(vec![2 << 2], authority_key_bytes)
            .map_err(|e| QnsError::CryptoError(e.to_string()))?;

        // Field 3: Parent (order=3, size=32, key=3<<2=12)
        let parent_bytes = if let Some(ref parent) = record.header.parent {
            Self::pad_or_truncate(parent.as_bytes(), 32)
        } else {
            vec![0u8; 32] // Empty parent
        };
        schema.trie.insert(vec![3 << 2], parent_bytes)
            .map_err(|e| QnsError::CryptoError(e.to_string()))?;

        // Field 4: CreatedAt (order=4, size=64, key=4<<2=16)
        let created_bytes = Self::uint_to_bytes(record.header.created_at, 64);
        schema.trie.insert(vec![4 << 2], created_bytes)
            .map_err(|e| QnsError::CryptoError(e.to_string()))?;

        // Field 5: UpdatedAt (order=5, size=64, key=5<<2=20)
        let updated_bytes = Self::uint_to_bytes(record.header.updated_at, 64);
        schema.trie.insert(vec![5 << 2], updated_bytes)
            .map_err(|e| QnsError::CryptoError(e.to_string()))?;

        Ok(schema)
    }

    /// Pad or truncate bytes to exact size
    fn pad_or_truncate(data: &[u8], size: usize) -> Vec<u8> {
        let mut result = vec![0u8; size];
        let copy_len = data.len().min(size);
        result[..copy_len].copy_from_slice(&data[..copy_len]);
        result
    }

    /// Convert u64 to fixed-size byte array (little-endian)
    fn uint_to_bytes(value: u64, size: usize) -> Vec<u8> {
        let mut result = vec![0u8; size];
        let bytes = value.to_le_bytes();
        let copy_len = bytes.len().min(size);
        result[..copy_len].copy_from_slice(&bytes[..copy_len]);
        result
    }

    /// Get the trie commitment
    pub fn commitment(&mut self) -> Option<Vec<u8>> {
        self.trie.commit()
    }

    /// Get all field mappings
    pub fn get_mappings(&self) -> Vec<FieldMapping> {
        // TODO: Implement trie traversal to collect all mappings
        vec![]
    }

    /// Get the underlying verkle trie
    pub fn trie(&self) -> &VectorCommitmentTrie {
        &self.trie
    }

    /// Get mutable reference to the underlying verkle trie
    pub fn trie_mut(&mut self) -> &mut VectorCommitmentTrie {
        &mut self.trie
    }
}

impl Default for NameRecordSchema {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::NameRecordHeader;

    #[test]
    fn test_schema_from_record() {
        // Initialize BLS library
        quilibrium_verkle::init();

        let record = NameRecord {
            header: NameRecordHeader {
                authority_key: "0x5678".to_string(),
                name: "test".to_string(),
                parent: Some("q".to_string()),
                created_at: 1234567890,
                updated_at: 1234567890,
            },
            address: "".to_string(),
            metadata: None,
        };

        let mut schema = NameRecordSchema::from_record(&record).unwrap();

        // Should be able to get commitment
        let commitment = schema.commitment();
        assert!(commitment.is_some());
        // With multiple fields, we'll have a branch node -> KZG commitment (74 bytes)
        assert_eq!(commitment.unwrap().len(), 74);
    }

    #[test]
    fn test_deterministic_commitment() {
        quilibrium_verkle::init();

        let record = NameRecord {
            header: NameRecordHeader {
                authority_key: "0x1234".to_string(),
                name: "test".to_string(),
                parent: None,
                created_at: 1000000,
                updated_at: 1000000,
            },
            address: "".to_string(),
            metadata: None,
        };

        let mut schema1 = NameRecordSchema::from_record(&record).unwrap();
        let mut schema2 = NameRecordSchema::from_record(&record).unwrap();

        let commitment1 = schema1.commitment().unwrap();
        let commitment2 = schema2.commitment().unwrap();

        // Same record should produce same commitment
        assert_eq!(commitment1, commitment2);
    }

    #[test]
    fn test_field_sizes_enforced() {
        quilibrium_verkle::init();

        // Test that fields are padded/truncated to exact sizes
        let record = NameRecord {
            header: NameRecordHeader {
                authority_key: "short".to_string(), // Should be padded to 57 bytes
                name: "x".repeat(100), // Should be truncated to 63 bytes
                parent: None,
                created_at: 12345,
                updated_at: 67890,
            },
            address: "".to_string(),
            metadata: None,
        };

        let schema = NameRecordSchema::from_record(&record).unwrap();

        // Verify the trie has all fields inserted
        assert!(schema.trie.get(&[1 << 2]).is_some()); // Name
        assert!(schema.trie.get(&[2 << 2]).is_some()); // AuthorityKey
        assert!(schema.trie.get(&[3 << 2]).is_some()); // Parent
        assert!(schema.trie.get(&[4 << 2]).is_some()); // CreatedAt
        assert!(schema.trie.get(&[5 << 2]).is_some()); // UpdatedAt

        // Verify sizes
        assert_eq!(schema.trie.get(&[1 << 2]).unwrap().len(), 63); // Name
        assert_eq!(schema.trie.get(&[2 << 2]).unwrap().len(), 57); // AuthorityKey
        assert_eq!(schema.trie.get(&[3 << 2]).unwrap().len(), 32); // Parent
        assert_eq!(schema.trie.get(&[4 << 2]).unwrap().len(), 64); // CreatedAt (u64 size)
        assert_eq!(schema.trie.get(&[5 << 2]).unwrap().len(), 64); // UpdatedAt (u64 size)
    }

    #[test]
    fn test_field_order_keys() {
        quilibrium_verkle::init();

        let record = NameRecord {
            header: NameRecordHeader {
                authority_key: "owner".to_string(),
                name: "name".to_string(),
                parent: Some("parent".to_string()),
                created_at: 100,
                updated_at: 200,
            },
            address: "".to_string(),
            metadata: None,
        };

        let schema = NameRecordSchema::from_record(&record).unwrap();

        // Verify keys follow order << 2 pattern
        assert!(schema.trie.get(&[1 << 2]).is_some()); // order 1 -> key 4
        assert!(schema.trie.get(&[2 << 2]).is_some()); // order 2 -> key 8
        assert!(schema.trie.get(&[3 << 2]).is_some()); // order 3 -> key 12
        assert!(schema.trie.get(&[4 << 2]).is_some()); // order 4 -> key 16
        assert!(schema.trie.get(&[5 << 2]).is_some()); // order 5 -> key 20
    }
}
