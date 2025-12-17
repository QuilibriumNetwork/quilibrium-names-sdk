use serde::{Deserialize, Serialize};
use borsh::{BorshDeserialize, BorshSerialize};

/// Header information for a name record
#[derive(Debug, Clone, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
pub struct NameRecordHeader {
    /// Authority key (owner's Quilibrium address)
    #[serde(rename = "authorityKey")]
    pub authority_key: String,
    /// Name/domain
    pub name: String,
    /// Parent domain (if subdomain)
    pub parent: Option<String>,
    /// Creation timestamp (Unix timestamp)
    #[serde(rename = "createdAt")]
    pub created_at: u64,
    /// Last update timestamp (Unix timestamp)
    #[serde(rename = "updatedAt")]
    pub updated_at: u64,
}

/// A complete name record with all associated data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NameRecord {
    /// Header with metadata
    pub header: NameRecordHeader,
    /// Derived address
    pub address: String,
    /// Optional additional metadata
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}

/// Batch resolution request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchResolveRequest {
    pub names: Vec<String>,
}

/// Batch resolution response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchResolveResponse {
    pub records: Vec<Option<NameRecord>>,
}

/// Reverse lookup response (address/key to names)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReverseNameRecord {
    pub name: String,
    pub authority_key: String,
    pub address: String,
}

impl NameRecord {
    /// Create a new name record
    pub fn new(
        authority_key: String,
        name: String,
        address: String,
        parent: Option<String>,
    ) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        Self {
            header: NameRecordHeader {
                authority_key,
                name,
                parent,
                created_at: now,
                updated_at: now,
            },
            address,
            metadata: None,
        }
    }

    /// Get the full qualified name (including parent if applicable)
    pub fn full_name(&self) -> String {
        match &self.header.parent {
            Some(parent) => format!("{}.{}", self.header.name, parent),
            None => self.header.name.clone(),
        }
    }
}
