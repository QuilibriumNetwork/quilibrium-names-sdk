use crate::{NameRecord, QnsError, Result};
use borsh::{to_vec, BorshDeserialize, BorshSerialize};

/// Serialize a name record to bytes using Borsh
pub fn serialize_record(record: &NameRecord) -> Result<Vec<u8>> {
    // Convert to a serializable format
    let serializable = SerializableNameRecord::from(record);

    to_vec(&serializable)
        .map_err(|e| QnsError::SerializationError(e.to_string()))
}

/// Deserialize a name record from bytes using Borsh
pub fn deserialize_record(data: &[u8]) -> Result<NameRecord> {
    let serializable = SerializableNameRecord::try_from_slice(data)
        .map_err(|e| QnsError::DeserializationError(e.to_string()))?;

    Ok(serializable.into())
}

/// Serialize a name record to JSON
pub fn serialize_record_json(record: &NameRecord) -> Result<String> {
    serde_json::to_string(record)
        .map_err(|e| QnsError::SerializationError(e.to_string()))
}

/// Deserialize a name record from JSON
pub fn deserialize_record_json(json: &str) -> Result<NameRecord> {
    serde_json::from_str(json)
        .map_err(|e| QnsError::DeserializationError(e.to_string()))
}

/// Internal serializable format for Borsh
#[derive(BorshSerialize, BorshDeserialize)]
struct SerializableNameRecord {
    authority_key: String,
    name: String,
    parent: Option<String>,
    created_at: u64,
    updated_at: u64,
    metadata_json: Option<String>,
}

impl From<&NameRecord> for SerializableNameRecord {
    fn from(record: &NameRecord) -> Self {
        Self {
            authority_key: record.header.authority_key.clone(),
            name: record.header.name.clone(),
            parent: record.header.parent.clone(),
            created_at: record.header.created_at,
            updated_at: record.header.updated_at,
            metadata_json: record.metadata.as_ref().map(|m| m.to_string()),
        }
    }
}

impl From<SerializableNameRecord> for NameRecord {
    fn from(s: SerializableNameRecord) -> Self {
        use crate::types::NameRecordHeader;

        NameRecord {
            header: NameRecordHeader {
                authority_key: s.authority_key,
                name: s.name,
                parent: s.parent,
                created_at: s.created_at,
                updated_at: s.updated_at,
            },
            address: "".to_string(),
            metadata: s.metadata_json.and_then(|j| serde_json::from_str(&j).ok()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_serialize_deserialize_borsh() {
        let record = NameRecord::new(
            "owner123".to_string(),
            "example".to_string(),
            "".to_string(),
            None,
        );

        let serialized = serialize_record(&record).unwrap();
        let deserialized = deserialize_record(&serialized).unwrap();

        assert_eq!(record.header.name, deserialized.header.name);
        assert_eq!(record.header.authority_key, deserialized.header.authority_key);
    }

    #[test]
    fn test_serialize_deserialize_json() {
        let record = NameRecord::new(
            "owner123".to_string(),
            "example".to_string(),
            "".to_string(),
            None,
        );

        let json = serialize_record_json(&record).unwrap();
        let deserialized = deserialize_record_json(&json).unwrap();

        assert_eq!(record.header.name, deserialized.header.name);
    }
}
