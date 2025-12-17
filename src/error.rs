use thiserror::Error;

#[derive(Error, Debug)]
pub enum QnsError {
    #[error("Invalid name: {0}")]
    InvalidName(String),

    #[error("Name not found: {0}")]
    NameNotFound(String),

    #[error("Invalid record type: {0}")]
    InvalidRecordType(String),

    #[error("Serialization error: {0}")]
    SerializationError(String),

    #[error("Deserialization error: {0}")]
    DeserializationError(String),

    #[error("Invalid address format: {0}")]
    InvalidAddress(String),

    #[error("Network error: {0}")]
    NetworkError(String),

    #[cfg(feature = "non-blocking")]
    #[error("HTTP request error: {0}")]
    ReqwestError(#[from] reqwest::Error),

    #[error("Invalid response: {0}")]
    InvalidResponse(String),

    #[error("Rate limit exceeded")]
    RateLimitExceeded,

    #[error("Batch size exceeded maximum of {max}, got {actual}")]
    BatchSizeExceeded { max: usize, actual: usize },

    #[error("Invalid domain format: {0}")]
    InvalidDomain(String),

    #[error("Cryptographic error: {0}")]
    CryptoError(String),

    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    JsonError(#[from] serde_json::Error),

    #[error("Unknown error: {0}")]
    Unknown(String),
}
