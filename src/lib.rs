pub mod error;
pub mod types;
pub mod derivation;
pub mod record;
pub mod schema;

#[cfg(feature = "non-blocking")]
pub mod non_blocking;

#[cfg(feature = "blocking")]
pub mod blocking;

pub use error::QnsError;
pub use types::{
    BatchResolveRequest, BatchResolveResponse, NameRecord, NameRecordHeader,
    ReverseNameRecord,
};
pub use schema::{NameRecordSchema, FieldMapping};

pub type Result<T> = std::result::Result<T, QnsError>;

pub const MAX_BATCH_SIZE: usize = 100;
