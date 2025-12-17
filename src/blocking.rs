use crate::{
    derivation::validate_name,
    NameRecord, QnsError, Result, MAX_BATCH_SIZE,
};
use std::time::Duration;

/// Synchronous client for Quilibrium Name Service
///
/// Note: This uses blocking I/O. For async operations, use the `non_blocking` module.
pub struct QnsClient {
    base_url: String,
    timeout: Duration,
}

impl QnsClient {
    /// Create a new QNS client with default settings
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            timeout: Duration::from_secs(30),
        }
    }

    /// Create a new QNS client with custom timeout
    pub fn with_timeout(base_url: impl Into<String>, timeout: Duration) -> Self {
        Self {
            base_url: base_url.into(),
            timeout,
        }
    }

    /// Resolve a name to its record
    pub fn resolve(&self, name: &str) -> Result<NameRecord> {
        validate_name(name)?;

        let url = format!("{}/resolve/{}", self.base_url, name);

        let response = ureq::get(&url)
            .timeout(self.timeout)
            .call()
            .map_err(|e| match e {
                ureq::Error::Status(404, _) => QnsError::NameNotFound(name.to_string()),
                ureq::Error::Status(code, _) => {
                    QnsError::InvalidResponse(format!("HTTP {}", code))
                }
                ureq::Error::Transport(e) => QnsError::NetworkError(e.to_string()),
            })?;

        let record: NameRecord = response
            .into_json()
            .map_err(|e| QnsError::DeserializationError(e.to_string()))?;

        Ok(record)
    }

    /// Resolve multiple names in a batch request
    pub fn resolve_batch(&self, names: Vec<String>) -> Result<Vec<Option<NameRecord>>> {
        if names.len() > MAX_BATCH_SIZE {
            return Err(QnsError::BatchSizeExceeded {
                max: MAX_BATCH_SIZE,
                actual: names.len(),
            });
        }

        // Validate all names
        for name in &names {
            validate_name(name)?;
        }

        let url = format!("{}/resolve/batch", self.base_url);

        #[derive(serde::Serialize)]
        struct BatchResolveRequest {
            names: Vec<String>,
        }

        #[derive(serde::Deserialize)]
        struct BatchResolveResponse {
            records: Vec<Option<NameRecord>>,
        }

        let request = BatchResolveRequest { names };

        let response = ureq::post(&url)
            .timeout(self.timeout)
            .send_json(&request)
            .map_err(|e| match e {
                ureq::Error::Status(code, _) => {
                    QnsError::InvalidResponse(format!("HTTP {}", code))
                }
                ureq::Error::Transport(e) => QnsError::NetworkError(e.to_string()),
            })?;

        let batch_response: BatchResolveResponse = response
            .into_json()
            .map_err(|e| QnsError::DeserializationError(e.to_string()))?;

        Ok(batch_response.records)
    }

    /// Reverse lookup: find all names owned by a key or a single name by its
    /// address
    pub fn reverse_lookup(&self, key_or_address: &str) -> Result<Vec<String>> {
        let url = format!("{}/reverse/{}", self.base_url, key_or_address);

        match ureq::get(&url).timeout(self.timeout).call() {
            Ok(response) => response
                .into_json()
                .map_err(|e| QnsError::DeserializationError(e.to_string())),
            Err(ureq::Error::Status(404, _)) => Ok(Vec::new()),
            Err(ureq::Error::Status(code, _)) => {
                Err(QnsError::InvalidResponse(format!("HTTP {}", code)))
            }
            Err(ureq::Error::Transport(e)) => Err(QnsError::NetworkError(e.to_string())),
        }
    }

    /// Get all subdomains for a given parent domain
    pub fn get_subdomains(&self, parent: &str) -> Result<Vec<NameRecord>> {
        validate_name(parent)?;

        let url = format!("{}/subdomains/{}", self.base_url, parent);

        match ureq::get(&url).timeout(self.timeout).call() {
            Ok(response) => response
                .into_json()
                .map_err(|e| QnsError::DeserializationError(e.to_string())),
            Err(ureq::Error::Status(404, _)) => Ok(Vec::new()),
            Err(ureq::Error::Status(code, _)) => {
                Err(QnsError::InvalidResponse(format!("HTTP {}", code)))
            }
            Err(ureq::Error::Transport(e)) => Err(QnsError::NetworkError(e.to_string())),
        }
    }

    /// Check if a name is available for registration
    pub fn is_available(&self, name: &str) -> Result<bool> {
        validate_name(name)?;

        match self.resolve(name) {
            Ok(_) => Ok(false), // Name exists, not available
            Err(QnsError::NameNotFound(_)) => Ok(true), // Name not found, available
            Err(e) => Err(e),
        }
    }
}

impl Default for QnsClient {
    fn default() -> Self {
        Self::new("https://names.quilibrium.com")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_client_creation() {
        let client = QnsClient::new("https://test.example.com");
        assert_eq!(client.base_url, "https://test.example.com");
    }

    #[test]
    fn test_batch_size_validation() {
        let client = QnsClient::default();
        let names: Vec<String> = (0..101).map(|i| format!("name{}", i)).collect();

        let result = client.resolve_batch(names);
        assert!(matches!(result, Err(QnsError::BatchSizeExceeded { .. })));
    }
}
