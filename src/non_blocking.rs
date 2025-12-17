use crate::{
    derivation::validate_name,
    BatchResolveRequest, BatchResolveResponse, NameRecord, QnsError, Result, MAX_BATCH_SIZE,
};
use reqwest::Client;
use std::time::Duration;

/// Async client for Quilibrium Name Service
pub struct QnsClient {
    client: Client,
    base_url: String,
    timeout: Duration,
}

impl QnsClient {
    /// Create a new QNS client with default settings
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            client: Client::new(),
            base_url: base_url.into(),
            timeout: Duration::from_secs(30),
        }
    }

    /// Create a new QNS client with custom timeout
    pub fn with_timeout(base_url: impl Into<String>, timeout: Duration) -> Self {
        Self {
            client: Client::builder()
                .timeout(timeout)
                .build()
                .unwrap_or_else(|_| Client::new()),
            base_url: base_url.into(),
            timeout,
        }
    }

    /// Resolve a name to its record
    pub async fn resolve(&self, name: &str) -> Result<NameRecord> {
        validate_name(name)?;

        let url = format!("{}/resolve/{}", self.base_url, name);

        let response = self
            .client
            .get(&url)
            .timeout(self.timeout)
            .send()
            .await?;

        if response.status().is_success() {
            let record: NameRecord = response.json().await?;
            Ok(record)
        } else if response.status().as_u16() == 404 {
            Err(QnsError::NameNotFound(name.to_string()))
        } else {
            Err(QnsError::InvalidResponse(format!(
                "HTTP {}: {}",
                response.status(),
                response.text().await.unwrap_or_default()
            )))
        }
    }

    /// Resolve multiple names in a batch request
    pub async fn resolve_batch(&self, names: Vec<String>) -> Result<Vec<Option<NameRecord>>> {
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
        let request = BatchResolveRequest { names };

        let response = self
            .client
            .post(&url)
            .json(&request)
            .timeout(self.timeout)
            .send()
            .await?;

        if response.status().is_success() {
            let batch_response: BatchResolveResponse = response.json().await?;
            Ok(batch_response.records)
        } else {
            Err(QnsError::InvalidResponse(format!(
                "HTTP {}: {}",
                response.status(),
                response.text().await.unwrap_or_default()
            )))
        }
    }

    /// Reverse lookup: find all names owned by a key or a single name by its
    /// address
    pub async fn reverse_lookup(&self, key_or_address: &str) -> Result<Vec<String>> {
        let url = format!("{}/reverse/{}", self.base_url, key_or_address);

        let response = self
            .client
            .get(&url)
            .timeout(self.timeout)
            .send()
            .await?;

        if response.status().is_success() {
            let names: Vec<String> = response.json().await?;
            Ok(names)
        } else if response.status().as_u16() == 404 {
            Ok(Vec::new())
        } else {
            Err(QnsError::InvalidResponse(format!(
                "HTTP {}: {}",
                response.status(),
                response.text().await.unwrap_or_default()
            )))
        }
    }

    /// Get all subdomains for a given parent domain
    pub async fn get_subdomains(&self, parent: &str) -> Result<Vec<NameRecord>> {
        validate_name(parent)?;

        let url = format!("{}/subdomains/{}", self.base_url, parent);

        let response = self
            .client
            .get(&url)
            .timeout(self.timeout)
            .send()
            .await?;

        if response.status().is_success() {
            let subdomains: Vec<NameRecord> = response.json().await?;
            Ok(subdomains)
        } else if response.status().as_u16() == 404 {
            Ok(Vec::new())
        } else {
            Err(QnsError::InvalidResponse(format!(
                "HTTP {}: {}",
                response.status(),
                response.text().await.unwrap_or_default()
            )))
        }
    }

    /// Check if a name is available for registration
    pub async fn is_available(&self, name: &str) -> Result<bool> {
        validate_name(name)?;

        match self.resolve(name).await {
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

    #[tokio::test]
    async fn test_client_creation() {
        let client = QnsClient::new("https://test.example.com");
        assert_eq!(client.base_url, "https://test.example.com");
    }

    #[tokio::test]
    async fn test_batch_size_validation() {
        let client = QnsClient::default();
        let names: Vec<String> = (0..101).map(|i| format!("name{}", i)).collect();

        let result = client.resolve_batch(names).await;
        assert!(matches!(result, Err(QnsError::BatchSizeExceeded { .. })));
    }
}
