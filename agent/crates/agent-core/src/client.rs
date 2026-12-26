use std::time::Duration;

use reqwest::header::{CONTENT_ENCODING, CONTENT_TYPE};
use thiserror::Error;

use crate::crypto::{CryptoError, build_pinned_rustls_config, compress_zstd};
use crate::protocol::{
    EnrolRequest, EnrolResponse, RotateRequest, RotateResponse, SignedPolicyConfig, SignedReport,
};

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("TLS/crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("server rejected request ({status}): {body}")]
    ServerRejected { status: u16, body: String },
    #[error("agent certificate has been revoked")]
    Revoked,
}

pub struct AuditorClient {
    base_url: String,
    http: reqwest::Client,
}

impl AuditorClient {
    pub fn new_enrolment(base_url: &str, ca_cert_pem: &str) -> Result<Self, ClientError> {
        let tls = build_pinned_rustls_config(ca_cert_pem, None)?;
        let http = reqwest::Client::builder()
            .use_preconfigured_tls((*tls).clone())
            .timeout(Duration::from_secs(30))
            .build()?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            http,
        })
    }

    pub fn new_mtls(
        base_url: &str,
        ca_cert_pem: &str,
        client_cert_pem: &str,
        client_key_pem: &str,
    ) -> Result<Self, ClientError> {
        let tls = build_pinned_rustls_config(ca_cert_pem, Some((client_cert_pem, client_key_pem)))?;
        let http = reqwest::Client::builder()
            .use_preconfigured_tls((*tls).clone())
            .timeout(Duration::from_secs(30))
            .build()?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            http,
        })
    }

    pub async fn enrol(&self, req: &EnrolRequest) -> Result<EnrolResponse, ClientError> {
        let resp = self
            .http
            .post(format!("{}/api/v1/agents/enrol", self.base_url))
            .json(req)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(ClientError::ServerRejected {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(resp.json().await?)
    }

    pub async fn rotate(&self, req: &RotateRequest) -> Result<RotateResponse, ClientError> {
        let resp = self
            .http
            .post(format!("{}/api/v1/agents/rotate", self.base_url))
            .json(req)
            .send()
            .await?;
        if resp.status().as_u16() == 401 || resp.status().as_u16() == 403 {
            return Err(ClientError::Revoked);
        }
        if !resp.status().is_success() {
            return Err(ClientError::ServerRejected {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(resp.json().await?)
    }

    pub async fn submit_report(&self, report: &SignedReport) -> Result<(), ClientError> {
        let json_bytes = serde_json::to_vec(report).map_err(CryptoError::from)?;
        let compressed = compress_zstd(&json_bytes)?;
        self.submit_compressed_report(&compressed).await
    }

    pub async fn submit_compressed_report(&self, zstd_bytes: &[u8]) -> Result<(), ClientError> {
        let resp = self
            .http
            .post(format!("{}/api/v1/agents/ingest", self.base_url))
            .header(CONTENT_TYPE, "application/json")
            .header(CONTENT_ENCODING, "zstd")
            .body(zstd_bytes.to_vec())
            .send()
            .await?;
        if resp.status().as_u16() == 401 || resp.status().as_u16() == 403 {
            return Err(ClientError::Revoked);
        }
        if !resp.status().is_success() {
            return Err(ClientError::ServerRejected {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(())
    }

    pub async fn poll_config(&self) -> Result<SignedPolicyConfig, ClientError> {
        let resp = self
            .http
            .get(format!("{}/api/v1/agents/config", self.base_url))
            .send()
            .await?;
        if resp.status().as_u16() == 401 || resp.status().as_u16() == 403 {
            return Err(ClientError::Revoked);
        }
        if !resp.status().is_success() {
            return Err(ClientError::ServerRejected {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(resp.json().await?)
    }
}
