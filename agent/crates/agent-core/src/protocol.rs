use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use schemars::{JsonSchema, schema_for};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

pub const REPORT_SCHEMA_VERSION: &str = "1.0";
pub const CONFIG_SCHEMA_VERSION: &str = "1.0";
pub const UPDATE_SCHEMA_VERSION: &str = "1.0";

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported schema version: {0}")]
    UnsupportedSchemaVersion(String),
    #[error("schema validation failed: {0}")]
    SchemaValidation(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Fail,
    NotApplicable,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CheckCategory {
    Host,
    Software,
    Updates,
    DiskEncryption,
    EndpointSecurity,
    IdentityPolicy,
    NetworkServices,
    RemoteAccess,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CollectorResult {
    pub check_id: String,
    pub category: CheckCategory,
    pub status: CheckStatus,
    pub summary: String,
    pub evidence: BTreeMap<String, serde_json::Value>,
    pub requires_elevation: bool,
    pub collected_at: DateTime<Utc>,
}

impl CollectorResult {
    /// Construct an `Unknown` result when a check errors or lacks privileges.
    /// Never returns `Pass` on error.
    pub fn unknown(
        check_id: impl Into<String>,
        category: CheckCategory,
        summary: impl Into<String>,
        error_reason: impl Into<String>,
        requires_elevation: bool,
    ) -> Self {
        let mut evidence = BTreeMap::new();
        evidence.insert(
            "error".to_string(),
            serde_json::Value::String(error_reason.into()),
        );
        Self {
            check_id: check_id.into(),
            category,
            status: CheckStatus::Unknown,
            summary: summary.into(),
            evidence,
            requires_elevation,
            collected_at: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HostInfo {
    pub hostname: String,
    pub os_family: String,
    pub os_name: String,
    pub os_version: String,
    pub patch_level: String,
    pub arch: String,
    pub uptime_secs: u64,
    pub on_battery: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PackageInfo {
    pub name: String,
    pub version: String,
    pub source: String,
    pub arch: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReportPayload {
    pub schema_version: String,
    pub report_id: Uuid,
    pub agent_id: Uuid,
    pub agent_version: String,
    pub sequence: u64,
    pub generated_at: DateTime<Utc>,
    pub host: HostInfo,
    pub inventory: Vec<PackageInfo>,
    pub checks: Vec<CollectorResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SignedReport {
    pub payload: ReportPayload,
    /// Base64-encoded Ed25519 signature over canonical JSON of `payload`.
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyConfigPayload {
    pub schema_version: String,
    pub config_version: u64,
    pub poll_interval_secs: u64,
    pub scan_interval_secs: u64,
    pub enabled_checks: Vec<String>,
    pub pause_on_battery: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SignedPolicyConfig {
    pub payload: PolicyConfigPayload,
    /// Base64-encoded Ed25519 signature over canonical JSON of `payload`.
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UpdateArtifact {
    pub url: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UpdateManifestPayload {
    pub schema_version: String,
    pub version: String,
    pub monotonic_build: u64,
    pub channel: String,
    pub artifacts: BTreeMap<String, UpdateArtifact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SignedUpdateManifest {
    pub payload: UpdateManifestPayload,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolRequest {
    pub token: String,
    pub hostname: String,
    pub os_family: String,
    pub arch: String,
    pub csr_pem: String,
    pub agent_pubkey_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolResponse {
    pub agent_id: Uuid,
    pub client_cert_pem: String,
    pub ca_cert_pem: String,
    pub config_pubkey_b64: String,
    pub initial_config: SignedPolicyConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateRequest {
    pub csr_pem: String,
    pub new_agent_pubkey_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateResponse {
    pub client_cert_pem: String,
}

/// Validate a `ReportPayload` against its generated JSON Schema and version check.
pub fn validate_report_payload(payload: &ReportPayload) -> Result<(), ProtocolError> {
    if payload.schema_version != REPORT_SCHEMA_VERSION {
        return Err(ProtocolError::UnsupportedSchemaVersion(
            payload.schema_version.clone(),
        ));
    }
    let schema = serde_json::to_value(schema_for!(ReportPayload))?;
    let instance = serde_json::to_value(payload)?;
    let validator =
        jsonschema::validator_for(&schema).map_err(|e| ProtocolError::SchemaValidation(e.to_string()))?;
    if let Err(err) = validator.validate(&instance) {
        return Err(ProtocolError::SchemaValidation(err.to_string()));
    }
    Ok(())
}

/// Validate a `PolicyConfigPayload` against its generated JSON Schema and bounds.
pub fn validate_policy_config(payload: &PolicyConfigPayload) -> Result<(), ProtocolError> {
    if payload.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(ProtocolError::UnsupportedSchemaVersion(
            payload.schema_version.clone(),
        ));
    }
    if payload.poll_interval_secs < 30 || payload.scan_interval_secs < 60 {
        return Err(ProtocolError::SchemaValidation(
            "poll_interval_secs must be >= 30 and scan_interval_secs >= 60".to_string(),
        ));
    }
    let schema = serde_json::to_value(schema_for!(PolicyConfigPayload))?;
    let instance = serde_json::to_value(payload)?;
    let validator =
        jsonschema::validator_for(&schema).map_err(|e| ProtocolError::SchemaValidation(e.to_string()))?;
    if let Err(err) = validator.validate(&instance) {
        return Err(ProtocolError::SchemaValidation(err.to_string()));
    }
    Ok(())
}
