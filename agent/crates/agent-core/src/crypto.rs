use std::io::{Read, Write};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::protocol::{
    PolicyConfigPayload, ReportPayload, SignedPolicyConfig, SignedReport, SignedUpdateManifest,
    UpdateManifestPayload, validate_policy_config, validate_report_payload,
};

pub const MAX_DECOMPRESSED_REPORT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("key generation failed: {0}")]
    KeyGen(String),
    #[error("signature encoding/decoding failed: {0}")]
    SignatureFormat(String),
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("compression/decompression error: {0}")]
    Compression(String),
    #[error("TLS configuration error: {0}")]
    Tls(String),
    #[error("protocol error: {0}")]
    Protocol(#[from] crate::protocol::ProtocolError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

pub struct AgentIdentityKeys {
    pub tls_key_pem: String,
    pub csr_pem: String,
    pub signing_key_pkcs8_pem: String,
    pub verifying_key_b64: String,
}

/// Generate a fresh ECDSA P-256 TLS keypair + CSR and an Ed25519 report-signing keypair.
pub fn generate_agent_identity(hostname: &str) -> Result<AgentIdentityKeys, CryptoError> {
    let tls_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| CryptoError::KeyGen(e.to_string()))?;
    let mut params = CertificateParams::new(vec![hostname.to_string()])
        .map_err(|e| CryptoError::KeyGen(e.to_string()))?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, hostname);
    params.distinguished_name = dn;
    let csr = params
        .serialize_request(&tls_kp)
        .map_err(|e| CryptoError::KeyGen(e.to_string()))?;

    let mut rng = rand::rng();
    let signing = SigningKey::generate(&mut rng);
    let verifying = signing.verifying_key();
    let pkcs8_pem = ed25519_dalek::pkcs8::EncodePrivateKey::to_pkcs8_pem(
        &signing,
        ed25519_dalek::pkcs8::spki::der::pem::LineEnding::LF,
    )
    .map_err(|e| CryptoError::KeyGen(e.to_string()))?;

    Ok(AgentIdentityKeys {
        tls_key_pem: tls_kp.serialize_pem(),
        csr_pem: csr.pem().map_err(|e| CryptoError::KeyGen(e.to_string()))?,
        signing_key_pkcs8_pem: pkcs8_pem.to_string(),
        verifying_key_b64: B64.encode(verifying.as_bytes()),
    })
}

pub fn signing_key_from_pem(pem: &str) -> Result<SigningKey, CryptoError> {
    ed25519_dalek::pkcs8::DecodePrivateKey::from_pkcs8_pem(pem)
        .map_err(|e| CryptoError::SignatureFormat(e.to_string()))
}

pub fn verifying_key_from_b64(b64: &str) -> Result<VerifyingKey, CryptoError> {
    let raw = B64
        .decode(b64)
        .map_err(|e| CryptoError::SignatureFormat(e.to_string()))?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| CryptoError::SignatureFormat("expected 32-byte Ed25519 key".into()))?;
    VerifyingKey::from_bytes(&arr).map_err(|e| CryptoError::SignatureFormat(e.to_string()))
}

/// Canonical JSON bytes (serde_json deterministic key order via struct/BTreeMap).
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, CryptoError> {
    Ok(serde_json::to_vec(value)?)
}

pub fn sign_report(
    payload: ReportPayload,
    signing_key: &SigningKey,
) -> Result<SignedReport, CryptoError> {
    validate_report_payload(&payload)?;
    let bytes = canonical_json_bytes(&payload)?;
    let sig = signing_key.sign(&bytes);
    Ok(SignedReport {
        payload,
        signature: B64.encode(sig.to_bytes()),
    })
}

pub fn verify_signed_report(
    report: &SignedReport,
    verifying_key: &VerifyingKey,
) -> Result<(), CryptoError> {
    validate_report_payload(&report.payload)?;
    verify_signature(&report.payload, &report.signature, verifying_key)
}

pub fn sign_policy_config(
    payload: PolicyConfigPayload,
    signing_key: &SigningKey,
) -> Result<SignedPolicyConfig, CryptoError> {
    validate_policy_config(&payload)?;
    let bytes = canonical_json_bytes(&payload)?;
    let sig = signing_key.sign(&bytes);
    Ok(SignedPolicyConfig {
        payload,
        signature: B64.encode(sig.to_bytes()),
    })
}

pub fn verify_signed_policy_config(
    config: &SignedPolicyConfig,
    verifying_key: &VerifyingKey,
    min_config_version: u64,
) -> Result<(), CryptoError> {
    validate_policy_config(&config.payload)?;
    if config.payload.config_version < min_config_version {
        return Err(CryptoError::InvalidSignature);
    }
    verify_signature(&config.payload, &config.signature, verifying_key)
}

pub fn sign_update_manifest(
    payload: UpdateManifestPayload,
    signing_key: &SigningKey,
) -> Result<SignedUpdateManifest, CryptoError> {
    let bytes = canonical_json_bytes(&payload)?;
    let sig = signing_key.sign(&bytes);
    Ok(SignedUpdateManifest {
        payload,
        signature: B64.encode(sig.to_bytes()),
    })
}

pub fn verify_signed_update_manifest(
    manifest: &SignedUpdateManifest,
    verifying_key: &VerifyingKey,
    current_build: u64,
) -> Result<(), CryptoError> {
    if manifest.payload.monotonic_build <= current_build {
        return Err(CryptoError::InvalidSignature);
    }
    verify_signature(&manifest.payload, &manifest.signature, verifying_key)
}

fn verify_signature<T: Serialize>(
    payload: &T,
    sig_b64: &str,
    verifying_key: &VerifyingKey,
) -> Result<(), CryptoError> {
    let sig_raw = B64
        .decode(sig_b64)
        .map_err(|e| CryptoError::SignatureFormat(e.to_string()))?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| CryptoError::SignatureFormat("expected 64-byte Ed25519 signature".into()))?;
    let sig = Signature::from_bytes(&sig_arr);
    let bytes = canonical_json_bytes(payload)?;
    verifying_key
        .verify(&bytes, &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

pub fn compress_zstd(data: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut encoder = zstd::stream::Encoder::new(Vec::new(), 3)
        .map_err(|e| CryptoError::Compression(e.to_string()))?;
    encoder
        .write_all(data)
        .map_err(|e| CryptoError::Compression(e.to_string()))?;
    encoder
        .finish()
        .map_err(|e| CryptoError::Compression(e.to_string()))
}

pub fn decompress_zstd_bounded(data: &[u8], max_bytes: usize) -> Result<Vec<u8>, CryptoError> {
    let decoder = zstd::stream::Decoder::new(data)
        .map_err(|e| CryptoError::Compression(e.to_string()))?;
    let mut limited = decoder.take((max_bytes + 1) as u64);
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|e| CryptoError::Compression(e.to_string()))?;
    if out.len() > max_bytes {
        return Err(CryptoError::Compression(
            "decompressed payload exceeds size limit".into(),
        ));
    }
    Ok(out)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Build a `rustls::ClientConfig` with the internal CA pinned (no WebPKI roots).
/// Optionally attaches a client certificate and private key for mTLS.
pub fn build_pinned_rustls_config(
    ca_cert_pem: &str,
    client_identity: Option<(&str, &str)>,
) -> Result<Arc<rustls::ClientConfig>, CryptoError> {
    let mut roots = RootCertStore::empty();
    let ca_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(ca_cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| CryptoError::Tls(e.to_string()))?;
    if ca_certs.is_empty() {
        return Err(CryptoError::Tls("no CA certificates found in PEM".into()));
    }
    for cert in ca_certs {
        roots
            .add(cert)
            .map_err(|e| CryptoError::Tls(e.to_string()))?;
    }

    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| CryptoError::Tls(e.to_string()))?
    .with_root_certificates(roots);

    let config = if let Some((cert_pem, key_pem)) = client_identity {
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| CryptoError::Tls(e.to_string()))?;
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .map_err(|e| CryptoError::Tls(e.to_string()))?;
        builder
            .with_client_auth_cert(certs, key)
            .map_err(|e| CryptoError::Tls(e.to_string()))?
    } else {
        builder.with_no_client_auth()
    };

    Ok(Arc::new(config))
}
