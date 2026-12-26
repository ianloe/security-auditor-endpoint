use std::fs;
use std::path::{Path, PathBuf};

use ed25519_dalek::VerifyingKey;
use thiserror::Error;

use crate::crypto::{CryptoError, sha256_hex, verify_signed_update_manifest};
use crate::protocol::SignedUpdateManifest;

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("signature or anti-downgrade check failed: {0}")]
    Verification(#[from] CryptoError),
    #[error("no artifact for target triple {0}")]
    MissingTarget(String),
    #[error("artifact size mismatch: expected {expected}, got {actual}")]
    SizeMismatch { expected: u64, actual: u64 },
    #[error("artifact SHA-256 mismatch")]
    HashMismatch,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Verify an Ed25519-signed update manifest, enforce monotonic build (no downgrades),
/// verify artifact size + SHA-256, and stage the new binary with a `.bak` rollback copy.
pub fn verify_and_stage_update(
    manifest: &SignedUpdateManifest,
    release_verifying_key: &VerifyingKey,
    current_build: u64,
    target_triple: &str,
    artifact_bytes: &[u8],
    current_bin_path: &Path,
) -> Result<PathBuf, UpdateError> {
    verify_signed_update_manifest(manifest, release_verifying_key, current_build)?;

    let artifact = manifest
        .payload
        .artifacts
        .get(target_triple)
        .ok_or_else(|| UpdateError::MissingTarget(target_triple.to_string()))?;

    if artifact_bytes.len() as u64 != artifact.size_bytes {
        return Err(UpdateError::SizeMismatch {
            expected: artifact.size_bytes,
            actual: artifact_bytes.len() as u64,
        });
    }

    if sha256_hex(artifact_bytes) != artifact.sha256 {
        return Err(UpdateError::HashMismatch);
    }

    let backup_path = current_bin_path.with_extension("bak");
    if current_bin_path.exists() {
        fs::copy(current_bin_path, &backup_path)?;
    }

    let staged_path = current_bin_path.with_extension("staged");
    fs::write(&staged_path, artifact_bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged_path, fs::Permissions::from_mode(0o755))?;
    }
    fs::rename(&staged_path, current_bin_path)?;
    Ok(backup_path)
}

/// Restore the previous binary from `.bak` if the staged update fails health check.
pub fn rollback_update(current_bin_path: &Path, backup_path: &Path) -> Result<(), UpdateError> {
    if backup_path.exists() {
        fs::rename(backup_path, current_bin_path)?;
    }
    Ok(())
}
