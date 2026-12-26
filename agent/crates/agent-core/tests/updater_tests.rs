use std::collections::BTreeMap;

use agent_core::crypto::{
    generate_agent_identity, sha256_hex, sign_update_manifest, signing_key_from_pem,
    verifying_key_from_b64,
};
use agent_core::protocol::{UPDATE_SCHEMA_VERSION, UpdateArtifact, UpdateManifestPayload};
use agent_core::updater::{UpdateError, rollback_update, verify_and_stage_update};
use tempfile::TempDir;

#[test]
fn test_signed_update_stage_rollback_and_tamper_rejection() {
    let dir = TempDir::new().expect("tempdir");
    let bin_path = dir.path().join("sec-audit-agent");
    std::fs::write(&bin_path, b"old-binary-v1").expect("write old");

    let id = generate_agent_identity("release-signer").expect("keygen");
    let sk = signing_key_from_pem(&id.signing_key_pkcs8_pem).expect("sk");
    let vk = verifying_key_from_b64(&id.verifying_key_b64).expect("vk");

    let new_bytes = b"new-binary-v2-verified";
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        "aarch64-apple-darwin".to_string(),
        UpdateArtifact {
            url: "https://auditor.internal/releases/0.2.0/sec-audit-agent".to_string(),
            sha256: sha256_hex(new_bytes),
            size_bytes: new_bytes.len() as u64,
        },
    );

    let manifest = UpdateManifestPayload {
        schema_version: UPDATE_SCHEMA_VERSION.to_string(),
        version: "0.2.0".to_string(),
        monotonic_build: 2,
        channel: "stable".to_string(),
        artifacts,
    };
    let signed = sign_update_manifest(manifest, &sk).expect("sign");

    // 1. Downgrade (current_build >= 2) must fail
    let err = verify_and_stage_update(&signed, &vk, 2, "aarch64-apple-darwin", new_bytes, &bin_path)
        .expect_err("downgrade rejected");
    assert!(matches!(err, UpdateError::Verification(_)));

    // 2. Hash mismatch (same size) must fail
    let err = verify_and_stage_update(
        &signed,
        &vk,
        1,
        "aarch64-apple-darwin",
        b"tampered-binary-v2-xxx",
        &bin_path,
    )
    .expect_err("hash mismatch rejected");
    assert!(matches!(err, UpdateError::HashMismatch));

    // 3. Valid update stages and backs up old binary
    let backup = verify_and_stage_update(&signed, &vk, 1, "aarch64-apple-darwin", new_bytes, &bin_path)
        .expect("stage ok");
    assert_eq!(std::fs::read(&bin_path).unwrap(), new_bytes);
    assert_eq!(std::fs::read(&backup).unwrap(), b"old-binary-v1");

    // 4. Rollback restores old binary
    rollback_update(&bin_path, &backup).expect("rollback ok");
    assert_eq!(std::fs::read(&bin_path).unwrap(), b"old-binary-v1");
}
