use std::collections::BTreeMap;

use agent_core::collector::{ToolError, run_fixed_tool};
use agent_core::crypto::{
    compress_zstd, decompress_zstd_bounded, generate_agent_identity, sign_policy_config,
    sign_report, sign_update_manifest, signing_key_from_pem, verify_signed_policy_config,
    verify_signed_report, verify_signed_update_manifest, verifying_key_from_b64,
};
use agent_core::protocol::{
    CONFIG_SCHEMA_VERSION, CheckCategory, CheckStatus, CollectorResult, HostInfo,
    PolicyConfigPayload, REPORT_SCHEMA_VERSION, ReportPayload, UPDATE_SCHEMA_VERSION,
    UpdateArtifact, UpdateManifestPayload, validate_policy_config, validate_report_payload,
};
use agent_core::queue::OfflineQueue;
use jiff::Timestamp;
use tempfile::TempDir;
use uuid::Uuid;

fn sample_report(agent_id: Uuid) -> ReportPayload {
    ReportPayload {
        schema_version: REPORT_SCHEMA_VERSION.to_string(),
        report_id: Uuid::now_v7(),
        agent_id,
        agent_version: "0.1.0".to_string(),
        sequence: 1,
        generated_at: Timestamp::now(),
        host: HostInfo {
            hostname: "workstation-01".to_string(),
            os_family: "linux".to_string(),
            os_name: "Ubuntu".to_string(),
            os_version: "24.04".to_string(),
            patch_level: "6.8.0-45-generic".to_string(),
            arch: "x86_64".to_string(),
            uptime_secs: 3600,
            on_battery: Some(false),
        },
        inventory: vec![],
        checks: vec![CollectorResult::unknown(
            "disk_encryption.status",
            CheckCategory::DiskEncryption,
            "LUKS check requires root",
            "insufficient_privileges",
            true,
        )],
    }
}

#[test]
fn error_result_is_always_unknown_never_pass() {
    let res = CollectorResult::unknown(
        "firewall.status",
        CheckCategory::EndpointSecurity,
        "failed to query firewall",
        "permission_denied",
        true,
    );
    assert_eq!(res.status, CheckStatus::Unknown);
    assert_ne!(res.status, CheckStatus::Pass);
    assert_eq!(
        res.evidence.get("error").and_then(|v| v.as_str()),
        Some("permission_denied")
    );
}

#[test]
fn report_sign_verify_and_tamper_detection() {
    let id = generate_agent_identity("workstation-01").expect("keygen");
    let sk = signing_key_from_pem(&id.signing_key_pkcs8_pem).expect("sk");
    let vk = verifying_key_from_b64(&id.verifying_key_b64).expect("vk");

    let payload = sample_report(Uuid::new_v4());
    validate_report_payload(&payload).expect("valid schema");

    let mut signed = sign_report(payload, &sk).expect("sign");
    verify_signed_report(&signed, &vk).expect("verify");

    // Tamper with payload
    signed.payload.sequence = 999;
    assert!(verify_signed_report(&signed, &vk).is_err());
}

#[test]
fn unsupported_schema_version_rejected() {
    let mut payload = sample_report(Uuid::new_v4());
    payload.schema_version = "99.0".to_string();
    assert!(validate_report_payload(&payload).is_err());
}

#[test]
fn tampered_and_downgraded_policy_config_rejected() {
    let id = generate_agent_identity("server-config-key").expect("keygen");
    let sk = signing_key_from_pem(&id.signing_key_pkcs8_pem).expect("sk");
    let vk = verifying_key_from_b64(&id.verifying_key_b64).expect("vk");

    let cfg = PolicyConfigPayload {
        schema_version: CONFIG_SCHEMA_VERSION.to_string(),
        config_version: 5,
        poll_interval_secs: 60,
        scan_interval_secs: 3600,
        enabled_checks: vec!["host.info".to_string()],
        pause_on_battery: true,
    };
    validate_policy_config(&cfg).expect("valid config");
    let mut signed = sign_policy_config(cfg, &sk).expect("sign");
    verify_signed_policy_config(&signed, &vk, 5).expect("verify ok");

    // Downgrade rejected
    assert!(verify_signed_policy_config(&signed, &vk, 6).is_err());

    // Tamper rejected
    signed.payload.poll_interval_secs = 120;
    assert!(verify_signed_policy_config(&signed, &vk, 5).is_err());
}

#[test]
fn tampered_and_downgraded_update_manifest_rejected() {
    let id = generate_agent_identity("release-key").expect("keygen");
    let sk = signing_key_from_pem(&id.signing_key_pkcs8_pem).expect("sk");
    let vk = verifying_key_from_b64(&id.verifying_key_b64).expect("vk");

    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        "x86_64-unknown-linux-gnu".to_string(),
        UpdateArtifact {
            url: "https://auditor.internal/releases/0.2.0/agent".to_string(),
            sha256: "abc123".to_string(),
            size_bytes: 4_000_000,
        },
    );

    let manifest = UpdateManifestPayload {
        schema_version: UPDATE_SCHEMA_VERSION.to_string(),
        version: "0.2.0".to_string(),
        monotonic_build: 20,
        channel: "stable".to_string(),
        artifacts,
    };
    let mut signed = sign_update_manifest(manifest, &sk).expect("sign");
    verify_signed_update_manifest(&signed, &vk, 19).expect("upgrade allowed");

    // Same or lower build rejected (no downgrades)
    assert!(verify_signed_update_manifest(&signed, &vk, 20).is_err());
    assert!(verify_signed_update_manifest(&signed, &vk, 25).is_err());

    // Tampered URL rejected
    signed
        .payload
        .artifacts
        .get_mut("x86_64-unknown-linux-gnu")
        .unwrap()
        .url = "https://evil.example/agent".to_string();
    assert!(verify_signed_update_manifest(&signed, &vk, 19).is_err());
}

#[test]
fn zstd_roundtrip_and_bomb_limit() {
    let data = b"{\"hello\":\"world\"}".repeat(200);
    let compressed = compress_zstd(&data).expect("compress");
    assert!(compressed.len() < data.len());
    let restored = decompress_zstd_bounded(&compressed, 1024 * 1024).expect("decompress");
    assert_eq!(restored, data);
    // Bounded limit enforced
    assert!(decompress_zstd_bounded(&compressed, 64).is_err());
}

#[test]
fn offline_queue_enforces_bounds_and_fifo() {
    let dir = TempDir::new().expect("tempdir");
    let queue = OfflineQueue::new(dir.path(), 50, 3).expect("queue");

    queue.enqueue("r1", &[1u8; 20]).expect("enqueue 1");
    queue.enqueue("r2", &[2u8; 20]).expect("enqueue 2");
    queue.enqueue("r3", &[3u8; 20]).expect("enqueue 3");

    // 50-byte cap should have evicted r1
    assert_eq!(queue.len().expect("len"), 2);
    assert!(queue.total_bytes().expect("bytes") <= 50);

    let (oldest_path, oldest_bytes) = queue.peek_oldest().expect("peek").expect("some");
    assert_eq!(oldest_bytes, vec![2u8; 20]);
    queue.remove(&oldest_path).expect("remove");
    assert_eq!(queue.len().expect("len"), 1);
}

#[test]
fn non_absolute_tool_path_rejected() {
    let err = run_fixed_tool("uname", &["-a"]).expect_err("must reject relative path");
    assert!(matches!(err, ToolError::NonAbsolutePath(_)));
}
