use std::collections::BTreeMap;

use agent_core::protocol::{CheckCategory, CheckStatus, CollectorResult, PackageInfo};
use jiff::Timestamp;
use serde::Deserialize;

pub fn parse_dpkg_query(output: &str) -> Vec<PackageInfo> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.split('\t');
            let name = parts.next()?.trim();
            let version = parts.next()?.trim();
            let arch = parts.next().map(|s| s.trim().to_string());
            if name.is_empty() || version.is_empty() {
                return None;
            }
            Some(PackageInfo {
                name: name.to_string(),
                version: version.to_string(),
                source: "dpkg".to_string(),
                arch,
            })
        })
        .collect()
}

pub fn parse_rpm_qa(output: &str) -> Vec<PackageInfo> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.split('\t');
            let name = parts.next()?.trim();
            let version = parts.next()?.trim();
            let arch = parts.next().map(|s| s.trim().to_string());
            if name.is_empty() || version.is_empty() {
                return None;
            }
            Some(PackageInfo {
                name: name.to_string(),
                version: version.to_string(),
                source: "rpm".to_string(),
                arch,
            })
        })
        .collect()
}

pub fn parse_apt_simulated_upgrade(output: &str) -> CollectorResult {
    let mut total_updates = 0usize;
    let mut security_updates = 0usize;
    for line in output.lines() {
        if line.starts_with("Inst ") {
            total_updates += 1;
            if line.contains("-security") || line.contains("security") {
                security_updates += 1;
            }
        }
    }
    let mut evidence = BTreeMap::new();
    evidence.insert("pending_total".into(), serde_json::json!(total_updates));
    evidence.insert("pending_security".into(), serde_json::json!(security_updates));

    let status = if security_updates > 0 {
        CheckStatus::Fail
    } else {
        CheckStatus::Pass
    };
    CollectorResult {
        check_id: "updates.pending".into(),
        category: CheckCategory::Updates,
        status,
        summary: format!(
            "{security_updates} pending security update(s), {total_updates} total pending"
        ),
        evidence,
        requires_elevation: false,
        collected_at: Timestamp::now(),
    }
}

#[derive(Deserialize)]
struct LsblkRoot {
    blockdevices: Vec<LsblkDevice>,
}

#[derive(Deserialize)]
struct LsblkDevice {
    name: Option<String>,
    #[serde(rename = "type")]
    dev_type: Option<String>,
    fstype: Option<String>,
    mountpoint: Option<String>,
    #[serde(default)]
    children: Vec<LsblkDevice>,
}

fn has_encrypted_root(dev: &LsblkDevice, in_crypt: bool) -> bool {
    let is_crypt = in_crypt
        || dev.dev_type.as_deref() == Some("crypt")
        || dev.fstype.as_deref() == Some("crypto_LUKS");
    if is_crypt && dev.mountpoint.as_deref() == Some("/") {
        return true;
    }
    dev.children.iter().any(|c| has_encrypted_root(c, is_crypt))
}

pub fn parse_lsblk_luks(json_str: &str) -> CollectorResult {
    let parsed: LsblkRoot = match serde_json::from_str(json_str) {
        Ok(p) => p,
        Err(e) => {
            return CollectorResult::unknown(
                "disk_encryption.status",
                CheckCategory::DiskEncryption,
                "Failed to parse lsblk JSON output",
                format!("parse_error: {e}"),
                false,
            );
        }
    };
    let root_encrypted = parsed
        .blockdevices
        .iter()
        .any(|d| has_encrypted_root(d, false));
    let mut evidence = BTreeMap::new();
    evidence.insert("method".into(), serde_json::json!("LUKS"));
    evidence.insert("root_encrypted".into(), serde_json::json!(root_encrypted));
    evidence.insert(
        "top_devices".into(),
        serde_json::json!(
            parsed
                .blockdevices
                .iter()
                .filter_map(|d| d.name.clone())
                .collect::<Vec<_>>()
        ),
    );
    CollectorResult {
        check_id: "disk_encryption.status".into(),
        category: CheckCategory::DiskEncryption,
        status: if root_encrypted {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        summary: if root_encrypted {
            "Root filesystem is LUKS-encrypted".into()
        } else {
            "Root filesystem is not LUKS-encrypted".into()
        },
        evidence,
        requires_elevation: false,
        collected_at: Timestamp::now(),
    }
}

pub fn parse_ufw_status(output: &str) -> CollectorResult {
    let active = output.lines().any(|l| {
        let low = l.trim().to_ascii_lowercase();
        low == "status: active"
    });
    let inactive = output.lines().any(|l| {
        let low = l.trim().to_ascii_lowercase();
        low == "status: inactive"
    });
    if !active && !inactive {
        return CollectorResult::unknown(
            "endpoint_security.firewall",
            CheckCategory::EndpointSecurity,
            "Unable to determine UFW firewall state",
            "unrecognized_ufw_output",
            true,
        );
    }
    let mut evidence = BTreeMap::new();
    evidence.insert("firewall".into(), serde_json::json!("ufw"));
    evidence.insert("active".into(), serde_json::json!(active));
    CollectorResult {
        check_id: "endpoint_security.firewall".into(),
        category: CheckCategory::EndpointSecurity,
        status: if active {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        summary: if active {
            "Host firewall (ufw) is active".into()
        } else {
            "Host firewall (ufw) is inactive".into()
        },
        evidence,
        requires_elevation: true,
        collected_at: Timestamp::now(),
    }
}

pub fn parse_mokutil_sb_state(output: &str) -> CollectorResult {
    let low = output.to_ascii_lowercase();
    let (status, summary, enabled) = if low.contains("secureboot enabled") {
        (CheckStatus::Pass, "Secure Boot is enabled", Some(true))
    } else if low.contains("secureboot disabled") {
        (CheckStatus::Fail, "Secure Boot is disabled", Some(false))
    } else if low.contains("efi variables are not supported") {
        (
            CheckStatus::NotApplicable,
            "System booted without UEFI/Secure Boot support",
            None,
        )
    } else {
        return CollectorResult::unknown(
            "endpoint_security.secure_boot",
            CheckCategory::EndpointSecurity,
            "Unable to determine Secure Boot state",
            "unrecognized_mokutil_output",
            false,
        );
    };
    let mut evidence = BTreeMap::new();
    evidence.insert("secure_boot_enabled".into(), serde_json::json!(enabled));
    CollectorResult {
        check_id: "endpoint_security.secure_boot".into(),
        category: CheckCategory::EndpointSecurity,
        status,
        summary: summary.into(),
        evidence,
        requires_elevation: false,
        collected_at: Timestamp::now(),
    }
}

pub fn parse_identity_policy(
    passwd_content: &str,
    group_content: &str,
    login_defs_content: &str,
) -> CollectorResult {
    let mut uid0_accounts = Vec::new();
    let mut interactive_users = Vec::new();
    for line in passwd_content.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split(':').collect();
        if cols.len() < 7 {
            continue;
        }
        let user = cols[0];
        let uid: u32 = match cols[2].parse() {
            Ok(u) => u,
            Err(_) => continue,
        };
        let shell = cols[6];
        if uid == 0 {
            uid0_accounts.push(user.to_string());
        } else if uid >= 1000 && !shell.ends_with("nologin") && !shell.ends_with("/false") {
            interactive_users.push(user.to_string());
        }
    }

    let mut admin_members = Vec::new();
    for line in group_content.lines() {
        let cols: Vec<&str> = line.split(':').collect();
        if cols.len() >= 4 && (cols[0] == "sudo" || cols[0] == "wheel") && !cols[3].is_empty() {
            for m in cols[3].split(',') {
                if !m.trim().is_empty() {
                    admin_members.push(m.trim().to_string());
                }
            }
        }
    }

    let mut pass_max_days: Option<u64> = None;
    for line in login_defs_content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if parts.next() == Some("PASS_MAX_DAYS")
            && let Some(val) = parts.next()
            && let Ok(days) = val.parse::<u64>()
        {
            pass_max_days = Some(days);
        }
    }

    let extra_uid0 = uid0_accounts.iter().any(|u| u != "root");
    let status = if extra_uid0 {
        CheckStatus::Fail
    } else {
        CheckStatus::Pass
    };

    let mut evidence = BTreeMap::new();
    evidence.insert("uid0_accounts".into(), serde_json::json!(uid0_accounts));
    evidence.insert("interactive_users".into(), serde_json::json!(interactive_users));
    evidence.insert("admin_members".into(), serde_json::json!(admin_members));
    evidence.insert("pass_max_days".into(), serde_json::json!(pass_max_days));

    CollectorResult {
        check_id: "identity_policy.users_and_password".into(),
        category: CheckCategory::IdentityPolicy,
        status,
        summary: if extra_uid0 {
            "Non-root account with UID 0 detected".into()
        } else {
            format!(
                "{} interactive user(s), {} admin member(s)",
                interactive_users.len(),
                admin_members.len()
            )
        },
        evidence,
        requires_elevation: false,
        collected_at: Timestamp::now(),
    }
}

pub fn parse_ss_listening(output: &str) -> CollectorResult {
    let mut sockets = Vec::new();
    for line in output.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let proto = cols[0];
        let local = cols[4];
        let proc_info = cols.get(6).copied().unwrap_or("");
        sockets.push(serde_json::json!({
            "proto": proto,
            "local_addr": local,
            "process": proc_info,
        }));
    }
    let mut evidence = BTreeMap::new();
    evidence.insert("listening_count".into(), serde_json::json!(sockets.len()));
    evidence.insert("sockets".into(), serde_json::json!(sockets));
    CollectorResult {
        check_id: "network_services.listening_ports".into(),
        category: CheckCategory::NetworkServices,
        status: CheckStatus::Pass,
        summary: format!("Observed {} listening socket(s)", evidence["listening_count"]),
        evidence,
        requires_elevation: true,
        collected_at: Timestamp::now(),
    }
}

pub fn parse_sshd_config(content: &str) -> CollectorResult {
    let mut permit_root: Option<String> = None;
    let mut password_auth: Option<String> = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let Some(val) = parts.next() else { continue };
        if key.eq_ignore_ascii_case("PermitRootLogin") {
            permit_root = Some(val.to_ascii_lowercase());
        } else if key.eq_ignore_ascii_case("PasswordAuthentication") {
            password_auth = Some(val.to_ascii_lowercase());
        }
    }

    let root_ok = matches!(
        permit_root.as_deref(),
        Some("no") | Some("prohibit-password")
    );
    let pass_disabled = password_auth.as_deref() == Some("no");
    let status = if root_ok && pass_disabled {
        CheckStatus::Pass
    } else {
        CheckStatus::Fail
    };

    let mut evidence = BTreeMap::new();
    evidence.insert("permit_root_login".into(), serde_json::json!(permit_root));
    evidence.insert("password_authentication".into(), serde_json::json!(password_auth));

    CollectorResult {
        check_id: "remote_access.ssh".into(),
        category: CheckCategory::RemoteAccess,
        status,
        summary: if status == CheckStatus::Pass {
            "SSH root login restricted and password authentication disabled".into()
        } else {
            "SSH allows root login or password authentication".into()
        },
        evidence,
        requires_elevation: false,
        collected_at: Timestamp::now(),
    }
}
