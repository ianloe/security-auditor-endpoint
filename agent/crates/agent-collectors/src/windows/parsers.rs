use std::collections::BTreeMap;

use agent_core::protocol::{CheckCategory, CheckStatus, CollectorResult, PackageInfo};
use jiff::Timestamp;

/// Parse `reg.exe query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall /s` output.
pub fn parse_windows_uninstall_reg(output: &str) -> Vec<PackageInfo> {
    let mut pkgs = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_ver: Option<String> = None;

    let flush = |name: &mut Option<String>, ver: &mut Option<String>, out: &mut Vec<PackageInfo>| {
        if let (Some(n), Some(v)) = (name.take(), ver.take())
            && !n.is_empty()
            && !v.is_empty()
        {
            out.push(PackageInfo {
                name: n,
                version: v,
                source: "windows_uninstall".to_string(),
                arch: None,
            });
        } else {
            *name = None;
            *ver = None;
        }
    };

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("HKEY_") {
            flush(&mut current_name, &mut current_ver, &mut pkgs);
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("DisplayName") {
            if let Some(val) = rest.split("REG_SZ").nth(1) {
                current_name = Some(val.trim().to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("DisplayVersion")
            && let Some(val) = rest.split("REG_SZ").nth(1)
        {
            current_ver = Some(val.trim().to_string());
        }
    }
    flush(&mut current_name, &mut current_ver, &mut pkgs);
    pkgs
}

/// Parse `wmic qfe list brief /format:csv` output for installed KBs.
pub fn parse_windows_qfe_csv(output: &str) -> CollectorResult {
    let mut kbs = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Node,") {
            continue;
        }
        for col in trimmed.split(',') {
            let c = col.trim();
            if c.starts_with("KB") && c[2..].chars().all(|ch| ch.is_ascii_digit()) {
                kbs.push(c.to_string());
            }
        }
    }
    if kbs.is_empty() {
        return CollectorResult::unknown(
            "updates.pending",
            CheckCategory::Updates,
            "No Windows hotfix records parsed",
            "no_qfe_records",
            false,
        );
    }
    let mut evidence = BTreeMap::new();
    evidence.insert("installed_kb_count".into(), serde_json::json!(kbs.len()));
    evidence.insert("recent_kbs".into(), serde_json::json!(kbs.iter().take(10).collect::<Vec<_>>()));
    CollectorResult {
        check_id: "updates.pending".into(),
        category: CheckCategory::Updates,
        status: CheckStatus::Pass,
        summary: format!("Observed {} installed Windows hotfix(es)", kbs.len()),
        evidence,
        requires_elevation: false,
        collected_at: Timestamp::now(),
    }
}

/// Parse `manage-bde.exe -status C:` output.
pub fn parse_manage_bde_status(output: &str) -> CollectorResult {
    let mut protection_on = false;
    let mut protection_off = false;
    let mut pct_encrypted: Option<String> = None;

    for line in output.lines() {
        let low = line.trim().to_ascii_lowercase();
        if low.starts_with("protection status:") {
            if low.contains("protection on") {
                protection_on = true;
            } else if low.contains("protection off") {
                protection_off = true;
            }
        } else if low.starts_with("percentage encrypted:") {
            pct_encrypted = line.split(':').nth(1).map(|s| s.trim().to_string());
        }
    }

    if !protection_on && !protection_off {
        return CollectorResult::unknown(
            "disk_encryption.status",
            CheckCategory::DiskEncryption,
            "Unable to determine BitLocker protection status",
            "unrecognized_manage_bde_output",
            true,
        );
    }

    let mut evidence = BTreeMap::new();
    evidence.insert("method".into(), serde_json::json!("BitLocker"));
    evidence.insert("protection_on".into(), serde_json::json!(protection_on));
    evidence.insert("percentage_encrypted".into(), serde_json::json!(pct_encrypted));

    CollectorResult {
        check_id: "disk_encryption.status".into(),
        category: CheckCategory::DiskEncryption,
        status: if protection_on {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        summary: if protection_on {
            "BitLocker protection is On for system volume".into()
        } else {
            "BitLocker protection is Off for system volume".into()
        },
        evidence,
        requires_elevation: true,
        collected_at: Timestamp::now(),
    }
}

/// Parse `netsh.exe advfirewall show allprofiles state` output.
pub fn parse_netsh_firewall(output: &str) -> CollectorResult {
    let mut on_count = 0usize;
    let mut off_count = 0usize;
    for line in output.lines() {
        let trimmed = line.trim().to_ascii_uppercase();
        if trimmed.starts_with("STATE") {
            if trimmed.ends_with("ON") {
                on_count += 1;
            } else if trimmed.ends_with("OFF") {
                off_count += 1;
            }
        }
    }
    if on_count == 0 && off_count == 0 {
        return CollectorResult::unknown(
            "endpoint_security.firewall",
            CheckCategory::EndpointSecurity,
            "Unable to determine Windows Defender Firewall state",
            "unrecognized_netsh_output",
            false,
        );
    }
    let all_on = off_count == 0 && on_count >= 1;
    let mut evidence = BTreeMap::new();
    evidence.insert("firewall".into(), serde_json::json!("windows_defender_firewall"));
    evidence.insert("profiles_on".into(), serde_json::json!(on_count));
    evidence.insert("profiles_off".into(), serde_json::json!(off_count));
    CollectorResult {
        check_id: "endpoint_security.firewall".into(),
        category: CheckCategory::EndpointSecurity,
        status: if all_on { CheckStatus::Pass } else { CheckStatus::Fail },
        summary: if all_on {
            format!("All {on_count} Windows Firewall profiles are ON")
        } else {
            format!("{off_count} Windows Firewall profile(s) are OFF")
        },
        evidence,
        requires_elevation: false,
        collected_at: Timestamp::now(),
    }
}

/// Parse `reg.exe query HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State /v UEFISecureBootEnabled`.
pub fn parse_windows_secure_boot_reg(output: &str) -> CollectorResult {
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("UEFISecureBootEnabled") {
            let enabled = trimmed.ends_with("0x1") || trimmed.ends_with("1");
            let mut evidence = BTreeMap::new();
            evidence.insert("secure_boot_enabled".into(), serde_json::json!(enabled));
            return CollectorResult {
                check_id: "endpoint_security.secure_boot".into(),
                category: CheckCategory::EndpointSecurity,
                status: if enabled { CheckStatus::Pass } else { CheckStatus::Fail },
                summary: if enabled {
                    "UEFI Secure Boot is enabled".into()
                } else {
                    "UEFI Secure Boot is disabled".into()
                },
                evidence,
                requires_elevation: false,
                collected_at: Timestamp::now(),
            };
        }
    }
    CollectorResult::unknown(
        "endpoint_security.secure_boot",
        CheckCategory::EndpointSecurity,
        "UEFI Secure Boot registry value not found",
        "secureboot_reg_missing",
        false,
    )
}

/// Parse `net.exe accounts` and `net.exe localgroup Administrators`.
pub fn parse_net_accounts_and_admins(accounts_out: &str, admins_out: &str) -> CollectorResult {
    let mut min_len: Option<u64> = None;
    let mut max_age: Option<String> = None;
    let mut lockout_threshold: Option<String> = None;

    for line in accounts_out.lines() {
        let low = line.to_ascii_lowercase();
        if low.starts_with("minimum password length:") {
            min_len = line.split(':').nth(1).and_then(|s| s.trim().parse().ok());
        } else if low.starts_with("maximum password age") {
            max_age = line.split(':').nth(1).map(|s| s.trim().to_string());
        } else if low.starts_with("lockout threshold:") {
            lockout_threshold = line.split(':').nth(1).map(|s| s.trim().to_string());
        }
    }

    let mut admins = Vec::new();
    let mut in_members = false;
    for line in admins_out.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----") {
            in_members = true;
            continue;
        }
        if trimmed.eq_ignore_ascii_case("The command completed successfully.") {
            break;
        }
        if in_members && !trimmed.is_empty() {
            admins.push(trimmed.to_string());
        }
    }

    if min_len.is_none() && admins.is_empty() {
        return CollectorResult::unknown(
            "identity_policy.users_and_password",
            CheckCategory::IdentityPolicy,
            "Unable to parse Windows account policy",
            "unrecognized_net_output",
            false,
        );
    }

    let policy_ok = min_len.unwrap_or(0) >= 8;
    let mut evidence = BTreeMap::new();
    evidence.insert("min_password_length".into(), serde_json::json!(min_len));
    evidence.insert("max_password_age".into(), serde_json::json!(max_age));
    evidence.insert("lockout_threshold".into(), serde_json::json!(lockout_threshold));
    evidence.insert("local_administrators".into(), serde_json::json!(admins));

    CollectorResult {
        check_id: "identity_policy.users_and_password".into(),
        category: CheckCategory::IdentityPolicy,
        status: if policy_ok { CheckStatus::Pass } else { CheckStatus::Fail },
        summary: format!(
            "Min password length {:?}, {} local administrator(s)",
            min_len,
            evidence["local_administrators"].as_array().map(|a| a.len()).unwrap_or(0)
        ),
        evidence,
        requires_elevation: false,
        collected_at: Timestamp::now(),
    }
}

/// Parse `netstat.exe -ano` output for listening sockets and owning PIDs.
pub fn parse_netstat_ano(output: &str) -> CollectorResult {
    let mut sockets = Vec::new();
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 5 && cols[0].eq_ignore_ascii_case("TCP") && cols[3].eq_ignore_ascii_case("LISTENING") {
            sockets.push(serde_json::json!({
                "proto": "TCP",
                "local_addr": cols[1],
                "pid": cols[4],
            }));
        } else if cols.len() >= 4 && cols[0].eq_ignore_ascii_case("UDP") {
            sockets.push(serde_json::json!({
                "proto": "UDP",
                "local_addr": cols[1],
                "pid": cols[3],
            }));
        }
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
        requires_elevation: false,
        collected_at: Timestamp::now(),
    }
}

/// Parse `reg.exe query` output for RDP (`fDenyTSConnections` and `UserAuthentication`).
pub fn parse_rdp_registry(ts_out: &str, nla_out: &str) -> CollectorResult {
    let mut rdp_disabled: Option<bool> = None;
    for line in ts_out.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("fDenyTSConnections") {
            rdp_disabled = Some(trimmed.ends_with("0x1") || trimmed.ends_with("1"));
        }
    }

    let mut nla_enabled: Option<bool> = None;
    for line in nla_out.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("UserAuthentication") {
            nla_enabled = Some(trimmed.ends_with("0x1") || trimmed.ends_with("1"));
        }
    }

    let Some(disabled) = rdp_disabled else {
        return CollectorResult::unknown(
            "remote_access.rdp",
            CheckCategory::RemoteAccess,
            "Unable to determine RDP state",
            "rdp_reg_missing",
            false,
        );
    };

    let status = if disabled || nla_enabled == Some(true) {
        CheckStatus::Pass
    } else {
        CheckStatus::Fail
    };

    let mut evidence = BTreeMap::new();
    evidence.insert("rdp_disabled".into(), serde_json::json!(disabled));
    evidence.insert("nla_enabled".into(), serde_json::json!(nla_enabled));

    CollectorResult {
        check_id: "remote_access.rdp".into(),
        category: CheckCategory::RemoteAccess,
        status,
        summary: if disabled {
            "RDP is disabled".into()
        } else if nla_enabled == Some(true) {
            "RDP is enabled with Network Level Authentication (NLA)".into()
        } else {
            "RDP is enabled without Network Level Authentication (NLA)".into()
        },
        evidence,
        requires_elevation: false,
        collected_at: Timestamp::now(),
    }
}
