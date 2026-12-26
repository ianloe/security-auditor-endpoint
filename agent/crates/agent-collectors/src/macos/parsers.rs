use std::collections::BTreeMap;

use agent_core::protocol::{CheckCategory, CheckStatus, CollectorResult, PackageInfo};
use jiff::Timestamp;
use serde::Deserialize;

#[derive(Deserialize)]
struct SpAppsRoot {
    #[serde(rename = "SPApplicationsDataType", default)]
    apps: Vec<SpApp>,
}

#[derive(Deserialize)]
struct SpApp {
    #[serde(rename = "_name")]
    name: Option<String>,
    version: Option<String>,
    arch_kind: Option<String>,
}

pub fn parse_system_profiler_apps(json_str: &str) -> Vec<PackageInfo> {
    let Ok(parsed) = serde_json::from_str::<SpAppsRoot>(json_str) else {
        return Vec::new();
    };
    parsed
        .apps
        .into_iter()
        .filter_map(|a| {
            let name = a.name?.trim().to_string();
            let version = a.version.unwrap_or_else(|| "unknown".to_string());
            if name.is_empty() {
                return None;
            }
            Some(PackageInfo {
                name,
                version,
                source: "macos_app".to_string(),
                arch: a.arch_kind,
            })
        })
        .collect()
}

pub fn parse_brew_list_versions(output: &str) -> Vec<PackageInfo> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let name = parts.next()?.trim();
            let version = parts.next()?.trim();
            if name.is_empty() || version.is_empty() {
                return None;
            }
            Some(PackageInfo {
                name: name.to_string(),
                version: version.to_string(),
                source: "homebrew".to_string(),
                arch: None,
            })
        })
        .collect()
}

pub fn parse_softwareupdate_list(output: &str) -> CollectorResult {
    let low = output.to_ascii_lowercase();
    if low.contains("no new software available") {
        let mut evidence = BTreeMap::new();
        evidence.insert("pending_count".into(), serde_json::json!(0));
        return CollectorResult {
            check_id: "updates.pending".into(),
            category: CheckCategory::Updates,
            status: CheckStatus::Pass,
            summary: "No pending macOS software updates".into(),
            evidence,
            requires_elevation: false,
            collected_at: Timestamp::now(),
        };
    }

    let pending: Vec<String> = output
        .lines()
        .filter_map(|l| {
            let trimmed = l.trim();
            if trimmed.starts_with("* Label:") || trimmed.starts_with("- ") {
                Some(trimmed.to_string())
            } else {
                None
            }
        })
        .collect();

    if pending.is_empty() {
        return CollectorResult::unknown(
            "updates.pending",
            CheckCategory::Updates,
            "Unable to determine macOS pending updates",
            "unrecognized_softwareupdate_output",
            false,
        );
    }

    let mut evidence = BTreeMap::new();
    evidence.insert("pending_count".into(), serde_json::json!(pending.len()));
    evidence.insert("updates".into(), serde_json::json!(pending));
    CollectorResult {
        check_id: "updates.pending".into(),
        category: CheckCategory::Updates,
        status: CheckStatus::Fail,
        summary: format!("{} pending macOS update(s)", evidence["pending_count"]),
        evidence,
        requires_elevation: false,
        collected_at: Timestamp::now(),
    }
}

pub fn parse_fdesetup_status(output: &str) -> CollectorResult {
    let low = output.to_ascii_lowercase();
    let on = low.contains("filevault is on");
    let off = low.contains("filevault is off");
    if !on && !off {
        return CollectorResult::unknown(
            "disk_encryption.status",
            CheckCategory::DiskEncryption,
            "Unable to determine FileVault status",
            "unrecognized_fdesetup_output",
            false,
        );
    }
    let mut evidence = BTreeMap::new();
    evidence.insert("method".into(), serde_json::json!("FileVault"));
    evidence.insert("enabled".into(), serde_json::json!(on));
    CollectorResult {
        check_id: "disk_encryption.status".into(),
        category: CheckCategory::DiskEncryption,
        status: if on { CheckStatus::Pass } else { CheckStatus::Fail },
        summary: if on {
            "FileVault disk encryption is On".into()
        } else {
            "FileVault disk encryption is Off".into()
        },
        evidence,
        requires_elevation: false,
        collected_at: Timestamp::now(),
    }
}

pub fn parse_socketfilterfw_state(output: &str) -> CollectorResult {
    let low = output.to_ascii_lowercase();
    let enabled = low.contains("firewall is enabled");
    let disabled = low.contains("firewall is disabled");
    if !enabled && !disabled {
        return CollectorResult::unknown(
            "endpoint_security.firewall",
            CheckCategory::EndpointSecurity,
            "Unable to determine macOS Application Firewall state",
            "unrecognized_socketfilterfw_output",
            false,
        );
    }
    let mut evidence = BTreeMap::new();
    evidence.insert("firewall".into(), serde_json::json!("socketfilterfw"));
    evidence.insert("enabled".into(), serde_json::json!(enabled));
    CollectorResult {
        check_id: "endpoint_security.firewall".into(),
        category: CheckCategory::EndpointSecurity,
        status: if enabled { CheckStatus::Pass } else { CheckStatus::Fail },
        summary: if enabled {
            "macOS Application Firewall is enabled".into()
        } else {
            "macOS Application Firewall is disabled".into()
        },
        evidence,
        requires_elevation: false,
        collected_at: Timestamp::now(),
    }
}

pub fn parse_sip_and_gatekeeper(csrutil_out: &str, spctl_out: &str) -> CollectorResult {
    let sip_low = csrutil_out.to_ascii_lowercase();
    let sip_on = if sip_low.contains("status: enabled") {
        Some(true)
    } else if sip_low.contains("status: disabled") {
        Some(false)
    } else {
        None
    };

    let gk_low = spctl_out.to_ascii_lowercase();
    let gk_on = if gk_low.contains("assessments enabled") {
        Some(true)
    } else if gk_low.contains("assessments disabled") {
        Some(false)
    } else {
        None
    };

    let (Some(sip), Some(gk)) = (sip_on, gk_on) else {
        return CollectorResult::unknown(
            "endpoint_security.sip_and_gatekeeper",
            CheckCategory::EndpointSecurity,
            "Unable to determine SIP or Gatekeeper state",
            "unrecognized_csrutil_or_spctl_output",
            false,
        );
    };

    let mut evidence = BTreeMap::new();
    evidence.insert("sip_enabled".into(), serde_json::json!(sip));
    evidence.insert("gatekeeper_enabled".into(), serde_json::json!(gk));
    let pass = sip && gk;
    CollectorResult {
        check_id: "endpoint_security.sip_and_gatekeeper".into(),
        category: CheckCategory::EndpointSecurity,
        status: if pass { CheckStatus::Pass } else { CheckStatus::Fail },
        summary: if pass {
            "SIP and Gatekeeper are both enabled".into()
        } else {
            "SIP or Gatekeeper is disabled".into()
        },
        evidence,
        requires_elevation: false,
        collected_at: Timestamp::now(),
    }
}

pub fn parse_dscl_admins(output: &str) -> CollectorResult {
    let members_line = output
        .lines()
        .find_map(|l| l.strip_prefix("GroupMembership:"))
        .unwrap_or("")
        .trim();
    if members_line.is_empty() {
        return CollectorResult::unknown(
            "identity_policy.local_admins",
            CheckCategory::IdentityPolicy,
            "Unable to parse macOS admin group membership",
            "unrecognized_dscl_output",
            false,
        );
    }
    let admins: Vec<String> = members_line
        .split_whitespace()
        .map(|s| s.to_string())
        .collect();
    let mut evidence = BTreeMap::new();
    evidence.insert("admin_count".into(), serde_json::json!(admins.len()));
    evidence.insert("admins".into(), serde_json::json!(admins));
    CollectorResult {
        check_id: "identity_policy.local_admins".into(),
        category: CheckCategory::IdentityPolicy,
        status: CheckStatus::Pass,
        summary: format!("Observed {} local administrator(s)", evidence["admin_count"]),
        evidence,
        requires_elevation: false,
        collected_at: Timestamp::now(),
    }
}

pub fn parse_lsof_listening(output: &str) -> CollectorResult {
    let mut sockets = Vec::new();
    for line in output.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let cmd = cols[0];
        let pid = cols[1];
        let name = cols[8];
        sockets.push(serde_json::json!({
            "process": cmd,
            "pid": pid,
            "local_addr": name,
        }));
    }
    let mut evidence = BTreeMap::new();
    evidence.insert("listening_count".into(), serde_json::json!(sockets.len()));
    evidence.insert("sockets".into(), serde_json::json!(sockets));
    CollectorResult {
        check_id: "network_services.listening_ports".into(),
        category: CheckCategory::NetworkServices,
        status: CheckStatus::Pass,
        summary: format!("Observed {} listening TCP socket(s)", evidence["listening_count"]),
        evidence,
        requires_elevation: false,
        collected_at: Timestamp::now(),
    }
}

pub fn parse_systemsetup_remotelogin(output: &str) -> CollectorResult {
    let low = output.to_ascii_lowercase();
    if low.contains("remote login: off") {
        let mut evidence = BTreeMap::new();
        evidence.insert("ssh_enabled".into(), serde_json::json!(false));
        return CollectorResult {
            check_id: "remote_access.ssh".into(),
            category: CheckCategory::RemoteAccess,
            status: CheckStatus::Pass,
            summary: "macOS Remote Login (SSH) is Off".into(),
            evidence,
            requires_elevation: true,
            collected_at: Timestamp::now(),
        };
    }
    if low.contains("remote login: on") {
        let mut evidence = BTreeMap::new();
        evidence.insert("ssh_enabled".into(), serde_json::json!(true));
        return CollectorResult {
            check_id: "remote_access.ssh".into(),
            category: CheckCategory::RemoteAccess,
            status: CheckStatus::Fail,
            summary: "macOS Remote Login (SSH) is On".into(),
            evidence,
            requires_elevation: true,
            collected_at: Timestamp::now(),
        };
    }
    CollectorResult::unknown(
        "remote_access.ssh",
        CheckCategory::RemoteAccess,
        "Unable to determine macOS Remote Login state",
        "insufficient_privileges_or_unrecognized",
        true,
    )
}
