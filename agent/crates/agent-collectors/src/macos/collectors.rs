use std::path::Path;

use agent_core::collector::{Collector, ToolError, run_fixed_tool};
use agent_core::protocol::{CheckCategory, CollectorResult, PackageInfo};

use super::parsers;

fn map_tool_err(check_id: &str, cat: CheckCategory, err: ToolError, elev: bool) -> CollectorResult {
    let reason = match err {
        ToolError::PermissionDenied(_) => "insufficient_privileges".to_string(),
        ToolError::NotFound(p) => format!("tool_not_found:{p}"),
        other => other.to_string(),
    };
    CollectorResult::unknown(
        check_id,
        cat,
        format!("Check {check_id} could not complete"),
        reason,
        elev,
    )
}

pub fn collect_macos_packages() -> Vec<PackageInfo> {
    let mut pkgs = Vec::new();
    if Path::new("/opt/homebrew/bin/brew").exists()
        && let Ok(out) = run_fixed_tool("/opt/homebrew/bin/brew", &["list", "--versions"])
    {
        pkgs.extend(parsers::parse_brew_list_versions(&out.stdout));
    } else if Path::new("/usr/local/bin/brew").exists()
        && let Ok(out) = run_fixed_tool("/usr/local/bin/brew", &["list", "--versions"])
    {
        pkgs.extend(parsers::parse_brew_list_versions(&out.stdout));
    }
    if Path::new("/usr/sbin/system_profiler").exists()
        && let Ok(out) = run_fixed_tool(
            "/usr/sbin/system_profiler",
            &["SPApplicationsDataType", "-json"],
        )
    {
        pkgs.extend(parsers::parse_system_profiler_apps(&out.stdout));
    }
    pkgs
}

pub struct MacOsUpdatesCollector;
impl Collector for MacOsUpdatesCollector {
    fn check_id(&self) -> &'static str {
        "updates.pending"
    }
    fn category(&self) -> CheckCategory {
        CheckCategory::Updates
    }
    fn collect(&self) -> CollectorResult {
        match run_fixed_tool("/usr/sbin/softwareupdate", &["--list", "--no-scan"]) {
            Ok(out) => parsers::parse_softwareupdate_list(&format!("{}\n{}", out.stdout, out.stderr)),
            Err(e) => map_tool_err(self.check_id(), self.category(), e, false),
        }
    }
}

pub struct MacOsFileVaultCollector;
impl Collector for MacOsFileVaultCollector {
    fn check_id(&self) -> &'static str {
        "disk_encryption.status"
    }
    fn category(&self) -> CheckCategory {
        CheckCategory::DiskEncryption
    }
    fn collect(&self) -> CollectorResult {
        match run_fixed_tool("/usr/bin/fdesetup", &["status"]) {
            Ok(out) => parsers::parse_fdesetup_status(&format!("{}\n{}", out.stdout, out.stderr)),
            Err(e) => map_tool_err(self.check_id(), self.category(), e, false),
        }
    }
}

pub struct MacOsFirewallCollector;
impl Collector for MacOsFirewallCollector {
    fn check_id(&self) -> &'static str {
        "endpoint_security.firewall"
    }
    fn category(&self) -> CheckCategory {
        CheckCategory::EndpointSecurity
    }
    fn collect(&self) -> CollectorResult {
        match run_fixed_tool(
            "/usr/libexec/ApplicationFirewall/socketfilterfw",
            &["--getglobalstate"],
        ) {
            Ok(out) => parsers::parse_socketfilterfw_state(&out.stdout),
            Err(e) => map_tool_err(self.check_id(), self.category(), e, false),
        }
    }
}

pub struct MacOsSipGatekeeperCollector;
impl Collector for MacOsSipGatekeeperCollector {
    fn check_id(&self) -> &'static str {
        "endpoint_security.sip_and_gatekeeper"
    }
    fn category(&self) -> CheckCategory {
        CheckCategory::EndpointSecurity
    }
    fn collect(&self) -> CollectorResult {
        let csr = match run_fixed_tool("/usr/bin/csrutil", &["status"]) {
            Ok(o) => o.stdout,
            Err(e) => return map_tool_err(self.check_id(), self.category(), e, false),
        };
        let spctl = match run_fixed_tool("/usr/sbin/spctl", &["--status"]) {
            Ok(o) => format!("{}\n{}", o.stdout, o.stderr),
            Err(e) => return map_tool_err(self.check_id(), self.category(), e, false),
        };
        parsers::parse_sip_and_gatekeeper(&csr, &spctl)
    }
}

pub struct MacOsAdminsCollector;
impl Collector for MacOsAdminsCollector {
    fn check_id(&self) -> &'static str {
        "identity_policy.local_admins"
    }
    fn category(&self) -> CheckCategory {
        CheckCategory::IdentityPolicy
    }
    fn collect(&self) -> CollectorResult {
        match run_fixed_tool("/usr/bin/dscl", &[".", "-read", "/Groups/admin", "GroupMembership"]) {
            Ok(out) => parsers::parse_dscl_admins(&out.stdout),
            Err(e) => map_tool_err(self.check_id(), self.category(), e, false),
        }
    }
}

pub struct MacOsNetworkServicesCollector;
impl Collector for MacOsNetworkServicesCollector {
    fn check_id(&self) -> &'static str {
        "network_services.listening_ports"
    }
    fn category(&self) -> CheckCategory {
        CheckCategory::NetworkServices
    }
    fn collect(&self) -> CollectorResult {
        match run_fixed_tool("/usr/sbin/lsof", &["-nP", "-iTCP", "-sTCP:LISTEN"]) {
            Ok(out) => parsers::parse_lsof_listening(&out.stdout),
            Err(e) => map_tool_err(self.check_id(), self.category(), e, false),
        }
    }
}

pub struct MacOsRemoteLoginCollector;
impl Collector for MacOsRemoteLoginCollector {
    fn check_id(&self) -> &'static str {
        "remote_access.ssh"
    }
    fn category(&self) -> CheckCategory {
        CheckCategory::RemoteAccess
    }
    fn collect(&self) -> CollectorResult {
        match run_fixed_tool("/usr/sbin/systemsetup", &["-getremotelogin"]) {
            Ok(out) => parsers::parse_systemsetup_remotelogin(&format!("{}\n{}", out.stdout, out.stderr)),
            Err(e) => map_tool_err(self.check_id(), self.category(), e, true),
        }
    }
}

pub fn macos_collectors() -> Vec<Box<dyn Collector>> {
    vec![
        Box::new(MacOsUpdatesCollector),
        Box::new(MacOsFileVaultCollector),
        Box::new(MacOsFirewallCollector),
        Box::new(MacOsSipGatekeeperCollector),
        Box::new(MacOsAdminsCollector),
        Box::new(MacOsNetworkServicesCollector),
        Box::new(MacOsRemoteLoginCollector),
    ]
}
