use std::fs;
use std::path::Path;

use agent_core::collector::{Collector, ToolError, run_fixed_tool};
use agent_core::protocol::{CheckCategory, CheckStatus, CollectorResult, PackageInfo};
use jiff::Timestamp;

use super::parsers;

pub fn collect_linux_packages() -> Vec<PackageInfo> {
    if Path::new("/usr/bin/dpkg-query").exists()
        && let Ok(out) = run_fixed_tool(
            "/usr/bin/dpkg-query",
            &["-W", "-f=${Package}\\t${Version}\\t${Architecture}\\n"],
        )
    {
        return parsers::parse_dpkg_query(&out.stdout);
    }
    if Path::new("/usr/bin/rpm").exists()
        && let Ok(out) = run_fixed_tool("/usr/bin/rpm", &["-qa", "--qf", "%{NAME}\\t%{EVR}\\t%{ARCH}\\n"])
    {
        return parsers::parse_rpm_qa(&out.stdout);
    }
    Vec::new()
}

fn map_tool_err(check_id: &str, cat: CheckCategory, err: ToolError, elev: bool) -> CollectorResult {
    let reason = match err {
        ToolError::PermissionDenied(_) => "insufficient_privileges".to_string(),
        ToolError::NotFound(p) => format!("tool_not_found:{p}"),
        other => other.to_string(),
    };
    CollectorResult::unknown(check_id, cat, format!("Check {check_id} could not complete"), reason, elev)
}

pub struct LinuxUpdatesCollector;
impl Collector for LinuxUpdatesCollector {
    fn check_id(&self) -> &'static str {
        "updates.pending"
    }
    fn category(&self) -> CheckCategory {
        CheckCategory::Updates
    }
    fn collect(&self) -> CollectorResult {
        if Path::new("/usr/bin/apt-get").exists() {
            return match run_fixed_tool("/usr/bin/apt-get", &["-s", "upgrade"]) {
                Ok(out) => parsers::parse_apt_simulated_upgrade(&out.stdout),
                Err(e) => map_tool_err(self.check_id(), self.category(), e, false),
            };
        }
        CollectorResult::unknown(
            self.check_id(),
            self.category(),
            "No supported package update checker found",
            "tool_not_found",
            false,
        )
    }
}

pub struct LinuxLuksCollector;
impl Collector for LinuxLuksCollector {
    fn check_id(&self) -> &'static str {
        "disk_encryption.status"
    }
    fn category(&self) -> CheckCategory {
        CheckCategory::DiskEncryption
    }
    fn collect(&self) -> CollectorResult {
        match run_fixed_tool("/usr/bin/lsblk", &["-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT"]) {
            Ok(out) => parsers::parse_lsblk_luks(&out.stdout),
            Err(e) => map_tool_err(self.check_id(), self.category(), e, false),
        }
    }
}

pub struct LinuxFirewallCollector;
impl Collector for LinuxFirewallCollector {
    fn check_id(&self) -> &'static str {
        "endpoint_security.firewall"
    }
    fn category(&self) -> CheckCategory {
        CheckCategory::EndpointSecurity
    }
    fn collect(&self) -> CollectorResult {
        if Path::new("/usr/sbin/ufw").exists() {
            return match run_fixed_tool("/usr/sbin/ufw", &["status"]) {
                Ok(out) => parsers::parse_ufw_status(&out.stdout),
                Err(e) => map_tool_err(self.check_id(), self.category(), e, true),
            };
        }
        CollectorResult::unknown(
            self.check_id(),
            self.category(),
            "No supported firewall CLI found",
            "tool_not_found",
            true,
        )
    }
}

pub struct LinuxSecureBootCollector;
impl Collector for LinuxSecureBootCollector {
    fn check_id(&self) -> &'static str {
        "endpoint_security.secure_boot"
    }
    fn category(&self) -> CheckCategory {
        CheckCategory::EndpointSecurity
    }
    fn collect(&self) -> CollectorResult {
        if Path::new("/usr/bin/mokutil").exists() {
            return match run_fixed_tool("/usr/bin/mokutil", &["--sb-state"]) {
                Ok(out) => parsers::parse_mokutil_sb_state(&format!("{}\n{}", out.stdout, out.stderr)),
                Err(e) => map_tool_err(self.check_id(), self.category(), e, false),
            };
        }
        CollectorResult::unknown(
            self.check_id(),
            self.category(),
            "mokutil not installed",
            "tool_not_found:/usr/bin/mokutil",
            false,
        )
    }
}

pub struct LinuxIdentityPolicyCollector;
impl Collector for LinuxIdentityPolicyCollector {
    fn check_id(&self) -> &'static str {
        "identity_policy.users_and_password"
    }
    fn category(&self) -> CheckCategory {
        CheckCategory::IdentityPolicy
    }
    fn collect(&self) -> CollectorResult {
        let passwd = match fs::read_to_string("/etc/passwd") {
            Ok(s) => s,
            Err(e) => {
                return CollectorResult::unknown(
                    self.check_id(),
                    self.category(),
                    "Unable to read /etc/passwd",
                    e.to_string(),
                    false,
                );
            }
        };
        let group = fs::read_to_string("/etc/group").unwrap_or_default();
        let login_defs = fs::read_to_string("/etc/login.defs").unwrap_or_default();
        parsers::parse_identity_policy(&passwd, &group, &login_defs)
    }
}

pub struct LinuxNetworkServicesCollector;
impl Collector for LinuxNetworkServicesCollector {
    fn check_id(&self) -> &'static str {
        "network_services.listening_ports"
    }
    fn category(&self) -> CheckCategory {
        CheckCategory::NetworkServices
    }
    fn collect(&self) -> CollectorResult {
        match run_fixed_tool("/usr/bin/ss", &["-tulnp"]) {
            Ok(out) => parsers::parse_ss_listening(&out.stdout),
            Err(e) => map_tool_err(self.check_id(), self.category(), e, true),
        }
    }
}

pub struct LinuxSshCollector;
impl Collector for LinuxSshCollector {
    fn check_id(&self) -> &'static str {
        "remote_access.ssh"
    }
    fn category(&self) -> CheckCategory {
        CheckCategory::RemoteAccess
    }
    fn collect(&self) -> CollectorResult {
        let path = Path::new("/etc/ssh/sshd_config");
        if !path.exists() {
            return CollectorResult {
                check_id: self.check_id().into(),
                category: self.category(),
                status: CheckStatus::NotApplicable,
                summary: "OpenSSH server configuration not present".into(),
                evidence: Default::default(),
                requires_elevation: false,
                collected_at: Timestamp::now(),
            };
        }
        match fs::read_to_string(path) {
            Ok(content) => parsers::parse_sshd_config(&content),
            Err(e) => CollectorResult::unknown(
                self.check_id(),
                self.category(),
                "Cannot read /etc/ssh/sshd_config",
                e.to_string(),
                true,
            ),
        }
    }
}

pub fn linux_collectors() -> Vec<Box<dyn Collector>> {
    vec![
        Box::new(LinuxUpdatesCollector),
        Box::new(LinuxLuksCollector),
        Box::new(LinuxFirewallCollector),
        Box::new(LinuxSecureBootCollector),
        Box::new(LinuxIdentityPolicyCollector),
        Box::new(LinuxNetworkServicesCollector),
        Box::new(LinuxSshCollector),
    ]
}
