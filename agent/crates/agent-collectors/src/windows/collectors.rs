use agent_core::collector::{Collector, ToolError, run_fixed_tool};
use agent_core::protocol::{CheckCategory, CollectorResult, PackageInfo};

use super::parsers;

const REG_EXE: &str = r"C:\Windows\System32\reg.exe";
const WMIC_EXE: &str = r"C:\Windows\System32\wbem\WMIC.exe";
const MANAGE_BDE_EXE: &str = r"C:\Windows\System32\manage-bde.exe";
const NETSH_EXE: &str = r"C:\Windows\System32\netsh.exe";
const NET_EXE: &str = r"C:\Windows\System32\net.exe";
const NETSTAT_EXE: &str = r"C:\Windows\System32\netstat.exe";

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

pub fn collect_windows_packages() -> Vec<PackageInfo> {
    if let Ok(out) = run_fixed_tool(
        REG_EXE,
        &[
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            "/s",
        ],
    ) {
        return parsers::parse_windows_uninstall_reg(&out.stdout);
    }
    Vec::new()
}

pub struct WindowsUpdatesCollector;
impl Collector for WindowsUpdatesCollector {
    fn check_id(&self) -> &'static str {
        "updates.pending"
    }
    fn category(&self) -> CheckCategory {
        CheckCategory::Updates
    }
    fn collect(&self) -> CollectorResult {
        match run_fixed_tool(WMIC_EXE, &["qfe", "list", "brief", "/format:csv"]) {
            Ok(out) => parsers::parse_windows_qfe_csv(&out.stdout),
            Err(e) => map_tool_err(self.check_id(), self.category(), e, false),
        }
    }
}

pub struct WindowsBitLockerCollector;
impl Collector for WindowsBitLockerCollector {
    fn check_id(&self) -> &'static str {
        "disk_encryption.status"
    }
    fn category(&self) -> CheckCategory {
        CheckCategory::DiskEncryption
    }
    fn collect(&self) -> CollectorResult {
        match run_fixed_tool(MANAGE_BDE_EXE, &["-status", "C:"]) {
            Ok(out) => parsers::parse_manage_bde_status(&out.stdout),
            Err(e) => map_tool_err(self.check_id(), self.category(), e, true),
        }
    }
}

pub struct WindowsFirewallCollector;
impl Collector for WindowsFirewallCollector {
    fn check_id(&self) -> &'static str {
        "endpoint_security.firewall"
    }
    fn category(&self) -> CheckCategory {
        CheckCategory::EndpointSecurity
    }
    fn collect(&self) -> CollectorResult {
        match run_fixed_tool(NETSH_EXE, &["advfirewall", "show", "allprofiles", "state"]) {
            Ok(out) => parsers::parse_netsh_firewall(&out.stdout),
            Err(e) => map_tool_err(self.check_id(), self.category(), e, false),
        }
    }
}

pub struct WindowsSecureBootCollector;
impl Collector for WindowsSecureBootCollector {
    fn check_id(&self) -> &'static str {
        "endpoint_security.secure_boot"
    }
    fn category(&self) -> CheckCategory {
        CheckCategory::EndpointSecurity
    }
    fn collect(&self) -> CollectorResult {
        match run_fixed_tool(
            REG_EXE,
            &[
                "query",
                r"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State",
                "/v",
                "UEFISecureBootEnabled",
            ],
        ) {
            Ok(out) => parsers::parse_windows_secure_boot_reg(&out.stdout),
            Err(e) => map_tool_err(self.check_id(), self.category(), e, false),
        }
    }
}

pub struct WindowsIdentityPolicyCollector;
impl Collector for WindowsIdentityPolicyCollector {
    fn check_id(&self) -> &'static str {
        "identity_policy.users_and_password"
    }
    fn category(&self) -> CheckCategory {
        CheckCategory::IdentityPolicy
    }
    fn collect(&self) -> CollectorResult {
        let accounts = match run_fixed_tool(NET_EXE, &["accounts"]) {
            Ok(o) => o.stdout,
            Err(e) => return map_tool_err(self.check_id(), self.category(), e, false),
        };
        let admins = match run_fixed_tool(NET_EXE, &["localgroup", "Administrators"]) {
            Ok(o) => o.stdout,
            Err(e) => return map_tool_err(self.check_id(), self.category(), e, false),
        };
        parsers::parse_net_accounts_and_admins(&accounts, &admins)
    }
}

pub struct WindowsNetworkServicesCollector;
impl Collector for WindowsNetworkServicesCollector {
    fn check_id(&self) -> &'static str {
        "network_services.listening_ports"
    }
    fn category(&self) -> CheckCategory {
        CheckCategory::NetworkServices
    }
    fn collect(&self) -> CollectorResult {
        match run_fixed_tool(NETSTAT_EXE, &["-ano"]) {
            Ok(out) => parsers::parse_netstat_ano(&out.stdout),
            Err(e) => map_tool_err(self.check_id(), self.category(), e, false),
        }
    }
}

pub struct WindowsRdpCollector;
impl Collector for WindowsRdpCollector {
    fn check_id(&self) -> &'static str {
        "remote_access.rdp"
    }
    fn category(&self) -> CheckCategory {
        CheckCategory::RemoteAccess
    }
    fn collect(&self) -> CollectorResult {
        let ts = match run_fixed_tool(
            REG_EXE,
            &[
                "query",
                r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server",
                "/v",
                "fDenyTSConnections",
            ],
        ) {
            Ok(o) => o.stdout,
            Err(e) => return map_tool_err(self.check_id(), self.category(), e, false),
        };
        let nla = run_fixed_tool(
            REG_EXE,
            &[
                "query",
                r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
                "/v",
                "UserAuthentication",
            ],
        )
        .map(|o| o.stdout)
        .unwrap_or_default();
        parsers::parse_rdp_registry(&ts, &nla)
    }
}

pub fn windows_collectors() -> Vec<Box<dyn Collector>> {
    vec![
        Box::new(WindowsUpdatesCollector),
        Box::new(WindowsBitLockerCollector),
        Box::new(WindowsFirewallCollector),
        Box::new(WindowsSecureBootCollector),
        Box::new(WindowsIdentityPolicyCollector),
        Box::new(WindowsNetworkServicesCollector),
        Box::new(WindowsRdpCollector),
    ]
}
