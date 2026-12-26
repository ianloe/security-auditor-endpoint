use agent_collectors::windows::parsers::*;
use agent_core::protocol::CheckStatus;

#[test]
fn test_windows_uninstall_reg_and_qfe() {
    let reg_out = "\
HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Git_is1
    DisplayName    REG_SZ    Git
    DisplayVersion    REG_SZ    2.47.1

HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\EmptyKey
";
    let pkgs = parse_windows_uninstall_reg(reg_out);
    assert_eq!(pkgs.len(), 1);
    assert_eq!(pkgs[0].name, "Git");
    assert_eq!(pkgs[0].version, "2.47.1");
    assert_eq!(pkgs[0].source, "windows_uninstall");

    let qfe_csv = "Node,Description,HotFixID,InstalledOn\r\nWIN11,Security Update,KB5048685,12/10/2026\r\n";
    let qfe_res = parse_windows_qfe_csv(qfe_csv);
    assert_eq!(qfe_res.status, CheckStatus::Pass);
    assert_eq!(qfe_res.evidence["installed_kb_count"], 1);
}

#[test]
fn test_bitlocker_firewall_and_secure_boot() {
    let bde_on = "\
Volume C: [OS]
    Percentage Encrypted: 100.0%
    Protection Status:    Protection On
";
    assert_eq!(parse_manage_bde_status(bde_on).status, CheckStatus::Pass);

    let bde_off = "    Protection Status:    Protection Off\n";
    assert_eq!(parse_manage_bde_status(bde_off).status, CheckStatus::Fail);
    assert_eq!(parse_manage_bde_status("Access is denied.").status, CheckStatus::Unknown);

    let fw_on = "\
Domain Profile Settings:
State                                 ON
Private Profile Settings:
State                                 ON
Public Profile Settings:
State                                 ON
";
    assert_eq!(parse_netsh_firewall(fw_on).status, CheckStatus::Pass);

    let fw_off = "Domain Profile Settings:\nState                                 OFF\n";
    assert_eq!(parse_netsh_firewall(fw_off).status, CheckStatus::Fail);

    let sb_on = "    UEFISecureBootEnabled    REG_DWORD    0x1\n";
    assert_eq!(parse_windows_secure_boot_reg(sb_on).status, CheckStatus::Pass);
    let sb_off = "    UEFISecureBootEnabled    REG_DWORD    0x0\n";
    assert_eq!(parse_windows_secure_boot_reg(sb_off).status, CheckStatus::Fail);
}

#[test]
fn test_net_accounts_netstat_and_rdp() {
    let acc = "\
Minimum password length:                                  12
Maximum password age (days):                              90
Lockout threshold:                                        5
";
    let admins = "\
Members

-------------------------------------------------------------------------------
Administrator
localadmin
The command completed successfully.
";
    let id_res = parse_net_accounts_and_admins(acc, admins);
    assert_eq!(id_res.status, CheckStatus::Pass);
    assert_eq!(id_res.evidence["min_password_length"], 12);

    let netstat = "\
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       912
  UDP    0.0.0.0:5353           *:*                                    1420
";
    let ns_res = parse_netstat_ano(netstat);
    assert_eq!(ns_res.status, CheckStatus::Pass);
    assert_eq!(ns_res.evidence["listening_count"], 2);

    let rdp_disabled = "    fDenyTSConnections    REG_DWORD    0x1\n";
    assert_eq!(parse_rdp_registry(rdp_disabled, "").status, CheckStatus::Pass);

    let rdp_enabled_no_nla = "    fDenyTSConnections    REG_DWORD    0x0\n";
    let nla_off = "    UserAuthentication    REG_DWORD    0x0\n";
    assert_eq!(parse_rdp_registry(rdp_enabled_no_nla, nla_off).status, CheckStatus::Fail);
}
