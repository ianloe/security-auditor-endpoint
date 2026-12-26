#![no_main]

use agent_collectors::{linux, macos, windows};
use agent_core::protocol::{CheckStatus, PolicyConfigPayload, validate_policy_config};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = linux::parsers::parse_dpkg_query(s);
        let _ = linux::parsers::parse_rpm_qa(s);
        let _ = linux::parsers::parse_apt_simulated_upgrade(s);
        let r1 = linux::parsers::parse_lsblk_luks(s);
        let r2 = linux::parsers::parse_ufw_status(s);
        let r3 = linux::parsers::parse_mokutil_sb_state(s);
        let _ = linux::parsers::parse_identity_policy(s, s, s);
        let _ = linux::parsers::parse_ss_listening(s);
        let _ = linux::parsers::parse_sshd_config(s);

        let _ = windows::parsers::parse_windows_uninstall_reg(s);
        let r4 = windows::parsers::parse_windows_qfe_csv(s);
        let r5 = windows::parsers::parse_manage_bde_status(s);
        let r6 = windows::parsers::parse_netsh_firewall(s);
        let r7 = windows::parsers::parse_windows_secure_boot_reg(s);
        let r8 = windows::parsers::parse_net_accounts_and_admins(s, s);
        let _ = windows::parsers::parse_netstat_ano(s);
        let r9 = windows::parsers::parse_rdp_registry(s, s);

        let _ = macos::parsers::parse_system_profiler_apps(s);
        let _ = macos::parsers::parse_brew_list_versions(s);
        let r10 = macos::parsers::parse_softwareupdate_list(s);
        let r11 = macos::parsers::parse_fdesetup_status(s);
        let r12 = macos::parsers::parse_socketfilterfw_state(s);
        let r13 = macos::parsers::parse_sip_and_gatekeeper(s, s);
        let r14 = macos::parsers::parse_dscl_admins(s);
        let _ = macos::parsers::parse_lsof_listening(s);
        let r15 = macos::parsers::parse_systemsetup_remotelogin(s);

        // Never panic; malformed input must not crash.
        for r in [r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11, r12, r13, r14, r15] {
            let _ = matches!(
                r.status,
                CheckStatus::Pass | CheckStatus::Fail | CheckStatus::NotApplicable | CheckStatus::Unknown
            );
        }

        if let Ok(cfg) = serde_json::from_str::<PolicyConfigPayload>(s) {
            let _ = validate_policy_config(&cfg);
        }
    }
});
