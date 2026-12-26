use agent_collectors::macos::parsers::*;
use agent_core::protocol::CheckStatus;

#[test]
fn test_macos_apps_and_brew() {
    let sp_json = r#"{
        "SPApplicationsDataType": [
            {"_name": "Safari", "version": "18.2", "arch_kind": "arch_arm_i64"}
        ]
    }"#;
    let apps = parse_system_profiler_apps(sp_json);
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].name, "Safari");
    assert_eq!(apps[0].source, "macos_app");

    let brew_out = "git 2.47.1\nopenssl@3 3.4.0\n";
    let brews = parse_brew_list_versions(brew_out);
    assert_eq!(brews.len(), 2);
    assert_eq!(brews[0].source, "homebrew");
}

#[test]
fn test_softwareupdate_filevault_firewall_and_sip() {
    assert_eq!(
        parse_softwareupdate_list("Software Update Tool\nNo new software available.\n").status,
        CheckStatus::Pass
    );
    assert_eq!(
        parse_softwareupdate_list("* Label: macOS Sequoia 15.3-24D60\n").status,
        CheckStatus::Fail
    );

    assert_eq!(parse_fdesetup_status("FileVault is On.\n").status, CheckStatus::Pass);
    assert_eq!(parse_fdesetup_status("FileVault is Off.\n").status, CheckStatus::Fail);

    assert_eq!(
        parse_socketfilterfw_state("Firewall is enabled. (State = 1)").status,
        CheckStatus::Pass
    );
    assert_eq!(
        parse_socketfilterfw_state("Firewall is disabled. (State = 0)").status,
        CheckStatus::Fail
    );

    assert_eq!(
        parse_sip_and_gatekeeper(
            "System Integrity Protection status: enabled.",
            "assessments enabled"
        )
        .status,
        CheckStatus::Pass
    );
    assert_eq!(
        parse_sip_and_gatekeeper(
            "System Integrity Protection status: disabled.",
            "assessments enabled"
        )
        .status,
        CheckStatus::Fail
    );
}

#[test]
fn test_dscl_lsof_and_remotelogin() {
    let dscl = "GroupMembership: root ianloe\n";
    let admins = parse_dscl_admins(dscl);
    assert_eq!(admins.status, CheckStatus::Pass);
    assert_eq!(admins.evidence["admin_count"], 2);

    let lsof = "\
COMMAND   PID   USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
rapportd  512 ianloe    4u  IPv4 0x1234      0t0  TCP *:51234 (LISTEN)
";
    let net = parse_lsof_listening(lsof);
    assert_eq!(net.status, CheckStatus::Pass);
    assert_eq!(net.evidence["listening_count"], 1);

    assert_eq!(
        parse_systemsetup_remotelogin("Remote Login: Off\n").status,
        CheckStatus::Pass
    );
    assert_eq!(
        parse_systemsetup_remotelogin("Remote Login: On\n").status,
        CheckStatus::Fail
    );
    assert_eq!(
        parse_systemsetup_remotelogin("You need administrator access to run this tool.").status,
        CheckStatus::Unknown
    );
}
