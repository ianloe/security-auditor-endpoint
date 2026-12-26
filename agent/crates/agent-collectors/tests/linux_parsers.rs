use agent_collectors::linux::parsers::*;
use agent_core::protocol::CheckStatus;

#[test]
fn test_dpkg_and_rpm_parsers() {
    let dpkg_out = "bash\t5.2.21-2ubuntu4\tamd64\nopenssl\t3.0.13-0ubuntu3.4\tamd64\n";
    let pkgs = parse_dpkg_query(dpkg_out);
    assert_eq!(pkgs.len(), 2);
    assert_eq!(pkgs[0].name, "bash");
    assert_eq!(pkgs[0].source, "dpkg");

    let rpm_out = "glibc\t2.39-22.el9\tx86_64\n";
    let rpm_pkgs = parse_rpm_qa(rpm_out);
    assert_eq!(rpm_pkgs.len(), 1);
    assert_eq!(rpm_pkgs[0].source, "rpm");
}

#[test]
fn test_apt_pending_updates() {
    let apt_out = "\
Inst libssl3 [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])
Inst curl [8.5.0-2ubuntu10.1] (8.5.0-2ubuntu10.4 Ubuntu:24.04/noble-updates [amd64])
";
    let res = parse_apt_simulated_upgrade(apt_out);
    assert_eq!(res.status, CheckStatus::Fail);
    assert_eq!(res.evidence["pending_security"], 1);
    assert_eq!(res.evidence["pending_total"], 2);
}

#[test]
fn test_lsblk_luks_encrypted_and_unencrypted() {
    let encrypted = r#"{
        "blockdevices": [{
            "name": "nvme0n1", "type": "disk", "fstype": null, "mountpoint": null,
            "children": [{
                "name": "nvme0n1p3", "type": "part", "fstype": "crypto_LUKS", "mountpoint": null,
                "children": [{"name": "dm-0", "type": "crypt", "fstype": "ext4", "mountpoint": "/"}]
            }]
        }]
    }"#;
    assert_eq!(parse_lsblk_luks(encrypted).status, CheckStatus::Pass);

    let plain = r#"{"blockdevices":[{"name":"sda1","type":"part","fstype":"ext4","mountpoint":"/"}]}"#;
    assert_eq!(parse_lsblk_luks(plain).status, CheckStatus::Fail);

    // Malformed JSON must return Unknown, never Pass
    assert_eq!(parse_lsblk_luks("not-json").status, CheckStatus::Unknown);
}

#[test]
fn test_ufw_and_secure_boot_parsers() {
    assert_eq!(parse_ufw_status("Status: active\n").status, CheckStatus::Pass);
    assert_eq!(parse_ufw_status("Status: inactive\n").status, CheckStatus::Fail);
    assert_eq!(parse_ufw_status("ERROR: you need to be root").status, CheckStatus::Unknown);

    assert_eq!(parse_mokutil_sb_state("SecureBoot enabled").status, CheckStatus::Pass);
    assert_eq!(parse_mokutil_sb_state("SecureBoot disabled").status, CheckStatus::Fail);
    assert_eq!(
        parse_mokutil_sb_state("EFI variables are not supported on this system").status,
        CheckStatus::NotApplicable
    );
}

#[test]
fn test_identity_policy_and_sshd() {
    let passwd = "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n";
    let group = "sudo:x:27:alice\n";
    let login_defs = "PASS_MAX_DAYS\t90\n";
    let id_res = parse_identity_policy(passwd, group, login_defs);
    assert_eq!(id_res.status, CheckStatus::Pass);

    let bad_passwd = "root:x:0:0::/root:/bin/bash\nbackdoor:x:0:0::/:/bin/sh\n";
    assert_eq!(
        parse_identity_policy(bad_passwd, group, login_defs).status,
        CheckStatus::Fail
    );

    let sshd_ok = "PermitRootLogin prohibit-password\nPasswordAuthentication no\n";
    assert_eq!(parse_sshd_config(sshd_ok).status, CheckStatus::Pass);

    let sshd_bad = "PermitRootLogin yes\nPasswordAuthentication yes\n";
    assert_eq!(parse_sshd_config(sshd_bad).status, CheckStatus::Fail);
}

#[test]
fn test_ss_listening_parser() {
    let ss_out = "\
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      128    127.0.0.1:5432     0.0.0.0:*         users:((\"postgres\",pid=102,fd=5))
";
    let res = parse_ss_listening(ss_out);
    assert_eq!(res.status, CheckStatus::Pass);
    assert_eq!(res.evidence["listening_count"], 1);
}
