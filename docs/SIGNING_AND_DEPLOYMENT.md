# Signing & Deployment Guide

## 1. Key Hierarchy
1. **Internal CA (`ca.pem` / `ca.key`)**: Signs agent mTLS client certificates (`90`-day TTL, rotated automatically via `/api/v1/agents/rotate`). Pin `ca.pem` in the agent deployment.
2. **Policy Config Signing Key (Ed25519)**: Held by the Internal Security Auditor server; signs `SignedPolicyConfig` payloads (`config_version` monotonic).
3. **Release Update Signing Key (Ed25519, offline/HSM)**: Signs `SignedUpdateManifest` (`monotonic_build` strictly increasing). Never store the private release key on the auditor server.

## 2. Silent Mass Deployment

### Linux (`.deb` / `.rpm`)
```bash
# Build with nfpm (x86_64 or arm64)
ARCH=amd64 RUST_TARGET=x86_64-unknown-linux-gnu nfpm package -f packaging/linux/nfpm.yaml -p deb
ARCH=arm64 RUST_TARGET=aarch64-unknown-linux-gnu nfpm package -f packaging/linux/nfpm.yaml -p rpm

# Silent install & enrol
sudo DEBIAN_FRONTEND=noninteractive dpkg -i sec-audit-agent_0.1.0_amd64.deb
sudo sec-audit-agent enrol --server-url https://auditor.internal --token "$ENROL_TOKEN" --ca-cert /etc/sec-audit/ca.pem

# Clean uninstall
sudo dpkg -P sec-audit-agent
```

### macOS (`.pkg`)
```bash
# Sign & notarize
MACOS_INSTALLER_SIGN_IDENTITY="Developer ID Installer: ..." \
MACOS_NOTARY_PROFILE="notary-profile" \
./packaging/macos/build-pkg.sh 0.1.0

# Silent MDM / CLI install & enrol
sudo installer -pkg target/sec-audit-agent-0.1.0.pkg -target /
sudo sec-audit-agent enrol --server-url https://auditor.internal --token "$ENROL_TOKEN" --ca-cert /etc/sec-audit/ca.pem

# Clean uninstall
sudo launchctl bootout system /Library/LaunchDaemons/com.internal.sec-audit-agent.plist || true
sudo /usr/local/bin/sec-audit-agent uninstall
sudo rm -f /usr/local/bin/sec-audit-agent /Library/LaunchDaemons/com.internal.sec-audit-agent.plist
```

### Windows (`.msi`)
```powershell
# Build & Authenticode sign
wix build packaging\windows\sec-audit-agent.wxs -d AgentBinPath=target\release\sec-audit-agent.exe -o sec-audit-agent.msi
signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 sec-audit-agent.msi

# Silent GPO/Intune install & enrol
msiexec /i sec-audit-agent.msi /qn
"C:\Program Files\SecurityAuditor\sec-audit-agent.exe" enrol --server-url https://auditor.internal --token %ENROL_TOKEN% --ca-cert C:\ProgramData\SecurityAuditor\ca.pem

# Clean uninstall
msiexec /x sec-audit-agent.msi /qn
```
