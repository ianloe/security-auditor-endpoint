# Staff Privacy Notice — Security Auditor Endpoint Agent

This notice explains what the **Security Auditor Endpoint Agent** collects on company-managed laptops and servers, why it is collected, and what is strictly excluded, in alignment with the Personal Data Protection Act (PDPA).

## Purpose
The agent verifies baseline device security hygiene (encryption, patching, firewall, remote access settings) and reports posture results to the Internal Security Auditor.

## What Is Collected
You can inspect the exact JSON payload at any time by running:
```bash
sec-audit-agent show-data
```
1. **Host Metadata**: Hostname, OS name/version/kernel patch level, CPU architecture, uptime, and AC/battery power state.
2. **Installed Software Inventory**: Package/application names and versions (for server-side CVE matching).
3. **Security Posture Checks (`Pass` / `Fail` / `NotApplicable` / `Unknown`)**:
   - Pending OS security updates
   - Full-disk encryption status (BitLocker, FileVault, or LUKS)
   - Host firewall, Secure Boot, and macOS SIP/Gatekeeper status
   - Local administrator group membership and password/lockout policy parameters
   - Listening network ports and owning system service/process names
   - Remote access configuration (SSH / RDP)

## What Is NEVER Collected
- File contents or personal documents
- Passwords, password hashes, or private keys
- Browser history, bookmarks, or cookies
- Keystrokes, clipboard contents, or screenshots
- Email, chat messages, or unredacted user command-line arguments

## Security & Control
- **Read-only**: The agent cannot modify your system settings or execute remote commands.
- **Outbound-only**: The agent opens no listening ports and communicates solely over encrypted mutual TLS.
- **Transparency**: Run `sec-audit-agent show-data` to see every byte that would be transmitted.
