#!/bin/sh
set -eu
if command -v systemctl >/dev/null 2>&1; then
    systemctl stop sec-audit-agent.service || true
    systemctl disable sec-audit-agent.service || true
    systemctl daemon-reload || true
fi
/usr/bin/sec-audit-agent uninstall || true
