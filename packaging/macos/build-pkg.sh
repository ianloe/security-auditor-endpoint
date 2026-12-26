#!/bin/bash
set -euo pipefail

VERSION="${1:-0.1.0}"
SIGN_ID="${MACOS_INSTALLER_SIGN_IDENTITY:-}"
NOTARY_PROFILE="${MACOS_NOTARY_PROFILE:-}"

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
STAGING="$(mktemp -d)"
trap 'rm -rf "$STAGING"' EXIT

mkdir -p "$STAGING/usr/local/bin" "$STAGING/Library/LaunchDaemons" "$STAGING/Library/Application Support/SecurityAuditor"
cp "$ROOT_DIR/target/release/sec-audit-agent" "$STAGING/usr/local/bin/sec-audit-agent"
chmod 0755 "$STAGING/usr/local/bin/sec-audit-agent"
cp "$ROOT_DIR/packaging/macos/com.internal.sec-audit-agent.plist" "$STAGING/Library/LaunchDaemons/"
chmod 0644 "$STAGING/Library/LaunchDaemons/com.internal.sec-audit-agent.plist"
chmod 0700 "$STAGING/Library/Application Support/SecurityAuditor"

OUT_PKG="$ROOT_DIR/target/sec-audit-agent-${VERSION}.pkg"
pkgbuild \
  --root "$STAGING" \
  --identifier "com.internal.sec-audit-agent" \
  --version "$VERSION" \
  --scripts "$ROOT_DIR/packaging/macos/scripts" \
  "$OUT_PKG"

if [[ -n "$SIGN_ID" ]]; then
  SIGNED_PKG="$ROOT_DIR/target/sec-audit-agent-${VERSION}-signed.pkg"
  productsign --sign "$SIGN_ID" "$OUT_PKG" "$SIGNED_PKG"
  mv "$SIGNED_PKG" "$OUT_PKG"
  if [[ -n "$NOTARY_PROFILE" ]]; then
    xcrun notarytool submit "$OUT_PKG" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$OUT_PKG"
  fi
fi

echo "Built $OUT_PKG"
