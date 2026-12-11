#!/bin/bash
# passkey uninstaller. Run it yourself in a terminal. Removing passkey needs Touch ID:
# if Touch ID is not confirmed, nothing is removed.
set -euo pipefail

USER_DIR="$HOME/.claude/passkey"
BIN=""
for b in /usr/local/libexec/passkey/passkey "$USER_DIR/bin/passkey"; do
  [ -x "$b" ] && { BIN="$b"; break; }
done

if [ -z "$BIN" ]; then
  echo "passkey binary not found, so there is nothing to confirm with Touch ID."
  echo "If ~/.claude/settings.json still has a passkey hook entry, remove it by hand."
  exit 1
fi

# Touch ID first. uninstall-hook exits non-zero when Touch ID is not confirmed, and set -e stops here.
"$BIN" uninstall-hook

for acct in window-hmac-key config-seal; do  # left by older versions
  security delete-generic-password -s passkey-for-claude -a "$acct" >/dev/null 2>&1 || true
done

if [ -d /usr/local/libexec/passkey ] || [ -d /usr/local/etc/passkey ]; then
  echo "Removing the hardened install (sudo)"
  sudo rm -rf /usr/local/libexec/passkey /usr/local/etc/passkey
fi

if [ -d "$USER_DIR" ]; then
  if [ -f "$USER_DIR/audit.log" ]; then
    cp "$USER_DIR/audit.log" "$HOME/passkey-audit-$(date +%Y%m%d).log"
    echo "Audit log saved to ~/passkey-audit-$(date +%Y%m%d).log"
  fi
  rm -rf "$USER_DIR"
fi

echo "passkey removed. Restart Claude Code to drop the hook."
