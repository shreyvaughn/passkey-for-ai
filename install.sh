#!/bin/bash
# passkey installer. Run it yourself in a terminal.
#
#   ./install.sh                       asks which presets to turn on (git is recommended)
#   ./install.sh --presets git,stripe  no questions: turn on exactly these presets
#   ./install.sh --mode window         one Touch ID opens a 15 min window per Claude session
#   ./install.sh --window-minutes 30   set the window length (1 to 120)
#   ./install.sh --hardened            root-owned binary and config (needs sudo)
#
# Nothing is turned on without your answer. Re-running is safe: it rebuilds, refreshes the
# presets and asks before it changes your config. The last step asks for Touch ID.
#
# Release mode: when bin/passkey sits next to this script (the downloaded release), that compiled
# program is installed and nothing is built. With only src/ next to it, it is built with swiftc.
set -euo pipefail

MODE=""
MINUTES=""
HARDENED=0
PRESETS=""
while [ $# -gt 0 ]; do
  case "$1" in
    --mode) MODE="${2:-}"; shift 2 ;;
    --window-minutes) MINUTES="${2:-}"; shift 2 ;;
    --presets) PRESETS="${2:-}"; [ -n "$PRESETS" ] || PRESETS="none"; shift 2 ;;
    --hardened) HARDENED=1; shift ;;
    -h|--help) sed -n '2,11p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 1 ;;
  esac
done

if [ -n "$MODE" ] && [ "$MODE" != "per-call" ] && [ "$MODE" != "window" ]; then
  echo "--mode must be per-call or window" >&2; exit 1
fi

say() { printf '\033[1m==>\033[0m %s\n' "$*"; }
ask() {  # $1 question, $2 default y|n
  local hint="[y/N]" a; [ "$2" = y ] && hint="[Y/n]"
  read -r -p "    $1 $hint " a </dev/tty || a=""
  a="${a:-$2}"; [[ "$a" =~ ^[Yy] ]]
}

[ "$(uname -s)" = "Darwin" ] || { echo "passkey needs macOS." >&2; exit 1; }

REPO="$(cd "$(dirname "$0")" && pwd)"
USER_DIR="$HOME/.claude/passkey"

if [ -f "$REPO/bin/passkey" ]; then
  # Release mode: use the compiled program from the download, no compiler needed.
  say "Using the compiled release"
  SRC_BIN="$REPO/bin/passkey"
  [ -x "$SRC_BIN" ] || chmod 755 "$SRC_BIN"
  "$SRC_BIN" --help >/dev/null || { echo "The release binary does not run on this Mac." >&2; exit 1; }
else
  command -v swiftc >/dev/null || { echo "swiftc not found. Run: xcode-select --install" >&2; exit 1; }
  say "Building"
  mkdir -p "$REPO/build"
  swiftc -O -swift-version 5 "$REPO/src/passkey.swift" -o "$REPO/build/passkey"
  SRC_BIN="$REPO/build/passkey"
fi

if [ "$HARDENED" = 1 ]; then
  BIN_DIR=/usr/local/libexec/passkey; CFG_DIR=/usr/local/etc/passkey; RUN=sudo
else
  BIN_DIR="$USER_DIR/bin"; CFG_DIR="$USER_DIR"; RUN=""
fi
CFG="$CFG_DIR/config.json"

# Pick presets. git is recommended; everything else is off unless you say yes.
write_config=1
if [ -z "$PRESETS" ] && $RUN test -f "$CFG"; then
  current=$($RUN /usr/bin/python3 -I -c 'import json,sys; print(", ".join(json.load(open(sys.argv[1])).get("presets",[])) or "none")' "$CFG" 2>/dev/null || echo "unreadable")
  say "You already have a config (presets: $current)"
  echo "    Every preset and rule in your config runs. None of them needs a license, so one that was"
  echo "    switched off by an earlier free version starts asking or blocking after this install."
  if ask "Keep it?" y; then write_config=0; fi
fi
if [ "$write_config" = 1 ] && [ -z "$PRESETS" ]; then
  say "Choose what passkey guards. Anything you skip runs exactly as before."
  chosen=()
  for f in git stripe publish shell-danger; do
    desc=$(/usr/bin/python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["description"])' "$REPO/presets/$f.json")
    echo
    if [ "$f" = git ]; then printf '    \033[1m%s\033[0m (recommended): %s\n' "$f" "$desc"; def=y
    else printf '    \033[1m%s\033[0m: %s\n' "$f" "$desc"; def=n; fi
    if ask "Turn on $f?" "$def"; then chosen+=("$f"); fi
  done
  PRESETS=$(IFS=,; echo "${chosen[*]:-}")
  [ -n "$PRESETS" ] || PRESETS="none"
  if [ -z "$MODE" ]; then
    echo
    say "How often should passkey ask?"
    echo "    1) every time (recommended)"
    echo "    2) once, then routine actions in the same Claude session pass for ${MINUTES:-15} min"
    read -r -p "    Choose 1 or 2 [1] " m </dev/tty || m=""
    [ "${m:-1}" = 2 ] && MODE=window || MODE=per-call
  fi
fi

if [ "$write_config" = 1 ]; then
  json=$(/usr/bin/python3 -I - "$PRESETS" "${MODE:-per-call}" "${MINUTES:-15}" "$REPO/presets" <<'PY'
import json, os, sys
names = [] if sys.argv[1] == "none" else [p.strip() for p in sys.argv[1].split(",") if p.strip()]
for n in names:
    if not os.path.exists(os.path.join(sys.argv[4], n + ".json")):
        sys.exit("unknown preset: " + n)
print(json.dumps({"mode": sys.argv[2], "window_minutes": int(sys.argv[3]), "presets": names, "rules": []}, indent=2))
PY
)
fi

say "Installing to $BIN_DIR"
if [ "$HARDENED" = 1 ]; then
  sudo mkdir -p "$BIN_DIR" "$CFG_DIR/presets"
  sudo install -o root -g wheel -m 755 "$SRC_BIN" "$BIN_DIR/passkey"
  [ ! -f "$REPO/bin/passkey" ] || [ ! -f "$REPO/uninstall.sh" ] || sudo install -o root -g wheel -m 755 "$REPO/uninstall.sh" "$BIN_DIR/uninstall.sh"
  sudo install -o root -g wheel -m 644 "$REPO"/presets/*.json "$CFG_DIR/presets/"
  if [ "$write_config" = 1 ]; then printf '%s\n' "$json" | sudo tee "$CFG" >/dev/null; sudo chown root:wheel "$CFG"; sudo chmod 644 "$CFG"; fi
else
  mkdir -p "$BIN_DIR" "$USER_DIR/presets" "$USER_DIR/state"
  chmod 700 "$USER_DIR" "$USER_DIR/state"
  install -m 755 "$SRC_BIN" "$BIN_DIR/passkey"
  [ ! -f "$REPO/bin/passkey" ] || [ ! -f "$REPO/uninstall.sh" ] || install -m 755 "$REPO/uninstall.sh" "$BIN_DIR/uninstall.sh"
  install -m 644 "$REPO"/presets/*.json "$USER_DIR/presets/"
  rm -f "$USER_DIR/presets/self-protect.json" "$USER_DIR/state/seal-manifest.json"  # from older versions
  if [ "$write_config" = 1 ]; then printf '%s\n' "$json" > "$CFG"; chmod 600 "$CFG"; fi
fi
if [ "$write_config" = 0 ]; then
  # Older configs list the removed self-protect preset; the built-in guard now does its job.
  $RUN /usr/bin/python3 -I - "$CFG" <<'PY'
import json, sys
p = sys.argv[1]
try:
    c = json.load(open(p))
except Exception:
    sys.exit(0)
if isinstance(c.get("presets"), list) and "self-protect" in c["presets"]:
    c["presets"] = [x for x in c["presets"] if x != "self-protect"]
    json.dump(c, open(p, "w"), indent=2)
    print("    removed the old self-protect preset (now built in)")
PY
fi
if [ "$write_config" = 0 ] && { [ -n "$MODE" ] || [ -n "$MINUTES" ]; }; then
  [ -n "$MODE" ] && $RUN /usr/bin/plutil -replace mode -string "$MODE" "$CFG"
  [ -n "$MINUTES" ] && $RUN /usr/bin/plutil -replace window_minutes -integer "$MINUTES" "$CFG"
fi
BIN="$BIN_DIR/passkey"

# Older versions kept two items in the login Keychain. They are not used any more.
for acct in window-hmac-key config-seal; do
  security delete-generic-password -s passkey-for-claude -a "$acct" >/dev/null 2>&1 || true
done

say "Checking config"
"$BIN" check-config

say "Registering the Claude Code hook (Touch ID)"
"$BIN" install-hook "$BIN"

say "Done"
"$BIN" status
echo
echo "Try it:   $BIN test-dialog"
echo "Restart Claude Code (or open /hooks) so it loads the new hook."
[ ! -f "$BIN_DIR/uninstall.sh" ] || echo "To remove passkey later, run $BIN_DIR/uninstall.sh in a terminal."
