#!/bin/bash
# Builds the release download: a universal (arm64 + x86_64) hardened binary in a tarball, so users
# can install a compiled program without a compiler.
#
#   bash scripts/build-release.sh
#
# Output (in dist/, which git ignores):
#   passkey-<version>-macos.tar.gz         bin/passkey, presets/, install.sh, uninstall.sh, LICENSE, NOTICE, config.example.json
#   passkey-<version>-macos.tar.gz.sha256  the checksum, in `shasum -a 256` format
#   latest.json                            {"version","sha256","size","file"}, read by the one-line installer
#
# The version is the passkeyVersion constant in src/passkey.swift. The binary is ad-hoc signed only
# (no Apple Developer ID), which is enough for a binary fetched with curl to run.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$REPO/src/passkey.swift"
DIST="$REPO/dist"
MIN_MACOS="12.0"

[ "$(uname -s)" = "Darwin" ] || { echo "build-release needs macOS." >&2; exit 1; }
for t in swiftc lipo strip codesign shasum tar; do
  command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 1; }
done

VERSION=$(sed -n 's/^let passkeyVersion = "\([0-9][0-9A-Za-z.+-]*\)"$/\1/p' "$SRC" | head -1)
[ -n "$VERSION" ] || { echo "could not read passkeyVersion from src/passkey.swift" >&2; exit 1; }

NAME="passkey-$VERSION-macos"
FILE="$NAME.tar.gz"
WORK="$DIST/.work"
STAGE="$WORK/stage"

say() { printf '\033[1m==>\033[0m %s\n' "$*"; }

rm -rf "$WORK" "$DIST/$FILE" "$DIST/$FILE.sha256" "$DIST/latest.json"
mkdir -p "$WORK" "$STAGE/bin"

# One build per architecture, in parallel. -gnone and -file-prefix-map keep build paths out of the binary.
say "Compiling arm64 and x86_64 (macOS $MIN_MACOS and later)"
build_arch() {
  swiftc -O -swift-version 5 -module-name passkey -gnone \
    -target "$1-apple-macos$MIN_MACOS" \
    -file-prefix-map "$REPO=." \
    "$SRC" -o "$WORK/passkey-$1"
}
build_arch arm64 & P1=$!
build_arch x86_64 & P2=$!
wait "$P1" || { echo "arm64 build failed" >&2; exit 1; }
wait "$P2" || { echo "x86_64 build failed" >&2; exit 1; }

say "Combining and stripping"
lipo -create "$WORK/passkey-arm64" "$WORK/passkey-x86_64" -output "$STAGE/bin/passkey"
strip -x "$STAGE/bin/passkey"
chmod 755 "$STAGE/bin/passkey"

say "Signing (ad hoc, hardened runtime)"
codesign --force -s - --options runtime "$STAGE/bin/passkey"
codesign --verify --strict "$STAGE/bin/passkey"

# Fail the build if the binary is not universal or carries a build path.
ARCHS=$(lipo -archs "$STAGE/bin/passkey")
case " $ARCHS " in *" arm64 "*) ;; *) echo "binary is missing arm64 (has: $ARCHS)" >&2; exit 1 ;; esac
case " $ARCHS " in *" x86_64 "*) ;; *) echo "binary is missing x86_64 (has: $ARCHS)" >&2; exit 1 ;; esac
if strings -a "$STAGE/bin/passkey" | grep -E -e '/Users/|/private/var/|/var/folders/|/home/' -e "$REPO" >/dev/null; then
  echo "binary contains a build path:" >&2
  strings -a "$STAGE/bin/passkey" | grep -E -e '/Users/|/private/var/|/var/folders/|/home/' -e "$REPO" | head >&2
  exit 1
fi

say "Staging files"
cp -R "$REPO/presets" "$STAGE/presets"
cp "$REPO/install.sh" "$REPO/uninstall.sh" "$REPO/config.example.json" "$STAGE/"
cp "$REPO/LICENSE" "$REPO/NOTICE" "$STAGE/"
chmod 755 "$STAGE/install.sh" "$STAGE/uninstall.sh"
find "$STAGE" -name '.DS_Store' -delete

say "Packing $FILE"
mkdir -p "$DIST"
(cd "$STAGE" && COPYFILE_DISABLE=1 tar --no-xattrs --uid 0 --gid 0 --uname root --gname wheel \
  -czf "$DIST/$FILE" bin presets install.sh uninstall.sh LICENSE NOTICE config.example.json)

# Allowlist: nothing but the files above may be in the tarball (no src, tests, .git, web or .env).
say "Checking the tarball contents"
LIST=$(tar -tzf "$DIST/$FILE")
BAD=$(printf '%s\n' "$LIST" | grep -v -E '^(bin/|bin/passkey|presets/|presets/[A-Za-z0-9._-]+\.json|install\.sh|uninstall\.sh|LICENSE|NOTICE|config\.example\.json)$' || true)
if [ -n "$BAD" ]; then
  echo "tarball has paths outside the allowlist:" >&2
  printf '%s\n' "$BAD" >&2
  exit 1
fi
for need in bin/passkey presets/ install.sh uninstall.sh LICENSE NOTICE config.example.json; do
  printf '%s\n' "$LIST" | grep -qx -- "$need" || { echo "tarball is missing $need" >&2; exit 1; }
done

SHA=$(shasum -a 256 "$DIST/$FILE" | awk '{print $1}')
SIZE=$(stat -f%z "$DIST/$FILE")
printf '%s  %s\n' "$SHA" "$FILE" > "$DIST/$FILE.sha256"
printf '{"version":"%s","sha256":"%s","size":%s,"file":"%s"}\n' "$VERSION" "$SHA" "$SIZE" "$FILE" > "$DIST/latest.json"

# Smoke test: unpack the tarball somewhere clean and run the program's no-op.
say "Smoke test"
CHECK="$WORK/check"
mkdir -p "$CHECK"
tar -xzf "$DIST/$FILE" -C "$CHECK"
"$CHECK/bin/passkey" --help >/dev/null
lipo -info "$CHECK/bin/passkey"

rm -rf "$WORK"
say "Built $DIST/$FILE"
echo "    version  $VERSION"
echo "    size     $SIZE bytes"
echo "    sha256   $SHA"
echo "Next: node scripts/publish-release.mjs   (then add --yes to upload)"
