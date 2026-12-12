#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 tobagin
# SPDX-License-Identifier: AGPL-3.0-only
#
# Packages a self-contained, portable macOS arm64 Harbor.app DMG from a CMake
# build's bin/ directory:
#   - Renames/stages harbor.app as Harbor.app with populated Info.plist metadata
#   - Verifies no unbranded eden binaries or proprietary keys/firmware ship
#   - Audits dynamic library dependencies via otool -L (no Homebrew/local leaks)
#   - Ad-hoc signs Harbor.app and verifies the signature
#   - Produces harbor-<tag>-macos-arm64.dmg, .sha256, and .manifest.json
set -euo pipefail

if [ "$#" -lt 5 ]; then
  echo "Usage: $0 <build_bin_dir> <out_dir> <tag> <commit_sha> <version>" >&2
  exit 2
fi

BUILD_BIN="$(cd "$1" && pwd)"
mkdir -p "$2"
OUT_DIR="$(cd "$2" && pwd)"
TAG="$3"
COMMIT_SHA="$4"
VERSION="$5"

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

SRC_APP=""
if [ -d "$BUILD_BIN/harbor.app" ]; then
  SRC_APP="$BUILD_BIN/harbor.app"
elif [ -d "$BUILD_BIN/Harbor.app" ]; then
  SRC_APP="$BUILD_BIN/Harbor.app"
else
  echo "ERROR: expected app bundle at $BUILD_BIN/harbor.app" >&2
  exit 1
fi

STAGE_ROOT="$OUT_DIR/.staging-macos"
DMG_SRC="$STAGE_ROOT/dmg"
APP_DIR="$DMG_SRC/Harbor.app"
trap 'rm -rf "$STAGE_ROOT"' EXIT
rm -rf "$STAGE_ROOT"
mkdir -p "$DMG_SRC"

# 1. Stage Harbor.app alongside /Applications symlink and license docs
ditto "$SRC_APP" "$APP_DIR"
ln -s /Applications "$DMG_SRC/Applications"
for doc in LICENSE.txt README.md; do
  if [ -f "$REPO_ROOT/$doc" ]; then
    cp "$REPO_ROOT/$doc" "$DMG_SRC/$doc"
  fi
done

HARBOR_BIN="$APP_DIR/Contents/MacOS/harbor"
if [ ! -x "$HARBOR_BIN" ]; then
  echo "ERROR: expected executable at $HARBOR_BIN" >&2
  exit 1
fi

MOLTENVK="$APP_DIR/Contents/Frameworks/libMoltenVK.dylib"
if [ ! -f "$MOLTENVK" ]; then
  echo "ERROR: expected bundled MoltenVK at $MOLTENVK" >&2
  exit 1
fi
chmod u+w "$MOLTENVK"
install_name_tool -id "@executable_path/../Frameworks/libMoltenVK.dylib" "$MOLTENVK"

# 2. Populate Info.plist version/executable fields and validate XML plist
PLIST="$APP_DIR/Contents/Info.plist"
SHORT_VER="${VERSION#v}"
/usr/libexec/PlistBuddy -c "Set :CFBundleExecutable harbor" "$PLIST"
/usr/libexec/PlistBuddy -c "Set :CFBundleName Harbor" "$PLIST"
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $SHORT_VER" "$PLIST"
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion $VERSION" "$PLIST"
plutil -lint "$PLIST"

# 3. Hygiene audit: no unbranded binaries or proprietary keys/firmware
BAD_FILES=$(find "$DMG_SRC" \( -type f -o -type d \) \( \
  -iname 'eden*' -o -iname 'yuzu*' -o -iname 'send-presence.app' \
  -o -iname '*prod.keys*' -o -iname '*title.keys*' \
  -o -iname '*.nca' -o -iname '*.kip*' -o -iname '*.nsp' -o -iname '*.xci' \
\) || true)
if [ -n "$BAD_FILES" ]; then
  echo "ERROR: forbidden file(s) found in macOS staging:" >&2
  echo "$BAD_FILES" >&2
  exit 1
fi

# 4. Portability audit: verify zero Homebrew or external dylib dependencies leak into the app
check_macho_deps() {
  local target="$1"
  local bad=""
  while IFS= read -r dep; do
    [ -z "$dep" ] && continue
    case "$dep" in
      /System/Library/*|/usr/lib/*|@executable_path/*|@loader_path/*|@rpath/*)
        ;;
      *)
        bad="${bad}${target} -> ${dep}"$'\n'
        ;;
    esac
  done < <(otool -L "$target" | tail -n +2 | awk '{print $1}')
  if [ -n "$bad" ]; then
    echo "ERROR: non-portable dynamic library reference(s) detected:" >&2
    printf '%s' "$bad" >&2
    exit 1
  fi
}

check_macho_deps "$HARBOR_BIN"
DYLIB_COUNT=0
while IFS= read -r dylib; do
  [ -z "$dylib" ] && continue
  check_macho_deps "$dylib"
  DYLIB_COUNT=$((DYLIB_COUNT + 1))
done < <(find "$APP_DIR/Contents/Frameworks" -type f -name '*.dylib' 2>/dev/null)
echo "Verified Mach-O dependencies for Harbor.app (0 external leaks, $DYLIB_COUNT bundled dylibs)."

# 5. Ad-hoc sign and strictly verify the app bundle (required on Apple Silicon)
codesign --deep --force --sign - "$APP_DIR"
codesign --verify --deep --strict --verbose=2 "$APP_DIR"

# 6. Create compressed UDZO DMG and verify its integrity
ASSET="harbor-${TAG}-macos-arm64.dmg"
SHA_FILE="harbor-${TAG}-macos-arm64.sha256"
MANIFEST_FILE="harbor-${TAG}-macos-arm64.manifest.json"
rm -f "$OUT_DIR/$ASSET"

hdiutil create \
  -volname "Harbor ${TAG}" \
  -srcfolder "$DMG_SRC" \
  -ov \
  -format UDZO \
  -imagekey zlib-level=9 \
  "$OUT_DIR/$ASSET"
hdiutil verify "$OUT_DIR/$ASSET"

# 7. SHA-256 checksum and build manifest JSON matching Linux bundle schema
(cd "$OUT_DIR" && shasum -a 256 "$ASSET" > "$SHA_FILE")

ASSET_SHA=$(awk '{print $1}' "$OUT_DIR/$SHA_FILE")
ASSET_SIZE=$(stat -f%z "$OUT_DIR/$ASSET")
MACOS_VER="macOS $(sw_vers -productVersion) ($(sw_vers -buildVersion))"
CXX_VER=$(c++ --version 2>/dev/null | sed -n '1p' || echo "unknown")
CMAKE_VER=$(cmake --version 2>/dev/null | sed -n '1p' || echo "unknown")

python3 - "$OUT_DIR/$MANIFEST_FILE" "$TAG" "$VERSION" "$COMMIT_SHA" "$ASSET" "$ASSET_SHA" "$ASSET_SIZE" "$MACOS_VER" "$CXX_VER" "$CMAKE_VER" "$DYLIB_COUNT" <<'PY'
import json, sys, time
out, tag, ver, sha, asset, asha, asize, os_name, cxx, cmk, dylibs = sys.argv[1:]
manifest = {
    "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "project": "openpak/harbor",
    "platform": "macos-arm64",
    "tag": tag,
    "version": ver,
    "git_commit": sha,
    "artifact": asset,
    "sha256": asha,
    "size_bytes": int(asize),
    "build_environment": {
        "os": os_name,
        "compiler": cxx,
        "cmake": cmk,
        "qt6": "bundled-static-6.11.1",
    },
    "bundled_shared_libraries": int(dylibs),
    "binaries": ["Harbor.app/Contents/MacOS/harbor"],
}
with open(out, "w") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")
PY

echo "Packaged $OUT_DIR/$ASSET ($ASSET_SIZE bytes, sha256=$ASSET_SHA, bundled_dylibs=$DYLIB_COUNT)"
