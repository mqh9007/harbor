#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 tobagin
# SPDX-License-Identifier: AGPL-3.0-only
#
# Packages a self-contained, portable Linux (x86_64 or aarch64) Harbor bundle from a
# `DESTDIR=... cmake --install` staging directory:
#   - Verifies no unbranded eden-cli / eden-room or proprietary keys/firmware ship
#   - Bundles non-base-ABI shared libraries + Qt6 plugins with $ORIGIN RPATHs + qt.conf
#   - Produces harbor-<tag>-linux-<arch>.tar.zst, .sha256, and .manifest.json
set -euo pipefail

if [ "$#" -lt 5 ]; then
  echo "Usage: $0 <staging_dir> <out_dir> <tag> <commit_sha> <version> [arch]" >&2
  exit 2
fi

STAGING="$(realpath "$1")"
OUT_DIR="$(realpath -m "$2")"
TAG="$3"
COMMIT_SHA="$4"
VERSION="$5"
ARCH="${6:-$(uname -m)}"

mkdir -p "$OUT_DIR"

HARBOR_BIN="$STAGING/usr/bin/harbor"
if [ ! -x "$HARBOR_BIN" ]; then
  echo "ERROR: expected executable at $HARBOR_BIN" >&2
  exit 1
fi

# 1. Hygiene: ensure no unbranded upstream binaries or proprietary files are staged
for forbidden in "$STAGING/usr/bin/eden-cli" "$STAGING/usr/bin/eden-room"; do
  if [ -e "$forbidden" ]; then
    echo "ERROR: unbranded binary found in staging: $forbidden (build with -DYUZU_CMD=OFF -DYUZU_ROOM_STANDALONE=OFF)" >&2
    exit 1
  fi
done
BAD_FILES=$(find "$STAGING" -type f \( -iname '*prod.keys*' -o -iname '*title.keys*' -o -iname '*.nca' -o -iname '*.kip*' -o -iname '*.nsp' -o -iname '*.xci' \) || true)
if [ -n "$BAD_FILES" ]; then
  echo "ERROR: forbidden key/firmware file(s) found in staging:" >&2
  echo "$BAD_FILES" >&2
  exit 1
fi

# 2. Bundle Qt6 plugins (platforms, Wayland/XCB integrations, imageformats, tls, multimedia)
mkdir -p "$STAGING/usr/lib" "$STAGING/usr/plugins"
QT_PLUGINS_DIR=""
if command -v qmake6 >/dev/null 2>&1; then
  QT_PLUGINS_DIR=$(qmake6 -query QT_INSTALL_PLUGINS 2>/dev/null || true)
fi
if [ -z "$QT_PLUGINS_DIR" ] || [ ! -d "$QT_PLUGINS_DIR" ]; then
  for cand in "/usr/lib/${ARCH}-linux-gnu/qt6/plugins" /usr/lib/x86_64-linux-gnu/qt6/plugins /usr/lib/aarch64-linux-gnu/qt6/plugins /usr/lib/qt6/plugins; do
    if [ -d "$cand" ]; then
      QT_PLUGINS_DIR="$cand"
      break
    fi
  done
fi

if [ -n "$QT_PLUGINS_DIR" ] && [ -d "$QT_PLUGINS_DIR" ]; then
  for sub in platforms xcbglintegrations wayland-decoration-client wayland-graphics-integration-client wayland-shell-integration imageformats iconengines tls platforminputcontexts multimedia; do
    if [ -d "$QT_PLUGINS_DIR/$sub" ]; then
      mkdir -p "$STAGING/usr/plugins/$sub"
      cp -a "$QT_PLUGINS_DIR/$sub/"*.so "$STAGING/usr/plugins/$sub/" 2>/dev/null || true
    fi
  done
fi

cat > "$STAGING/usr/bin/qt.conf" <<'QTCONF'
[Paths]
Prefix = ..
Libraries = lib
Plugins = plugins
QTCONF

# 3. Recursively bundle non-base-ABI shared libraries (AppImage core-ABI excludelist)
is_excluded_lib() {
  case "$1" in
    linux-vdso.so*|ld-linux-*.so*|libc.so*|libm.so*|libdl.so*|libpthread.so*|librt.so*|libresolv.so*|libutil.so*|libanl.so*|libnsl.so*|libcrypt.so*|\
    libstdc++.so*|libgcc_s.so*|\
    libGL.so*|libGLX.so*|libGLdispatch.so*|libEGL.so*|libOpenGL.so*|libvulkan.so*|libdrm.so*|libdrm_*.so*|libgbm.so*|\
    libX11.so*|libX11-xcb.so*|libXau.so*|libXdmcp.so*|libXext.so*|\
    libxcb.so*|libxcb-dri2.so*|libxcb-dri3.so*|libxcb-glx.so*|libxcb-present.so*|libxcb-randr.so*|libxcb-shm.so*|libxcb-sync.so*|libxcb-xfixes.so*|libxshmfence.so*|\
    libwayland-client.so*|libwayland-egl.so*|libwayland-server.so*|\
    libasound.so*|libudev.so*|libdbus-1.so*|libfontconfig.so*|libfreetype.so*|libexpat.so*|libuuid.so*|libz.so*|libzstd.so*|libelf.so*|libgmp.so*|libgpg-error.so*)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

copy_deps() {
  local target="$1"
  ldd "$target" 2>/dev/null | awk '/=> \// {print $1, $3}' | while read -r soname path; do
    [ -f "$path" ] || continue
    if is_excluded_lib "$soname"; then
      continue
    fi
    if [ ! -e "$STAGING/usr/lib/$soname" ]; then
      cp -L "$path" "$STAGING/usr/lib/$soname"
      chmod 0755 "$STAGING/usr/lib/$soname"
    fi
  done
}

# Fixed-point closure over harbor binary + Qt plugins + copied libs
copy_deps "$HARBOR_BIN"
find "$STAGING/usr/plugins" -type f -name '*.so' | while read -r p; do copy_deps "$p"; done
for _pass in 1 2 3 4; do
  before=$(ls -1 "$STAGING/usr/lib" | wc -l)
  find "$STAGING/usr/lib" -maxdepth 1 -type f -name '*.so*' | while read -r lib; do copy_deps "$lib"; done
  after=$(ls -1 "$STAGING/usr/lib" | wc -l)
  [ "$before" = "$after" ] && break
done

# Hygiene: ensure Mesa/DRI-shared XCB libraries are never bundled (stale Ubuntu 24.04
# libxcb-dri3 breaks modern host Mesa RADV/ANV Vulkan ICD loading, e.g. on SteamOS).
for mesa_shared in libxcb-dri3.so libxcb-glx.so libxcb-present.so libxcb-sync.so libxcb-xfixes.so libxcb-randr.so libxcb-shm.so; do
  if compgen -G "$STAGING/usr/lib/${mesa_shared}*" >/dev/null; then
    echo "ERROR: Mesa-shared library must not be bundled: $mesa_shared" >&2
    exit 1
  fi
done

# 4. Patch RPATHs to $ORIGIN-relative paths so bundle runs from any extracted folder
patchelf --set-rpath '$ORIGIN/../lib' "$HARBOR_BIN"
find "$STAGING/usr/lib" -maxdepth 1 -type f -name '*.so*' -exec patchelf --set-rpath '$ORIGIN' {} +
find "$STAGING/usr/plugins" -type f -name '*.so' -exec patchelf --set-rpath '$ORIGIN/../../lib' {} +

# 5. Provide top-level launcher wrapper
cat > "$STAGING/harbor" <<'WRAPPER'
#!/usr/bin/env sh
set -eu
DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
exec "$DIR/usr/bin/harbor" "$@"
WRAPPER
chmod 0755 "$STAGING/harbor"

# 6. Create compressed tarball, SHA-256 checksum file, and build manifest JSON
ASSET="harbor-${TAG}-linux-${ARCH}.tar.zst"
SHA_FILE="harbor-${TAG}-linux-${ARCH}.sha256"
MANIFEST_FILE="harbor-${TAG}-linux-${ARCH}.manifest.json"

tar -C "$STAGING" -cf - . | zstd -19 -T0 -o "$OUT_DIR/$ASSET"
(cd "$OUT_DIR" && sha256sum "$ASSET" > "$SHA_FILE")

ASSET_SHA=$(awk '{print $1}' "$OUT_DIR/$SHA_FILE")
ASSET_SIZE=$(stat -c%s "$OUT_DIR/$ASSET")
GLIBC_VER=$(ldd --version | sed -n '1p')
CXX_VER=$(c++ --version 2>/dev/null | sed -n '1p' || echo "unknown")
CMAKE_VER=$(cmake --version 2>/dev/null | sed -n '1p' || echo "unknown")
QT_VER=$(qmake6 -query QT_VERSION 2>/dev/null || echo "unknown")
OS_PRETTY=$(awk -F= '/^PRETTY_NAME=/{gsub(/"/,"",$2); print $2}' /etc/os-release 2>/dev/null || uname -sr)
LIB_COUNT=$(find "$STAGING/usr/lib" -maxdepth 1 -type f -name '*.so*' | wc -l)

python3 - "$OUT_DIR/$MANIFEST_FILE" "$ARCH" "$TAG" "$VERSION" "$COMMIT_SHA" "$ASSET" "$ASSET_SHA" "$ASSET_SIZE" "$OS_PRETTY" "$GLIBC_VER" "$CXX_VER" "$CMAKE_VER" "$QT_VER" "$LIB_COUNT" <<'PY'
import json, sys, time
out, arch, tag, ver, sha, asset, asha, asize, os_name, glibc, cxx, cmk, qt, libs = sys.argv[1:]
manifest = {
    "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "project": "openpak/harbor",
    "platform": f"linux-{arch}",
    "tag": tag,
    "version": ver,
    "git_commit": sha,
    "artifact": asset,
    "sha256": asha,
    "size_bytes": int(asize),
    "build_environment": {
        "os": os_name,
        "glibc": glibc,
        "compiler": cxx,
        "cmake": cmk,
        "qt6": qt,
    },
    "bundled_shared_libraries": int(libs),
    "binaries": ["harbor", "usr/bin/harbor"],
}
with open(out, "w") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")
PY

echo "Packaged $OUT_DIR/$ASSET ($ASSET_SIZE bytes, sha256=$ASSET_SHA, bundled_libs=$LIB_COUNT)"
