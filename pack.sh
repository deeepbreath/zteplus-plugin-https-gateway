#!/usr/bin/env bash
# Builds the linux/arm64 binary, xz-compresses it, and packs + verifies the .rpkg.
#
# Requirements: go 1.23+, python3 (for xz compression when `xz` is unavailable),
# and an `rpkg` binary (either in PATH, via RPKG_BIN, or built from ZTEPLUS_ROOT).
#
# Usage:
#   ./pack.sh                 # -> dist/https-gateway-<version>-arm64.rpkg
#   ./pack.sh /path/to/out.rpkg
#   RPKG_KEY=/path/seed ./pack.sh   # optional Ed25519 signing
set -euo pipefail
umask 077

PLUGIN_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "${PLUGIN_DIR}"

PYTHON="${PYTHON:-$(command -v python3 || command -v python || true)}"
if [[ -z "${PYTHON}" ]]; then
  echo "pack.sh: python3 is required" >&2
  exit 1
fi

VERSION="$("${PYTHON}" -I -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["version"])' "${PLUGIN_DIR}/manifest.json")"

SCRATCH="${PLUGIN_DIR}/dist/.pack-scratch.$$"
mkdir -p "${SCRATCH}"
cleanup() { rm -rf "${SCRATCH}" 2>/dev/null || true; }
trap cleanup EXIT

# ---- 1. Locate or build rpkg ----
RPKG_BIN="${RPKG_BIN:-}"
if [[ -z "${RPKG_BIN}" ]]; then
  if [[ -x "${PLUGIN_DIR}/../tools/rpkg.exe" ]]; then
    RPKG_BIN="${PLUGIN_DIR}/../tools/rpkg.exe"
  elif command -v rpkg >/dev/null 2>&1; then
    RPKG_BIN="$(command -v rpkg)"
  elif [[ -n "${ZTEPLUS_ROOT:-}" && -d "${ZTEPLUS_ROOT}/src/zteplus/cmd/rpkg" ]]; then
    echo "==> building rpkg from ${ZTEPLUS_ROOT}"
    (cd "${ZTEPLUS_ROOT}/src/zteplus" && GOTOOLCHAIN=auto go build -trimpath -buildvcs=false -o "${SCRATCH}/rpkg" ./cmd/rpkg)
    RPKG_BIN="${SCRATCH}/rpkg"
  else
    echo "pack.sh: rpkg not found (set RPKG_BIN or ZTEPLUS_ROOT)" >&2
    exit 1
  fi
fi

# ---- 2. Cross-compile the plugin binary ----
echo "==> building linux/arm64 binary"
(
  cd "${PLUGIN_DIR}"
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false \
    -ldflags="-s -w -buildid=" -o "${SCRATCH}/https-gateway" ./cmd/https-gateway
)

# ---- 3. xz-compress (CRC32 check, LZMA2 2 MiB dict, matching the official ddns payload) ----
if command -v xz >/dev/null 2>&1; then
  xz -T1 -9e --lzma2=dict=2MiB --check=crc32 -c "${SCRATCH}/https-gateway" > "${SCRATCH}/https-gateway.xz"
else
  "${PYTHON}" -I - "${SCRATCH}/https-gateway" "${SCRATCH}/https-gateway.xz" <<'PY'
import lzma, sys
src, dst = sys.argv[1], sys.argv[2]
filters = [{"id": lzma.FILTER_LZMA2, "preset": 9 | lzma.PRESET_EXTREME, "dict_size": 2 << 20}]
with open(src, "rb") as fi, open(dst, "wb") as fo:
    fo.write(lzma.compress(fi.read(), format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32, filters=filters))
PY
fi

OUT="${1:-${PLUGIN_DIR}/dist/https-gateway-${VERSION}-arm64.rpkg}"
mkdir -p "$(dirname "${OUT}")"

# ---- 4. Pack ----
PACK_ARGS=(
  pack
  -manifest "${PLUGIN_DIR}/manifest.json"
  -format tar
  -asset "bin/run.sh=${PLUGIN_DIR}/bin/run.sh"
  -asset "bin/https-gateway.xz=${SCRATCH}/https-gateway.xz"
  -asset "scripts/renew.sh=${PLUGIN_DIR}/scripts/renew.sh"
  -asset "README.md=${PLUGIN_DIR}/README.md"
  -asset "LICENSE=${PLUGIN_DIR}/LICENSE"
  -out "${OUT}"
)
if [[ -n "${RPKG_KEY:-}" ]]; then
  PACK_ARGS+=(-key "${RPKG_KEY}")
fi
echo "==> packing ${OUT}"
"${RPKG_BIN}" "${PACK_ARGS[@]}" > "${SCRATCH}/packed.json"

# ---- 5. Verify ----
VERIFY_ARGS=(verify -in "${OUT}")
if [[ -n "${RPKG_PUB:-}" ]]; then
  VERIFY_ARGS+=(-pub "${RPKG_PUB}")
fi
"${RPKG_BIN}" "${VERIFY_ARGS[@]}" > "${SCRATCH}/verified.json"
cmp "${SCRATCH}/packed.json" "${SCRATCH}/verified.json"

if [[ -n "${ZTEPLUS_ROOT:-}" && -f "${ZTEPLUS_ROOT}/tools/verify_rpkg.py" ]]; then
  env -i HOME="${SCRATCH}" PATH='' "${PYTHON}" -I -B -S "${ZTEPLUS_ROOT}/tools/verify_rpkg.py" --in "${OUT}" >/dev/null
  echo "==> verified with rpkg verify + tools/verify_rpkg.py"
else
  echo "==> verified with rpkg verify"
fi

RAW_SIZE="$(wc -c < "${SCRATCH}/https-gateway" | tr -d ' ')"
XZ_SIZE="$(wc -c < "${SCRATCH}/https-gateway.xz" | tr -d ' ')"
PKG_SIZE="$(wc -c < "${OUT}" | tr -d ' ')"
echo "Packed ${OUT} (${PKG_SIZE} B) — payload raw=${RAW_SIZE} B, xz=${XZ_SIZE} B"
