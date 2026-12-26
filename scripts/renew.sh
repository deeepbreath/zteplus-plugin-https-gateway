#!/bin/sh
set -eu

LISTEN_ADDR="127.0.0.1:${RPKG_ADMIN_PORT:-9113}"
BIN="${RPKG_RUNTIME_DIR:-/tmp/zteplus-https-gateway}/https-gateway"

if [ -x "$BIN" ]; then
  exec "$BIN" --issue-now --listen "$LISTEN_ADDR"
fi

# Fallback: the runtime binary is not unpacked yet, call the admin API directly.
if command -v curl >/dev/null 2>&1; then
  exec curl -fsS -X POST -H 'Content-Type: application/json' -d '{}' "http://${LISTEN_ADDR}/api/cert/issue"
fi

echo "https-gateway: 服务尚未运行，请先启动插件" >&2
exit 1
