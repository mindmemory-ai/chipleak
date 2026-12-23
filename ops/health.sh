#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

if ! command -v curl >/dev/null 2>&1; then
  echo "需要 curl 才能检查 ${BASE_URL}" >&2
  exit 1
fi

fail=0
check() {
  local name="$1"
  local url="$2"
  local marker="$3"
  local body
  body=$(fetch "$url" || true)
  if [[ -n "$body" ]] && grep -q '"ok": true' <<<"$body" && grep -q "$marker" <<<"$body"; then
    echo "通过  ${name}  ${url}"
    echo "$body"
  else
    echo "失败  ${name}  ${url}" >&2
    fail=1
  fi
}

check "入口" "$HEALTH_URL" '"benches"'
check "轨迹分析" "$SOFT_HEALTH_URL" '"bench": "sca"'
check "固件仿真" "$FIRMWARE_HEALTH_URL" '"bench": "firmware"'

exit "$fail"
