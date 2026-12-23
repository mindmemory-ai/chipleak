#!/usr/bin/env bash
# Shared paths and process helpers for the ChipLeak web benches.

OPS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$OPS_DIR/.." && pwd)
RUN_DIR="$ROOT/run"
PID_FILE="$RUN_DIR/chipleak-web.pid"
LOG_FILE="$RUN_DIR/chipleak-web.log"
HOST="${CHIPLEAK_HOST:-0.0.0.0}"
PORT="${CHIPLEAK_PORT:-8765}"
PYTHON="${CHIPLEAK_PYTHON:-python3}"
if [[ "$HOST" == "0.0.0.0" || "$HOST" == "::" ]]; then
  PROBE_HOST="127.0.0.1"
else
  PROBE_HOST="$HOST"
fi
BASE_URL="http://${PROBE_HOST}:${PORT}"
HEALTH_URL="${BASE_URL}/api/health"
SOFT_HEALTH_URL="${BASE_URL}/soft/api/health"
FIRMWARE_HEALTH_URL="${BASE_URL}/firmware/api/health"

print_access() {
  echo "监听  ${HOST}:${PORT}"
  echo "本机  http://127.0.0.1:${PORT}/"
  echo "轨迹分析  http://127.0.0.1:${PORT}/soft/"
  echo "固件仿真  http://127.0.0.1:${PORT}/firmware/"
  if [[ "$HOST" == "0.0.0.0" || "$HOST" == "::" ]]; then
    local ips ip
    ips=$(hostname -I 2>/dev/null || true)
    for ip in $ips; do
      case "$ip" in
        127.*|::1) continue ;;
      esac
      echo "外部  http://${ip}:${PORT}/"
    done
  elif [[ "$HOST" != "127.0.0.1" && "$HOST" != "localhost" ]]; then
    echo "外部  http://${HOST}:${PORT}/"
  fi
}

pid_alive() {
  local pid="$1"
  [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null
}

read_pid() {
  if [[ -f "$PID_FILE" ]]; then
    tr -d '[:space:]' < "$PID_FILE"
  fi
}

listener_pid() {
  if ! command -v ss >/dev/null 2>&1; then
    return 0
  fi
  ss -ltnp "sport = :${PORT}" 2>/dev/null | sed -n 's/.*pid=\([0-9][0-9]*\).*/\1/p' | head -n 1
}

fetch() {
  local url="$1"
  command -v curl >/dev/null 2>&1 || return 1
  curl -fsS --max-time 2 "$url" 2>/dev/null
}

health_ok() {
  fetch "$HEALTH_URL" | grep -q '"ok": true'
}

benches_ok() {
  health_ok && bench_ok "$SOFT_HEALTH_URL" '"bench": "sca"' && bench_ok "$FIRMWARE_HEALTH_URL" '"bench": "firmware"'
}

bench_ok() {
  local url="$1"
  local marker="$2"
  local body
  body=$(fetch "$url" || true)
  [[ -n "$body" ]] && grep -q '"ok": true' <<<"$body" && grep -q "$marker" <<<"$body"
}

wait_until_healthy() {
  local i
  for i in $(seq 1 25); do
    if health_ok && bench_ok "$SOFT_HEALTH_URL" '"bench": "sca"' && bench_ok "$FIRMWARE_HEALTH_URL" '"bench": "firmware"'; then
      return 0
    fi
    sleep 0.2
  done
  return 1
}

wait_until_dead() {
  local pid="$1"
  local i
  for i in $(seq 1 25); do
    if ! pid_alive "$pid"; then
      return 0
    fi
    sleep 0.2
  done
  return 1
}
