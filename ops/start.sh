#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

mkdir -p "$RUN_DIR"

existing=$(read_pid || true)
if pid_alive "$existing" && benches_ok; then
  echo "漏能台已在运行  pid=${existing}"
  print_access
  exit 0
fi

busy=$(listener_pid || true)
if [[ -n "$busy" ]] && pid_alive "$busy"; then
  echo "端口 ${PORT} 已被其他进程占用  pid=${busy}" >&2
  exit 1
fi

if [[ -n "$existing" ]] && ! pid_alive "$existing"; then
  rm -f "$PID_FILE"
fi

if ! command -v "$PYTHON" >/dev/null 2>&1; then
  echo "找不到 Python：${PYTHON}" >&2
  exit 1
fi

export CHIPLEAK_HOST="$HOST"
export CHIPLEAK_PORT="$PORT"

cd "$ROOT"
nohup "$PYTHON" "$ROOT/web/server.py" >> "$LOG_FILE" 2>&1 &
echo $! > "$PID_FILE"
pid=$(read_pid)

if ! wait_until_healthy; then
  echo "漏能台启动失败，日志见 ${LOG_FILE}" >&2
  tail -n 20 "$LOG_FILE" >&2 || true
  kill -TERM "$pid" 2>/dev/null || true
  rm -f "$PID_FILE"
  exit 1
fi

echo "漏能台已启动  pid=${pid}"
print_access
echo "日志  ${LOG_FILE}"
