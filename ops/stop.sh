#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

pid=$(read_pid || true)
if ! pid_alive "$pid"; then
  pid=$(listener_pid || true)
fi

if ! pid_alive "$pid"; then
  rm -f "$PID_FILE"
  echo "漏能台未在运行"
  exit 0
fi

kill -TERM "$pid" 2>/dev/null || true
if ! wait_until_dead "$pid"; then
  kill -KILL "$pid" 2>/dev/null || true
  wait_until_dead "$pid" || true
fi

rm -f "$PID_FILE"
echo "漏能台已停止  pid=${pid}"
