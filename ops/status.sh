#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

pid=$(read_pid || true)
listen=$(listener_pid || true)

if pid_alive "$pid"; then
  state="运行中"
elif pid_alive "$listen"; then
  state="运行中（无 pid 文件）"
  pid="$listen"
else
  echo "状态  已停止"
  print_access
  exit 1
fi

if benches_ok; then
  health="正常"
else
  health="无响应"
fi

echo "状态  ${state}"
echo "进程  ${pid}"
print_access
echo "健康  ${health}"
echo "日志  ${LOG_FILE}"

if [[ "$health" == "正常" ]]; then
  exit 0
fi
exit 1
