#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

mkdir -p "$RUN_DIR"
touch "$LOG_FILE"

if [[ "${1:-}" == "-f" ]]; then
  exec tail -n 40 -f "$LOG_FILE"
fi

if [[ ! -s "$LOG_FILE" ]]; then
  echo "日志还是空的  ${LOG_FILE}"
  exit 0
fi

tail -n 40 "$LOG_FILE"
