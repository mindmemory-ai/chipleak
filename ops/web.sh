#!/usr/bin/env bash
set -euo pipefail

OPS_DIR=$(cd "$(dirname "$0")" && pwd)

usage() {
  cat <<EOF
用法: ops/web.sh <命令>

  start     启动漏能台
  stop      停止漏能台
  restart   先停再起
  status    查看进程和地址
  health    检查入口、轨迹分析、固件仿真
  logs      看最近日志，logs -f 持续跟踪
  update    从远程 kaiyang 拉取最新版本
EOF
}

cmd="${1:-}"
case "$cmd" in
  start|stop|restart|status|health)
    exec "$OPS_DIR/${cmd}.sh"
    ;;
  logs)
    shift
    exec "$OPS_DIR/logs.sh" "$@"
    ;;
  update)
    exec "$OPS_DIR/update.sh"
    ;;
  -h|--help|help|"")
    usage
    ;;
  *)
    echo "未知命令: ${cmd}" >&2
    usage >&2
    exit 1
    ;;
esac
