#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

# chipwhisperer 装在 conda env 'crack' 里；可用 CHIPLEAK_CW_PYTHON 覆盖
CW_PYTHON="${CHIPLEAK_CW_PYTHON:-/home/ga4ss/miniconda3/envs/crack/bin/python3}"

ALGOS="aes sm4 rsa ecc sm2 dilithium kyber hqc sphincs"

usage() {
  cat <<EOF
用法:
  $0 list            列出可刷写的算法
  $0 build <algo>    只编译 cw_target 固件
  $0 <algo>          编译(如缺)并刷写到 CW-Lite (STM32F303)
  $0 smoke <algo>    刷写 + keygen 冒烟验证 (PQC)
  $0 capture <algo>  刷写 + keygen + 触发采集一条轨迹 (PQC)

算法: $ALGOS
EOF
}

is_algo() {
  local a
  for a in $ALGOS; do
    [[ "$1" == "$a" ]] && return 0
  done
  return 1
}

hex_path() {
  echo "$ROOT/cw_target/$1/simpleserial-$1-CWLITEARM.hex"
}

do_list() {
  echo "可刷写的算法:"
  local a fw
  for a in $ALGOS; do
    fw=$(hex_path "$a")
    if [[ -f "$fw" ]]; then echo "  $a  (已编译)"; else echo "  $a  (未编译)"; fi
  done
}

do_build() {
  echo "[build] $1  ($ROOT/cw_target/$1)"
  make -C "$ROOT/cw_target/$1"
}

do_flash() {
  local fw
  fw=$(hex_path "$1")
  if [[ ! -f "$fw" ]]; then
    echo "[flash] $1: 固件未编译，先编译..."
    do_build "$1"
  fi
  echo "[flash] $1 -> $fw"

  local py
  py=$(mktemp)
  cat > "$py" <<PY
import chipwhisperer as cw, sys
fw = sys.argv[1]; algo = sys.argv[2]
scope = cw.scope()
scope.default_setup()
print("programming", fw)
cw.program_target(scope, cw.programmers.STM32FProgrammer, fw)
print("FLASH OK:", algo)
scope.dis()
PY
  # CW-Lite 的 USB 设备是 root:chipwhisperer 权限，用 sudo 提权(交互式询问密码)
  sudo "$CW_PYTHON" "$py" "$fw" "$1"
  rm -f "$py"
}

PQC="dilithium kyber hqc sphincs"

is_pqc() {
  local a
  for a in $PQC; do
    [[ "$1" == "$a" ]] && return 0
  done
  return 1
}

# smoke/capture: 让 cw_smoke.py 自己刷写(单个 sudo 调用，避免两次提权)
do_smoke() {
  echo "[smoke] $1"
  sudo "$CW_PYTHON" "$OPS_DIR/cw_smoke.py" "$1" smoke
}

do_capture() {
  echo "[capture] $1"
  sudo "$CW_PYTHON" "$OPS_DIR/cw_smoke.py" "$1" capture
}

cmd="${1:-}"
if [[ -z "$cmd" || "$cmd" == "list" ]]; then
  do_list
elif [[ "$cmd" == "build" ]]; then
  algo="${2:-}"
  is_algo "$algo" || { usage; exit 1; }
  do_build "$algo"
elif [[ "$cmd" == "smoke" || "$cmd" == "capture" ]]; then
  algo="${2:-}"
  is_pqc "$algo" || { echo "smoke/capture 只支持 PQC 算法: $PQC" >&2; exit 1; }
  [[ "$cmd" == "smoke" ]] && do_smoke "$algo" || do_capture "$algo"
elif is_algo "$cmd"; then
  do_flash "$cmd"
else
  usage
  exit 1
fi
