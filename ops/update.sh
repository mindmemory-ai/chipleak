#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

if ! command -v git >/dev/null 2>&1; then
  echo "找不到 git" >&2
  exit 1
fi

cd "$ROOT"

if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
  echo "工作区有未提交改动，先处理后再更新" >&2
  git status --short --untracked-files=no >&2
  exit 1
fi

git fetch origin kaiyang

if git show-ref --verify --quiet refs/heads/kaiyang; then
  git checkout kaiyang
else
  git checkout -b kaiyang --track origin/kaiyang
fi

git pull --ff-only origin kaiyang

echo "已更新到 $(git rev-parse --short HEAD)  $(git log -1 --format=%s)"

pid=$(read_pid || true)
if pid_alive "$pid"; then
  echo "漏能台仍在运行  pid=${pid}。代码已更新，执行 ops/restart.sh 后生效"
fi
