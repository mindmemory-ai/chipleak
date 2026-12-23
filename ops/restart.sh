#!/usr/bin/env bash
set -euo pipefail

OPS_DIR=$(cd "$(dirname "$0")" && pwd)
"$OPS_DIR/stop.sh"
"$OPS_DIR/start.sh"
