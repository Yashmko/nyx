#!/usr/bin/env bash
#
# Stop Nyx backend and frontend processes started by start.sh.

set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

PID_FILE=".nyx_pids"

# Kill recorded PIDs if we have them.
if [ -f "$PID_FILE" ]; then
  read -r BACKEND_PID FRONTEND_PID < "$PID_FILE" || true
  [ -n "${BACKEND_PID:-}" ] && kill "$BACKEND_PID" 2>/dev/null || true
  [ -n "${FRONTEND_PID:-}" ] && kill "$FRONTEND_PID" 2>/dev/null || true
  rm -f "$PID_FILE"
fi

# Best-effort cleanup of any stragglers by command signature.
pkill -f "uvicorn main:app" 2>/dev/null || true
pkill -f "vite" 2>/dev/null || true

echo "Nyx stopped."
