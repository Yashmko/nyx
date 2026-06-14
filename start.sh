#!/usr/bin/env bash
#
# Nyx launcher. Trains the model if needed, then starts the backend and
# frontend dev servers in the background.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

PID_FILE=".nyx_pids"

echo "Nyx is starting..."

# 1. Ensure the model exists; train it if not.
if [ ! -f "backend/ml/model.pkl" ]; then
  echo "No model found. Training detector..."
  (cd backend && python -m ml.train)
fi

# 2. Start backend (FastAPI / uvicorn).
(cd backend && uvicorn main:app --reload) &
BACKEND_PID=$!

# 3. Start frontend (Vite dev server).
(cd frontend && npm run dev) &
FRONTEND_PID=$!

# Record PIDs so stop.sh can clean up.
echo "$BACKEND_PID $FRONTEND_PID" > "$PID_FILE"

echo "Backend: http://localhost:8000"
echo "Frontend: http://localhost:5173"
echo "Press Ctrl+C or run stop.sh to quit"

# Forward Ctrl+C to children and wait.
trap 'kill "$BACKEND_PID" "$FRONTEND_PID" 2>/dev/null; rm -f "$PID_FILE"; exit 0' INT TERM
wait
