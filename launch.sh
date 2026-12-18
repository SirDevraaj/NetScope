#!/usr/bin/env bash
set -Eeuo pipefail
ROOT_DIR="$(cd -- "$(dirname -- "$0")" && pwd)"
cd "$ROOT_DIR"

BACKEND_BIN="$ROOT_DIR/backend/target/release/netscope-backend"
[[ -x "$BACKEND_BIN" ]] || { echo "NetScope is not built. Run ./setup.sh first." >&2; exit 1; }
[[ -d "$ROOT_DIR/frontend/node_modules" ]] || { echo "Frontend dependencies are missing. Run ./setup.sh first." >&2; exit 1; }

mkdir -p "$ROOT_DIR/data/history" "$ROOT_DIR/data/logs"
if curl -fsS http://127.0.0.1:8787/api/health >/dev/null 2>&1; then
  echo "A NetScope backend is already listening on 127.0.0.1:8787." >&2
  exit 1
fi
if curl -fsS http://127.0.0.1:5173 >/dev/null 2>&1; then
  echo "Port 5173 is already in use. Stop the existing frontend before launching NetScope." >&2
  exit 1
fi

"$BACKEND_BIN" >"$ROOT_DIR/data/logs/backend.log" 2>&1 &
BACKEND_PID=$!
(cd "$ROOT_DIR/frontend" && npm run dev -- --host 127.0.0.1) >"$ROOT_DIR/data/logs/frontend.log" 2>&1 &
FRONTEND_PID=$!
cleanup(){
  echo "Stopping NetScope..."
  kill "$FRONTEND_PID" "$BACKEND_PID" 2>/dev/null || true
  wait "$FRONTEND_PID" "$BACKEND_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

for _ in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8787/api/health >/dev/null 2>&1 && curl -fsS http://127.0.0.1:5173 >/dev/null 2>&1; then break; fi
  sleep 1
done
curl -fsS http://127.0.0.1:8787/api/health >/dev/null || { echo "Backend failed to start. See data/logs/backend.log" >&2; exit 1; }
curl -fsS http://127.0.0.1:5173 >/dev/null || { echo "Frontend failed to start. See data/logs/frontend.log" >&2; exit 1; }
echo "NetScope is running at http://127.0.0.1:5173"
echo "Press Ctrl+C to stop both services."
wait -n "$BACKEND_PID" "$FRONTEND_PID"
