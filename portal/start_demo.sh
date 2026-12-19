#!/usr/bin/env bash

# DigiSeva - Post-Quantum E-Governance Portal
# Local development startup script

set -euo pipefail

# Locate project directories
PORTAL_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$PORTAL_DIR")"

# Activate Python virtual environment
if [ -f "$PROJECT_ROOT/pqc-env/bin/activate" ]; then
    source "$PROJECT_ROOT/pqc-env/bin/activate"
    echo "[OK] Virtual environment activated."
else
    echo "[ERROR] Virtual environment not found."
    exit 1
fi

# Load persistent Flask secret key
SECRET_FILE="$HOME/.config/digiseva/portal_secret"

if [ ! -s "$SECRET_FILE" ]; then
    echo "[ERROR] Flask secret key is missing."
    exit 1
fi

export PORTAL_SECRET="$(cat "$SECRET_FILE")"

echo "[OK] Flask secret key loaded."

# Local HTTP development configuration
export PORTAL_HTTPS=false

# Navigate to portal directory
cd "$PORTAL_DIR"

# Start signing service
echo "[INFO] Starting signing service..."

python signing_service.py &
SERVICE_PID=$!

# Stop signing service when the portal exits
cleanup() {
    echo "[INFO] Stopping signing service..."
    kill "$SERVICE_PID" 2>/dev/null || true
    wait "$SERVICE_PID" 2>/dev/null || true
}

trap cleanup EXIT

sleep 2

# Check signing service process
if ! kill -0 "$SERVICE_PID" 2>/dev/null; then
    echo "[ERROR] Signing service failed to start."
    exit 1
fi

echo "[OK] Signing service process is running."

# Start Flask portal
echo "[INFO] Starting DigiSeva web portal..."

python app.py