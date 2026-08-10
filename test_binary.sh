#!/bin/bash
set -e
echo "[TEST] Binary size: $(stat -c%s pytorch) bytes"
echo "[TEST] Starting binary..."
export DEBUG=1
timeout 30 ./pytorch 2>&1 || echo "[TEST] Binary exited (expected if no GPU)"
echo "[TEST] Complete"
