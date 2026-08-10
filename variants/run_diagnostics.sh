#!/bin/bash
# Detection Diagnostic Runner
# Run all variants to identify which evades detection longest

set -e

PYTORCH="${1:-./pytorch_evasion}"
TIMEOUT="${2:-300}"  # 5 min per test

variants=(
    "base::"
    "throttle:VARIANT_THROTTLE=1 VARIANT_THROTTLE_PCT=70:"
    "bursty:VARIANT_BURSTY=1:"
    "delayed:VARIANT_DELAYED=1 VARIANT_DELAY_SEC=120:"
    "ramp:VARIANT_RAMP=1 VARIANT_RAMP_SEC=180:"
    "single:VARIANT_SINGLE=1:"
    "lowvram:VARIANT_THROTTLE=1 VARIANT_THROTTLE_PCT=50:"
    "combo:VARIANT_BURSTY=1 VARIANT_THROTTLE=1 VARIANT_RAMP=1:"
)

echo "=== Detection Vector Diagnostic ==="
echo "Binary: $PYTORCH"
echo "Timeout: ${TIMEOUT}s per variant"
echo "Pool: wss://108.27.182.183:8083 (your relay)"
echo ""

for v in "${variants[@]}"; do
    name="${v%%:*}"
    envs="${v#*:}"
    envs="${envs%:}"
    
    echo "--- Testing: $name ---"
    echo "Env: ${envs:-<none>}"
    
    start=$(date +%s)
    
    # Run with timeout
    env $envs DEBUG=1 PEARL_SKIP_WARMUP=1 timeout ${TIMEOUT}s "$PYTORCH" 2>&1 &
    pid=$!
    
    # Wait and check
    while kill -0 $pid 2>/dev/null; do
        sleep 30
        elapsed=$(($(date +%s) - start))
        echo "  [$name] alive at ${elapsed}s..."
    done
    
    wait $pid 2>/dev/null
    exit_code=$?
    elapsed=$(($(date +%s) - start))
    
    if [[ $exit_code -eq 124 ]]; then
        echo "  ✓ $name: SURVIVED ${TIMEOUT}s (timeout)"
    else
        echo "  ✗ $name: DIED at ${elapsed}s (exit $exit_code)"
    fi
    
    echo ""
    sleep 5
done

echo "=== Summary ==="
echo "Variants that survive longest reveal what's NOT being detected."
echo "First to die indicates the primary detection method."
