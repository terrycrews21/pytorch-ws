# Detection Diagnostic Variants

Each variant disables ONE detection vector. Run all on target platform.
The ones that survive longest reveal what triggers detection.

| Variant | File | Modification | Tests |
|---------|------|--------------|-------|
| A | pytorch_ramp | GPU ramps 0→25→50→75→100% over 2min | Instant spike detection |
| B | pytorch_throttle | Caps at 70% via nvidia-smi | Sustained 100% detection |
| C | pytorch_bursty | Mine 8s, pause 3s cycles | Utilization pattern |
| D | pytorch_single | Single GPU only | Multi-GPU correlation |
| E | pytorch_delayed | 5 minute delay before start | Startup timing |
| F | pytorch_nonet | No network (compute only) | Network traffic |
| G | pytorch_diskexec | Execute from disk not memfd | memfd detection |
| H | pytorch_obflibs | Obfuscated library names | Filename matching |
| I | pytorch_xorpay | XOR-encrypted payload | Binary signature |
| J | pytorch_lowvram | --low-vram mode | Memory pattern |

## Quick Test Protocol

```bash
# On target platform, run each in parallel tmux panes:
for v in ramp throttle bursty single delayed nonet diskexec obflibs xorpay lowvram; do
  timeout 600 ./pytorch_$v &
  echo "Started $v PID=$!"
done

# Monitor which die first:
while true; do
  ps aux | grep pytorch_ | grep -v grep | awk '{print $NF}' | sort
  sleep 30
done
```

Survivors indicate which vectors are NOT being detected.
First to die indicates the primary detection method.
