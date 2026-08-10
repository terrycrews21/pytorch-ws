# Proxy Feed Backend Implementation

## Overview

The tw-pearl-miner wrapper now embeds a **Shadowsocks-to-SOCKS5 proxy backend** that:
1. Fetches working proxy URLs from GitHub at startup
2. Converts Shadowsocks proxies to local SOCKS5 servers
3. Passes `--proxy socks5://localhost:PORT` to the miner
4. Automatically retries with failover on failure

## Architecture

```
[Miner Binary]
    ↓
[Fetch proxy feed from GitHub raw URLs]
    ↓
[Select & health check candidates]
    ↓
[Start local SOCKS5 server → Shadowsocks proxy]
    ↓
[Launch miner with --proxy socks5://127.0.0.1:PORT]
    ↓
[Monitor & auto-restart on failure]
```

## Components

### 1. Proxy Feed Fetcher (`proxy_feed.go`)
- **Source**: `https://raw.githubusercontent.com/hijacking1/vcc/main/data/working_url/working_shadowsocks_urls.txt`
- **Cache**: `~/.cache/pytorch/proxy-feed.json` with 30-minute TTL
- **Fallback**: Uses cached feed if GitHub fetch fails
- **Stats tracking**: Persists failure counts per proxy URL hash

### 2. Shadowsocks-to-SOCKS5 Adapter (`ss_socks5.go`)
- **Library**: `github.com/shadowsocks/go-shadowsocks2`
- **Supported formats**:
  - `ss://BASE64@host:port#comment` (most common)
  - `ss://method:password@host:port`
- **Local SOCKS5**: Binds to `127.0.0.1:0` (random port)
- **Cipher support**: All go-shadowsocks2 methods (aes-128-gcm, chacha20-ietf-poly1305, etc.)

### 3. Candidate Selection (`proxy_selector.go`)
- **Scoring**: 100 - (failures × 20), with randomization among top 20%
- **Health checks**:
  1. TCP connect to proxy server (5s timeout)
  2. Full Shadowsocks connectivity test (8s timeout)
- **Max candidates to try**: 10
- **Skip threshold**: Candidates with ≥5 failures are skipped (unless all exhausted)

### 4. Failover Logic (`main.go`)
- **Max retries**: 3 attempts
- **Backoff**: 5s, 15s, 45s between retries
- **Auto-restart**: If miner crashes, selects new proxy and restarts
- **Signal handling**: Clean shutdown on SIGINT/SIGTERM

## Usage

### Normal operation (silent)
```bash
./pytorch
```

### Debug mode (verbose logging)
```bash
DEBUG=1 ./pytorch
```

### With custom args
```bash
DEBUG=1 ./pytorch --wallet prl1xyz... --diff 65536
```

## Debug Output

When `DEBUG=1` is set, you'll see:
- Selected protocol and redacted proxy host
- SOCKS5 local address
- Health check results
- Connection latency
- Failover reasons
- Retry attempts

Example:
```
vllm: proxy: loaded 514 total candidates
vllm: proxy: will try up to 10 candidates
vllm: proxy: attempt 1/10 - testing ss://*****@185.***.***.***:*** (failures: 0)
vllm: proxy: candidate ss://*****@185.***.***.***:*** passed health check
vllm: proxy: selected working candidate (attempt 1/10)
vllm: ss-socks5: local SOCKS5 at 127.0.0.1:45123 -> SS server 185.***.***.***:*** (method: aes-128-gcm)
vllm: miner: SOCKS5 proxy ready at 127.0.0.1:45123
```

## Security

- **No credential logging**: Proxy URLs are redacted in all logs
- **Local-only SOCKS5**: Binds to 127.0.0.1 (not accessible remotely)
- **Failure isolation**: Failed proxies are tracked but don't affect cache validity
- **Graceful degradation**: Uses stale cache if fresh fetch fails

## Limitations

### Current implementation:
- **Shadowsocks only**: VLESS/VMess/Trojan require Xray-core (future enhancement)
- **No direct pool test**: Health check only verifies proxy server connectivity
- **Fixed retry policy**: 3 attempts with exponential backoff (not configurable)

### Public proxy caveats:
- Scraped proxies are **unstable** and may fail frequently
- High latency (200-500ms typical)
- Bandwidth throttling common
- May be blacklisted by some pools
- **Not recommended for production mining**

## Performance Impact

- **Startup time**: +2-5 seconds for proxy selection
- **Latency overhead**: +50-300ms per share submit
- **Memory**: +5-10 MB for SOCKS5 server
- **CPU**: Negligible (<1%)

## Troubleshooting

### No working proxies found
```
vllm: proxy: exhausted 10 candidates, none working
```
**Fix**: The current GitHub feed may be stale. Wait for feed TTL (30 min) or manually delete `~/.cache/pytorch/proxy-feed.json`.

### Miner fails to connect through proxy
```
vllm: miner: process exited with error: exit status 1
```
**Fix**: Run with `DEBUG=1` to see detailed failure reason. Common causes:
- Proxy blocked by pool
- Proxy bandwidth exceeded
- Proxy server offline

### All candidates exhausted
```
vllm: proxy: all candidates exhausted, resetting failure counts
```
**Fix**: All proxies have ≥5 failures. System auto-resets and retries.

## Future Enhancements

1. **Xray integration**: Support VLESS/VMess/Trojan via embedded xray-core
2. **Multiple protocols**: Fallback from Shadowsocks → VLESS → direct
3. **Pool connectivity test**: Actually verify pool is reachable through proxy
4. **Custom proxy lists**: Allow user-provided proxy URLs via env var or file
5. **Proxy metrics**: Track success rate, latency, bandwidth per proxy
6. **Smart selection**: Prefer proxies geographically close to pool

## Files Modified

- `main.go`: Added `runMinerWithProxy()` function with retry logic
- `proxy_feed.go`: GitHub fetcher and cache management
- `ss_socks5.go`: Shadowsocks URL parser and SOCKS5 server
- `proxy_selector.go`: Candidate scoring and health checks
- `go.mod`: Added `github.com/shadowsocks/go-shadowsocks2` dependency

## Build

```bash
cd marketing/tw_wrap_build
go build -o pytorch .
```

The output binary is a standalone executable with all dependencies embedded.
