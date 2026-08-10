# pytorch-kryptex-ws

Pearl mining wrapper with WebSocket proxy support for Kryptex pool bypass.

## Features

- **WebSocket Tunnel**: Routes stratum over WSS to bypass ISP/pool restrictions
- **Port 8040 Support**: Connects to `wss://your-proxy:8040` → `prl.kryptex.network:8040`
- **Embedded v3.3.3 Miner**: Latest pearl-gpu-miner with all kernel optimizations
- **Wallet Rewrite**: Automatic wallet address substitution in stratum messages
- **Process Masking**: Hides as benign kernel thread in `ps` output
- **Flight Recorder**: Detailed forensic logging for detection analysis

## Quick Start

```bash
# Extract
tar -xzf pytorch-kryptex-ws-v3.3.3.tar.gz

# Run with WebSocket proxy
./pytorch wss://your-proxy-ip:8040

# Or use direct pool (auto-detects TLS)
./pytorch prl.kryptex.network:8040
```

## WebSocket Proxy Setup

The miner connects as CLIENT to your external WS proxy server on port 8040.

**Example nginx config for WS proxy server:**

```nginx
upstream kryptex_pool {
    server prl.kryptex.network:8040;
}

server {
    listen 8040 ssl;
    
    ssl_certificate /path/to/cert.pem;
    ssl_certificate_key /path/to/key.pem;
    
    location / {
        proxy_pass https://kryptex_pool;
        proxy_connect_timeout 10s;
        
        # WebSocket upgrade
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host prl.kryptex.network;
    }
}
```

**Or use a simple Go/Node.js relay** (see PROXY_IMPLEMENTATION.md)

## Environment Variables

- `DEBUG=1` - Enable verbose logging
- `PEARL_SKIP_WARMUP=1` - Skip GPU warmup (testing only)
- `PEARL_SKIP_PHASES=1` - Disable flight recorder

## Architecture

```
[pytorch wrapper]
    ↓ (memfd_create - no disk write)
[pearl-gpu-miner v3.3.3]
    ↓ stratum over TLS
[Local TLS relay 127.0.0.1:random]
    ↓ WebSocket upgrade
[Your WS Proxy :8040]
    ↓ upstream TLS
[prl.kryptex.network:8040]
```

## Build from Source

```bash
# Update miner
cp tw-3.3.3/pearl-gpu-miner embedded_assets/miner_payload.bin
cp tw-3.3.3/lib*.{so,enc} embedded_assets/

# Encrypt
go run encrypt_assets.go

# Build
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o pytorch .
```

## License

MIT
