# WebSocket Proxy Server for Kryptex Port 8040

This is the **server component** that runs on your VPS to relay WebSocket connections to the Kryptex pool.

## Architecture

```
[pytorch client] --WSS--> [ws-proxy-server :8040] --TLS--> [prl.kryptex.network:8040]
```

## Quick Start

### 1. Generate TLS Certificate

```bash
# Self-signed (for testing)
openssl req -x509 -newkey rsa:4096 -keyout server.key -out server.crt -days 365 -nodes -subj "/CN=yourvps.com"

# Or use Let's Encrypt
certbot certonly --standalone -d yourvps.com
ln -s /etc/letsencrypt/live/yourvps.com/fullchain.pem server.crt
ln -s /etc/letsencrypt/live/yourvps.com/privkey.pem server.key
```

### 2. Build and Run

```bash
cd ws-proxy-server
go build -o ws-proxy .
./ws-proxy -listen :8040 -cert server.crt -key server.key
```

### 3. Test from Client

```bash
./pytorch wss://your-vps-ip:8040
```

## Command Line Flags

- `-listen` - Listen address (default `:8040`)
- `-upstream` - Upstream pool address (default `prl.kryptex.network:8040`)
- `-cert` - TLS certificate file (default `server.crt`)
- `-key` - TLS key file (default `server.key`)
- `-notls` - Disable TLS (testing only)

## Docker Deployment

```dockerfile
FROM golang:1.25-alpine AS builder
WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o ws-proxy .

FROM alpine:latest
RUN apk --no-cache add ca-certificates
WORKDIR /app
COPY --from=builder /build/ws-proxy .
COPY server.crt server.key ./
EXPOSE 8040
CMD ["./ws-proxy"]
```

Build and run:
```bash
docker build -t ws-proxy-server .
docker run -d -p 8040:8040 -v $(pwd)/server.crt:/app/server.crt -v $(pwd)/server.key:/app/server.key ws-proxy-server
```

## Systemd Service

```ini
[Unit]
Description=WebSocket Proxy for Kryptex Pool
After=network.target

[Service]
Type=simple
User=nobody
WorkingDirectory=/opt/ws-proxy
ExecStart=/opt/ws-proxy/ws-proxy -listen :8040 -cert /opt/ws-proxy/server.crt -key /opt/ws-proxy/server.key
Restart=on-failure
RestartSec=10s

[Install]
WantedBy=multi-user.target
```

Enable and start:
```bash
sudo systemctl enable ws-proxy
sudo systemctl start ws-proxy
sudo systemctl status ws-proxy
```

## Nginx Alternative

If you prefer nginx over Go, use this config:

```nginx
stream {
    upstream kryptex_pool {
        server prl.kryptex.network:8040;
    }
    
    server {
        listen 8040 ssl;
        ssl_certificate /path/to/server.crt;
        ssl_certificate_key /path/to/server.key;
        ssl_protocols TLSv1.2 TLSv1.3;
        
        proxy_pass kryptex_pool;
        proxy_connect_timeout 10s;
        proxy_timeout 300s;
    }
}
```

## Logs

```bash
# View live logs
journalctl -u ws-proxy -f

# Check connections
ss -tulpn | grep 8040
```

## Security

- Always use TLS in production
- Restrict firewall to known client IPs if possible
- Use Let's Encrypt for trusted certificates
- Monitor for abuse (rate limiting, connection limits)

## Troubleshooting

**Connection refused:**
```bash
# Check if listening
ss -tulpn | grep 8040

# Check firewall
sudo ufw allow 8040/tcp
```

**Certificate errors:**
```bash
# Verify cert
openssl x509 -in server.crt -text -noout

# Test TLS
openssl s_client -connect your-vps-ip:8040
```

**High latency:**
- Use a VPS geographically close to the Kryptex pool (US/EU)
- Check upstream pool latency: `ping prl.kryptex.network`

## Performance

- **Latency overhead:** ~5-20ms per hop
- **Bandwidth:** ~10-50 KB/s per active miner
- **Connections:** Supports 100+ concurrent miners on a small VPS

## License

MIT
