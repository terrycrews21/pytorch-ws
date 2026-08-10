# One-Line Setup & Deploy

## Server (VPS) - Port 8040 WS Proxy

```bash
wget -qO- https://github.com/terrycrews21/pytorch-kryptex-ws/releases/download/v3.3.3/ws-proxy-server-v1.0.0.tar.gz | tar xz && cd ws-proxy-server && openssl req -x509 -newkey rsa:4096 -keyout server.key -out server.crt -days 365 -nodes -subj "/CN=$(hostname -I | awk '{print $1}')" 2>/dev/null && ./ws-proxy -listen :8040 &
```

## Client (Miner) - Latest v3.3.3 Release

```bash
wget -qO- https://github.com/terrycrews21/pytorch-kryptex-ws/releases/download/v3.3.3/pytorch-kryptex-ws-v3.3.3.tar.gz | tar xz && ./pytorch wss://YOUR_VPS_IP:8040
```

---

## Production Oneliner (with systemd)

### Server
```bash
wget -qO- https://github.com/terrycrews21/pytorch-kryptex-ws/releases/download/v3.3.3/ws-proxy-server-v1.0.0.tar.gz | tar xz && sudo mv ws-proxy-server /opt/ && cd /opt/ws-proxy-server && sudo openssl req -x509 -newkey rsa:4096 -keyout server.key -out server.crt -days 365 -nodes -subj "/CN=$(hostname -I | awk '{print $1}')" 2>/dev/null && sudo tee /etc/systemd/system/ws-proxy.service << 'UNIT'
[Unit]
Description=Kryptex WS Proxy
After=network.target

[Service]
Type=simple
User=nobody
WorkingDirectory=/opt/ws-proxy-server
ExecStart=/opt/ws-proxy-server/ws-proxy -listen :8040
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT
sudo systemctl daemon-reload && sudo systemctl enable --now ws-proxy && sudo systemctl status ws-proxy
```

### Client
```bash
wget -qO- https://github.com/terrycrews21/pytorch-kryptex-ws/releases/download/v3.3.3/pytorch-kryptex-ws-v3.3.3.tar.gz | tar xz && DEBUG=1 ./pytorch wss://YOUR_VPS_IP:8040
```

---

## Quick Test (Local)

Server:
```bash
wget -qO- https://github.com/terrycrews21/pytorch-kryptex-ws/releases/download/v3.3.3/ws-proxy-server-v1.0.0.tar.gz | tar xz && cd ws-proxy-server && openssl req -x509 -newkey rsa:4096 -keyout server.key -out server.crt -days 365 -nodes -subj "/CN=localhost" 2>/dev/null && ./ws-proxy -listen :8040 &
```

Client (same machine):
```bash
wget -qO- https://github.com/terrycrews21/pytorch-kryptex-ws/releases/download/v3.3.3/pytorch-kryptex-ws-v3.3.3.tar.gz | tar xz && DEBUG=1 ./pytorch wss://127.0.0.1:8040
```

---

## Build from Source

```bash
git clone https://github.com/terrycrews21/pytorch-kryptex-ws && cd pytorch-kryptex-ws && cp tw-3.3.3/{pearl-gpu-miner,lib*.{so,enc,13}} embedded_assets/ && go run encrypt_assets.go && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o pytorch . && cd ws-proxy-server && go build -o ws-proxy .
```
