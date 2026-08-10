package main

import (
	"crypto/tls"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/gorilla/websocket"
)

var (
	listenAddr = flag.String("listen", ":8040", "WebSocket listen address")
	upstreamAddr = flag.String("upstream", "prl.kryptex.network:8040", "Upstream pool address")
	certFile = flag.String("cert", "server.crt", "TLS certificate file")
	keyFile = flag.String("key", "server.key", "TLS key file")
	skipTLS = flag.Bool("notls", false, "Listen without TLS (testing only)")
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

func handleWebSocket(w http.ResponseWriter, r *http.Request) {
	// Upgrade to WebSocket
	wsConn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("WebSocket upgrade failed: %v", err)
		return
	}
	defer wsConn.Close()

	// Connect to upstream pool with TLS
	log.Printf("Client connected from %s, dialing upstream %s", r.RemoteAddr, *upstreamAddr)
	upstreamConn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 15 * time.Second},
		"tcp",
		*upstreamAddr,
		&tls.Config{
			ServerName:         "prl.kryptex.network",
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
		},
	)
	if err != nil {
		log.Printf("Upstream dial failed: %v", err)
		return
	}
	defer upstreamConn.Close()

	log.Printf("Upstream connected, relaying...")

	// Relay bidirectionally
	done := make(chan struct{})

	// WS → Upstream
	go func() {
		defer close(done)
		for {
			msgType, data, err := wsConn.ReadMessage()
			if err != nil {
				if !websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
					log.Printf("WS read error: %v", err)
				}
				return
			}
			if msgType != websocket.BinaryMessage {
				log.Printf("Warning: non-binary message type %d", msgType)
				continue
			}
			if _, err := upstreamConn.Write(data); err != nil {
				log.Printf("Upstream write error: %v", err)
				return
			}
		}
	}()

	// Upstream → WS
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := upstreamConn.Read(buf)
			if err != nil {
				if err != io.EOF {
					log.Printf("Upstream read error: %v", err)
				}
				wsConn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
				return
			}
			if err := wsConn.WriteMessage(websocket.BinaryMessage, buf[:n]); err != nil {
				log.Printf("WS write error: %v", err)
				return
			}
		}
	}()

	<-done
	log.Printf("Client %s disconnected", r.RemoteAddr)
}

func main() {
	flag.Parse()

	http.HandleFunc("/", handleWebSocket)

	log.Printf("Starting WebSocket proxy server on %s", *listenAddr)
	log.Printf("Upstream pool: %s", *upstreamAddr)

	if *skipTLS {
		log.Printf("WARNING: TLS disabled (testing only)")
		if err := http.ListenAndServe(*listenAddr, nil); err != nil {
			log.Fatal(err)
		}
	} else {
		log.Printf("Using TLS cert=%s key=%s", *certFile, *keyFile)
		if err := http.ListenAndServeTLS(*listenAddr, *certFile, *keyFile, nil); err != nil {
			log.Fatal(err)
		}
	}
}
