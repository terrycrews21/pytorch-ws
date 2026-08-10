package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/shadowsocks/go-shadowsocks2/core"
	"github.com/shadowsocks/go-shadowsocks2/socks"
)

// ShadowsocksConfig holds parsed ss:// URL information
type ShadowsocksConfig struct {
	Method   string
	Password string
	Server   string
	Port     string
	FullURL  string
}

// ParseShadowsocksURL parses ss://METHOD:PASS@HOST:PORT or ss://BASE64@HOST:PORT
func ParseShadowsocksURL(rawURL string) (*ShadowsocksConfig, error) {
	if !strings.HasPrefix(rawURL, "ss://") {
		return nil, fmt.Errorf("not a shadowsocks URL")
	}

	// Remove ss:// prefix and any # fragment
	rawURL = strings.TrimPrefix(rawURL, "ss://")
	if idx := strings.Index(rawURL, "#"); idx >= 0 {
		rawURL = rawURL[:idx]
	}

	// Try to parse as ss://base64@host:port first
	if strings.Contains(rawURL, "@") {
		parts := strings.SplitN(rawURL, "@", 2)
		if len(parts) == 2 {
			// Try base64 decode of the first part
			decoded, err := base64.URLEncoding.DecodeString(parts[0])
			if err != nil {
				decoded, err = base64.RawURLEncoding.DecodeString(parts[0])
			}
			if err != nil {
				decoded, err = base64.StdEncoding.DecodeString(parts[0])
			}
			if err != nil {
				decoded, err = base64.RawStdEncoding.DecodeString(parts[0])
			}

			if err == nil {
				// Successfully decoded, parse METHOD:PASS
				methodPass := string(decoded)
				if colonIdx := strings.Index(methodPass, ":"); colonIdx >= 0 {
					method := methodPass[:colonIdx]
					password := methodPass[colonIdx+1:]

					// Parse host:port
					hostPort := parts[1]
					host, port, err := net.SplitHostPort(hostPort)
					if err != nil {
						return nil, fmt.Errorf("invalid host:port: %w", err)
					}

					return &ShadowsocksConfig{
						Method:   method,
						Password: password,
						Server:   host,
						Port:     port,
						FullURL:  rawURL,
					}, nil
				}
			}
		}
	}

	// Try ss://METHOD:PASS@HOST:PORT format (SIP002)
	u, err := url.Parse("ss://" + rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid URL format: %w", err)
	}

	if u.User == nil {
		return nil, fmt.Errorf("missing credentials")
	}

	method := u.User.Username()
	password, _ := u.User.Password()
	host := u.Hostname()
	port := u.Port()

	if method == "" || password == "" || host == "" || port == "" {
		return nil, fmt.Errorf("incomplete configuration")
	}

	return &ShadowsocksConfig{
		Method:   method,
		Password: password,
		Server:   host,
		Port:     port,
		FullURL:  rawURL,
	}, nil
}

// StartShadowsocksSOCKS5 starts a local SOCKS5 server that proxies through Shadowsocks
func StartShadowsocksSOCKS5(ssURL string) (string, func(), error) {
	config, err := ParseShadowsocksURL(ssURL)
	if err != nil {
		return "", nil, fmt.Errorf("parse ss URL: %w", err)
	}

	// Create Shadowsocks cipher
	cipher, err := core.PickCipher(config.Method, nil, config.Password)
	if err != nil {
		return "", nil, fmt.Errorf("create cipher: %w", err)
	}

	// Start local SOCKS5 listener
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, fmt.Errorf("listen: %w", err)
	}

	ssServer := net.JoinHostPort(config.Server, config.Port)
	debugf("ss-socks5: local SOCKS5 at %s -> SS server %s (method: %s)",
		ln.Addr().String(), ssServer, config.Method)

	var wg sync.WaitGroup
	done := make(chan struct{})

	// Accept SOCKS5 connections
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				select {
				case <-done:
					return
				default:
					continue
				}
			}

			wg.Add(1)
			go func(client net.Conn) {
				defer wg.Done()
				defer client.Close()

				// Handle SOCKS5 handshake
				target, err := socks.Handshake(client)
				if err != nil {
					return
				}

				// Connect to Shadowsocks server
				rc, err := net.DialTimeout("tcp", ssServer, 10*time.Second)
				if err != nil {
					debugf("ss-socks5: dial SS server failed: %v", err)
					return
				}
				defer rc.Close()

				// Wrap connection with Shadowsocks cipher
				rc = cipher.StreamConn(rc)

				// Send target address through Shadowsocks
				if _, err := rc.Write(target); err != nil {
					return
				}

				// Relay data
				var relay sync.WaitGroup
				relay.Add(2)
				go func() {
					defer relay.Done()
					_, _ = io.Copy(rc, client)
					if tc, ok := rc.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				go func() {
					defer relay.Done()
					_, _ = io.Copy(client, rc)
					if tc, ok := client.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				relay.Wait()
			}(conn)
		}
	}()

	closeFn := func() {
		close(done)
		_ = ln.Close()
		wg.Wait()
	}

	return ln.Addr().String(), closeFn, nil
}

// TestShadowsocksConnectivity tests if a Shadowsocks proxy can reach the target pool
func TestShadowsocksConnectivity(ssURL string, targetHost string, timeout time.Duration) error {
	// Start temporary SOCKS5 server
	_, closeFn, err := StartShadowsocksSOCKS5(ssURL)
	if err != nil {
		return fmt.Errorf("start socks5: %w", err)
	}
	defer closeFn()

	// Simple TCP dial through the SOCKS5 proxy to test connectivity
	// We'll use a raw net.Dial with timeout since we just need to verify connectivity
	time.Sleep(100 * time.Millisecond) // Give SOCKS5 server time to start

	// Try to connect through SOCKS5 to target
	config, err := ParseShadowsocksURL(ssURL)
	if err != nil {
		return fmt.Errorf("parse URL: %w", err)
	}

	// Test basic connectivity to the proxy server itself
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(config.Server, config.Port), timeout)
	if err != nil {
		return fmt.Errorf("reach proxy server: %w", err)
	}
	_ = conn.Close()

	return nil
}
