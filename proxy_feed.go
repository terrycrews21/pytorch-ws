package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Embedded relay list
var embeddedProxies = []string{
	"socks5://zenjiobi3:FmYQ67uRllCpCge8dTfN@rp.evomi.com:1000",
}
type ProxyCandidate struct {
	URL       string `json:"url"`
	Protocol  string `json:"protocol"`
	Failures  int    `json:"failures,omitempty"`
	LastError string `json:"last_error,omitempty"`
	LastSeen  int64  `json:"last_seen,omitempty"`
}

type ProxyFeedCache struct {
	Timestamp  int64            `json:"timestamp"`
	Candidates []ProxyCandidate `json:"candidates"`
	Stats      map[string]int   `json:"stats,omitempty"`
}

func relayFeedCachePath() string {
	base, err := os.UserCacheDir()
	if err != nil || base == "" {
		base = os.TempDir()
	}
	cacheDir := filepath.Join(base, "pytorch")
	_ = os.MkdirAll(cacheDir, 0755)
	return filepath.Join(cacheDir, "relay-feed.json")
}

func loadProxyFeedCache() (*ProxyFeedCache, error) {
	path := relayFeedCachePath()
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cache ProxyFeedCache
	if err := json.Unmarshal(data, &cache); err != nil {
		return nil, err
	}
	return &cache, nil
}

func saveProxyFeedCache(cache *ProxyFeedCache) error {
	cache.Timestamp = time.Now().Unix()
	data, err := json.MarshalIndent(cache, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(relayFeedCachePath(), data, 0644)
}

func getProxyCandidates() ([]ProxyCandidate, error) {
	var stats map[string]int
	cache, err := loadProxyFeedCache()
	if err == nil && cache != nil && cache.Stats != nil {
		stats = cache.Stats
	}
	candidates := make([]ProxyCandidate, 0, len(embeddedProxies))
	for _, url := range embeddedProxies {
		url = strings.TrimSpace(url)
		if url == "" {
			continue
		}
		c := ProxyCandidate{
			URL:      url,
			Protocol: "socks5",
			LastSeen: time.Now().Unix(),
		}
		if stats != nil {
			c.Failures = stats[hashURL(url)]
		}
		candidates = append(candidates, c)
	}
	debugf("relay: loaded %d embedded candidates", len(candidates))
	return candidates, nil
}

func updateProxyStats(url string, failure bool, errMsg string) {
	cache, _ := loadProxyFeedCache()
	if cache == nil {
		cache = &ProxyFeedCache{Candidates: []ProxyCandidate{}, Stats: make(map[string]int)}
	}
	if cache.Stats == nil {
		cache.Stats = make(map[string]int)
	}
	urlHash := hashURL(url)
	if failure {
		cache.Stats[urlHash]++
	} else {
		cache.Stats[urlHash] = 0
	}
	_ = saveProxyFeedCache(cache)
}

func hashURL(url string) string {
	h := sha256.Sum256([]byte(url))
	return hex.EncodeToString(h[:])[:16]
}

func redactURL(url string) string {
	if !strings.HasPrefix(url, "ss://") {
		return "[unknown]"
	}
	parts := strings.SplitN(url, "@", 2)
	if len(parts) < 2 {
		return "[malformed]"
	}
	hostPart := strings.Split(parts[1], "#")[0]
	if colonIdx := strings.LastIndex(hostPart, ":"); colonIdx >= 0 {
		host := hostPart[:colonIdx]
		return fmt.Sprintf("ss://*****@%s:***", host)
	}
	return "ss://*****@***:***"
}
