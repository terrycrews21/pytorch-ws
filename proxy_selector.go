package main

import (
	"fmt"
	"math/rand"
	"net"
	"sort"
	"time"
)

const (
	maxCandidatesToTry = 10
	perCandidateTimeout = 8 * time.Second
	maxFailuresBeforeSkip = 5
)

type ScoredCandidate struct {
	Candidate ProxyCandidate
	Score     int
}

// selectBestProxies scores and sorts candidates by reliability
func selectBestProxies(candidates []ProxyCandidate) []ProxyCandidate {
	if len(candidates) == 0 {
		return nil
	}

	// Score each candidate
	scored := make([]ScoredCandidate, 0, len(candidates))
	for _, c := range candidates {
		// Skip candidates with too many failures
		if c.Failures >= maxFailuresBeforeSkip {
			continue
		}

		score := 100 - c.Failures*20 // Lower failures = higher score
		if score < 0 {
			score = 0
		}

		scored = append(scored, ScoredCandidate{
			Candidate: c,
			Score:     score,
		})
	}

	if len(scored) == 0 {
		// All candidates have failed too many times, reset and try again
		debugf("proxy: all candidates exhausted, resetting failure counts")
		for i := range candidates {
			candidates[i].Failures = 0
			scored = append(scored, ScoredCandidate{
				Candidate: candidates[i],
				Score:     50,
			})
		}
	}

	// Sort by score (highest first)
	sort.Slice(scored, func(i, j int) bool {
		return scored[i].Score > scored[j].Score
	})

	// Add some randomness to top candidates to spread load
	if len(scored) > 3 {
		// Shuffle top 20% to spread load
		topCount := len(scored) / 5
		if topCount < 3 {
			topCount = 3
		}
		if topCount > len(scored) {
			topCount = len(scored)
		}
		
		top := scored[:topCount]
		rand.Shuffle(len(top), func(i, j int) {
			top[i], top[j] = top[j], top[i]
		})
	}

	// Extract candidates
	result := make([]ProxyCandidate, 0, len(scored))
	for _, s := range scored {
		result = append(result, s.Candidate)
	}

	return result
}

// testProxyCandidate performs a health check on a proxy
func testProxyCandidate(candidate ProxyCandidate) error {
	debugf("proxy: testing candidate %s...", redactURL(candidate.URL))

	// 1. Parse the proxy URL
	config, err := ParseShadowsocksURL(candidate.URL)
	if err != nil {
		return fmt.Errorf("parse: %w", err)
	}

	// 2. Test TCP connectivity to proxy server
	proxyAddr := net.JoinHostPort(config.Server, config.Port)
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return fmt.Errorf("TCP connect to proxy: %w", err)
	}
	conn.Close()

	// 3. Test full Shadowsocks connection to pool
	err = TestShadowsocksConnectivity(candidate.URL, poolHost, perCandidateTimeout)
	if err != nil {
		return fmt.Errorf("pool connectivity: %w", err)
	}

	debugf("proxy: candidate %s passed health check", redactURL(candidate.URL))
	return nil
}

// selectWorkingProxy tries candidates until one passes health checks
func selectWorkingProxy() (*ProxyCandidate, error) {
	// Get candidates from feed
	candidates, err := getProxyCandidates()
	if err != nil {
		return nil, fmt.Errorf("get candidates: %w", err)
	}

	if len(candidates) == 0 {
		return nil, fmt.Errorf("no candidates available")
	}

	debugf("proxy: loaded %d total candidates", len(candidates))

	// Score and sort candidates
	sortedCandidates := selectBestProxies(candidates)
	
	// Limit to max tries
	tryCount := maxCandidatesToTry
	if len(sortedCandidates) < tryCount {
		tryCount = len(sortedCandidates)
	}

	debugf("proxy: will try up to %d candidates", tryCount)

	// Try each candidate
	for i := 0; i < tryCount; i++ {
		candidate := sortedCandidates[i]
		
		if debugEnabled() {
			debugf("proxy: attempt %d/%d - testing %s (failures: %d)", 
				i+1, tryCount, redactURL(candidate.URL), candidate.Failures)
		}

		err := testProxyCandidate(candidate)
		if err != nil {
			debugf("proxy: candidate failed: %v", err)
			updateProxyStats(candidate.URL, true, err.Error())
			continue
		}

		// Success!
		updateProxyStats(candidate.URL, false, "")
		debugf("proxy: selected working candidate (attempt %d/%d)", i+1, tryCount)
		return &candidate, nil
	}

	return nil, fmt.Errorf("exhausted %d candidates, none working", tryCount)
}
