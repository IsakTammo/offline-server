package main

// turn_credentials.go — short-lived TURN credentials for calls.
//
// The TURN shared secret lives only on the server (environment variable
// TURN_SECRET, the same value as coturn's static-auth-secret). The app never
// holds it: it asks this endpoint for a time-limited username/password in the
// standard coturn "TURN REST API" format and caches it until it is about to
// expire. This is the same model Signal uses for its call relays.
//
// Privacy: the request carries no account id, and the username contains no
// id either (only an expiry time and random bytes), so neither this server
// nor coturn can tie relay usage to a person. Requests are rate-limited per
// IP address in memory only; nothing is logged or stored.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const turnCredentialTTL = 12 * time.Hour

func turnSecret() string { return os.Getenv("TURN_SECRET") }

func turnHost() string {
	if h := os.Getenv("TURN_HOST"); h != "" {
		return h
	}
	return "turn.offlineapp.org"
}

type turnResponse struct {
	Username   string   `json:"username"`
	Credential string   `json:"credential"`
	TTL        int      `json:"ttl"`
	URIs       []string `json:"uris"`
}

// Per-IP rate limit, in memory only (never written anywhere).
var turnLimiter = struct {
	sync.Mutex
	hits  map[string]int
	reset time.Time
}{hits: map[string]int{}}

const turnRequestsPerHour = 60

func turnAllowed(ip string) bool {
	turnLimiter.Lock()
	defer turnLimiter.Unlock()
	if time.Now().After(turnLimiter.reset) {
		turnLimiter.hits = map[string]int{}
		turnLimiter.reset = time.Now().Add(time.Hour)
	}
	turnLimiter.hits[ip]++
	return turnLimiter.hits[ip] <= turnRequestsPerHour
}

// clientIP: the X-Real-IP header is trusted only when the request comes from
// nginx on this machine; anyone else could write any address into it.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		if xr := strings.TrimSpace(r.Header.Get("X-Real-IP")); xr != "" {
			return xr
		}
	}
	return host
}

func handleTurnCredentials(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	secret := turnSecret()
	if secret == "" {
		http.Error(w, "turn not configured", http.StatusServiceUnavailable)
		return
	}
	if !viaMix(r) && !turnAllowed(clientIP(r)) {
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	}

	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		http.Error(w, "error", http.StatusInternalServerError)
		return
	}
	expires := time.Now().Add(turnCredentialTTL).Unix()
	username := fmt.Sprintf("%d:%s", expires, hex.EncodeToString(nonce))

	mac := hmac.New(sha1.New, []byte(secret))
	mac.Write([]byte(username))
	credential := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	host := turnHost()
	resp := turnResponse{
		Username:   username,
		Credential: credential,
		TTL:        int(turnCredentialTTL.Seconds()),
		URIs: []string{
			"stun:" + host + ":3478",
			"turn:" + host + ":3478?transport=udp",
			"turn:" + host + ":3478?transport=tcp",
			"turns:" + host + ":5349?transport=tcp",
		},
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(resp)
}
