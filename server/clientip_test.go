package main

import (
	"net/http/httptest"
	"testing"
)

// A client must not be able to pick the IP the rate limits see.
func TestClientIPIgnoresSpoofedHeaders(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "203.0.113.7:5555"
	r.Header.Set("X-Real-IP", "1.2.3.4")
	r.Header.Set("X-Forwarded-For", "5.6.7.8")
	if got := clientIP(r); got != "203.0.113.7" {
		t.Fatalf("direct client spoofed its IP: got %s", got)
	}
	r.RemoteAddr = "127.0.0.1:4000" // nginx on the same machine
	if got := clientIP(r); got != "1.2.3.4" {
		t.Fatalf("X-Real-IP from nginx not used: got %s", got)
	}
	r.Header.Del("X-Real-IP")
	if got := clientIP(r); got != "127.0.0.1" {
		t.Fatalf("X-Forwarded-For must never be trusted: got %s", got)
	}
}

func TestTokenBucketAllowN(t *testing.T) {
	l := newLimiter(1, 10)
	if !l.allowN("k", 10) || l.allowN("k", 1) {
		t.Fatal("burst not enforced")
	}
}
