package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Someone who has an id but not its delivery key is refused, and that must not
// count against the recipient.
func TestRefusedSendsDoNotCountAgainstRecipient(t *testing.T) {
	for i := 0; i < 2000; i++ {
		r := httptest.NewRequest(http.MethodPost, "/send", strings.NewReader(`{"to_id":"limit-test-bob","ciphertext":"SEALED2\nx","access":""}`))
		r.RemoteAddr = fmt.Sprintf("203.0.113.%d:1", i%5)
		w := httptest.NewRecorder()
		handleSend(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("request %d: got %d", i, w.Code)
		}
	}
	for i := 0; i < 1000; i++ {
		if !limSendTo.allow("limit-test-bob") {
			t.Fatalf("a friend was stopped at message %d", i+1)
		}
	}
}

// Made-up keys can fill the map, but not shut out real ones.
func TestLimiterFullOfMadeUpKeys(t *testing.T) {
	l := &limiter{rate: 100, burst: 1500, m: map[string]*bucket{}}
	for i := 0; i < limiterMax; i++ {
		l.allow(fmt.Sprint("x", i))
	}
	time.Sleep(50 * time.Millisecond)
	if !l.allow("bob") {
		t.Fatal("a real key was refused")
	}
}

// The janitor may only forget a bucket that is full again.
func TestSlowLimitSurvivesTheJanitor(t *testing.T) {
	l := &limiter{rate: 1.0 / 3600, burst: 5, m: map[string]*bucket{}}
	for l.allow("bob") {
	}
	l.m["bob"].last = time.Now().Add(-30 * time.Minute)
	l.sweep()
	if l.allow("bob") {
		t.Fatal("the limit started over")
	}
	l.m["bob"].last = time.Now().Add(-6 * time.Hour)
	l.sweep()
	if len(l.m) != 0 {
		t.Fatal("a full bucket was kept")
	}
}
