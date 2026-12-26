package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMediaRefusesWhatItCannotName(t *testing.T) {
	ok := strings.Repeat("0a", 16)
	for id, want := range map[string]bool{ok: true, "": false, ok[:31]: false, ok + "0": false, strings.ToUpper(ok): false, "../" + ok[3:]: false} {
		if validMediaID(id) != want {
			t.Fatalf("validMediaID(%q) != %v", id, want)
		}
	}
	// Turned away before the database is touched (db is nil here).
	for _, r := range []*http.Request{
		httptest.NewRequest("POST", "/media", strings.NewReader("{}")),
		httptest.NewRequest("GET", "/media?id=x", nil),
		httptest.NewRequest("DELETE", "/media", nil),
	} {
		w := httptest.NewRecorder()
		handleMedia(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s %s: got %d", r.Method, r.URL, w.Code)
		}
	}
}

// Whoever asks before a part is here gets it the moment it is.
func TestMediaWaits(t *testing.T) {
	mediaDir = t.TempDir()
	defer func() { mediaDir = "" }()
	id := strings.Repeat("0b", 16)
	get := func(q string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/media?id="+id+q, nil)
		getMedia(w, r.WithContext(context.WithValue(r.Context(), mixKey{}, true)))
		return w
	}
	if get("").Code != http.StatusNotFound {
		t.Fatal("there already")
	}
	got := make(chan string)
	for range 2 {
		go func() { got <- get("&wait=1").Body.String() }()
	}
	time.Sleep(50 * time.Millisecond)
	if err := writePart(id, []byte("a part")); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	mediaHere(id)
	if a, b := <-got, <-got; a != "a part" || b != "a part" || time.Since(start) > time.Second {
		t.Fatal(a, b, time.Since(start))
	}
	if get("&wait=1").Body.String() != "a part" || mediaWaits.many != 0 || len(mediaWaits.on) != 0 {
		t.Fatal("still waiting")
	}
}
