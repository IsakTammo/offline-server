package main

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func clearBoard() {
	board.Lock()
	board.small, board.full, board.kept, board.room, board.at = nil, nil, nil, boardBurst, time.Now()
	board.Unlock()
}

func pin(t *testing.T, n int, first byte, sheet bool) ([]string, int) {
	t.Helper()
	var all []byte
	var marks []string
	for i := range n {
		m := bytes.Repeat([]byte{first + byte(i)}, markLen)
		all = append(all, m...)
		marks = append(marks, string(m))
	}
	w := httptest.NewRecorder()
	handleBoard(w, httptest.NewRequest(http.MethodPost, "/board", strings.NewReader(`{"m":"`+base64.StdEncoding.EncodeToString(all)+`","f":`+strconv.FormatBool(sheet)+`}`)))
	return marks, w.Code
}

func TestBoard(t *testing.T) {
	clearBoard()
	defer clearBoard()
	now := time.Now()
	small, code := pin(t, 8, 1, false)
	full, code2 := pin(t, 64, 100, true)
	pinKept(append(bytes.Repeat([]byte{99}, markLen), make([]byte, 3*markLen)...)) // empty places say nothing
	s, f, k, _, left := turnBoard(now)
	if code != 200 || code2 != 200 || left || len(s) != 8*markLen || len(f) != 64*markLen || len(k) != markLen {
		t.Fatal(code, code2, left, len(s), len(f), len(k))
	}
	same := 0
	for i, m := range append(append([]string{}, small...), full...) {
		all := append(append([]byte{}, s...), f...)
		if !strings.Contains(string(all), m) {
			t.Fatal("a mark is missing")
		}
		if string(all[i*markLen:(i+1)*markLen]) == m {
			same++
		}
	}
	if same > 20 {
		t.Fatal("not shuffled", same)
	}
	if s, f, k, _, _ := turnBoard(now); len(s)+len(f)+len(k) != 0 {
		t.Fatal("something new, out of nothing")
	}
	for _, bad := range []string{`{}`, `{"m":""}`, `{"m":"AAAA"}`, `{"m":"` + base64.StdEncoding.EncodeToString(make([]byte, 65*8)) + `"}`, `x`} {
		w := httptest.NewRecorder()
		handleBoard(w, httptest.NewRequest(http.MethodPost, "/board", strings.NewReader(bad)))
		if w.Code != http.StatusBadRequest {
			t.Error(bad[:min(len(bad), 20)], w.Code)
		}
	}
}

// Someone who fills the board can't fill the phones' connections with it.
func TestBoardFlood(t *testing.T) {
	clearBoard()
	defer clearBoard()
	refused := 0
	for range 1000 {
		if _, code := pin(t, 64, 1, false); code == http.StatusServiceUnavailable {
			refused++
		}
	}
	if refused < 800 {
		t.Fatal("no limit", refused)
	}
	now, n := time.Now(), 0
	for i := range 100 { // ten seconds
		s, f, _, _, _ := turnBoard(now.Add(time.Duration(i) * 100 * time.Millisecond))
		n += len(s) + len(f)
		pin(t, 64, 1, false)
	}
	if n > boardBurst+11*boardRate {
		t.Fatal("too much", n)
	}
}
