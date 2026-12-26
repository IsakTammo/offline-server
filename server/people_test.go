package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// What a hello does with a ticket is tested with the whole server
// (tests/net/first.mjs of the app).
func TestHello(t *testing.T) {
	clearBoard()
	defer clearBoard()
	testKeys(t)
	entry := bytes.Repeat([]byte{5}, helloLen)
	send := func(b []byte) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/hello", bytes.NewReader(b))
		handleHello(w, r.WithContext(context.WithValue(r.Context(), mixKey{}, true)))
		return w.Code
	}
	ticket := binary.BigEndian.AppendUint32(nil, relayKeys.weeks[0].ID)
	ticket = append(ticket, make([]byte, ticketLen-4)...)
	with := func(n byte, rest ...byte) []byte { return append(append(append([]byte(nil), ticket...), n), rest...) }
	for i, b := range [][]byte{ticket[:ticketLen-1], ticket, with(0), with(1), with(1, entry[1:]...), with(2, append(entry, entry...)...), with(0, make([]byte, wakeLen)...), with(1, append(entry, 1)...)} {
		if c := send(b); c != 400 {
			t.Fatal("nonsense", i, c)
		}
	}
	if c := send(with(1, entry...)); c != 403 {
		t.Fatal("a false ticket", c)
	}
	// Somebody pins something that looks like a hello: it is left out.
	pinHello(entry)
	pinKept(append(append([]byte(nil), helloMark...), bytes.Repeat([]byte{9}, markLen)...))
	_, _, kept, hellos, _ := turnBoard(time.Now())
	if !bytes.Equal(hellos, append(append([]byte(nil), helloMark...), entry...)) || len(kept) != markLen {
		t.Fatal("not on the board, or twice", len(hellos), len(kept))
	}
}

func TestPeople(t *testing.T) {
	ids := []string{}
	for i := range 700 {
		id := "00000000-0000-4000-8000-" + fmt.Sprintf("%012x", i)
		ids = append(ids, id)
		personNew(id)
		personNew(id) // twice is once
	}
	defer func() {
		for _, id := range ids {
			personGone(id)
		}
		if people.n != 0 || crowdSize() != 0 {
			t.Fatal("not gone", people.n)
		}
	}()
	if n := crowdSize(); n != 2 { // 700/128 = 5: four crowds of 175
		t.Fatal("bits", n)
	}
	// What the app has to find: the same tag and key from the id, and all of it.
	key := bytes.Repeat([]byte{4}, 91)
	p := &personRecord{Key: key, Head: -1, id: ids[0]}
	j, _ := json.Marshal(p)
	if !bytes.Contains(j, []byte(`"h":-1`)) {
		t.Fatal(string(j))
	}
	for _, q := range []string{"", "?p=00&n=0", "?p=0000&n=17", "?p=0000&n=-1", "?p=zz00&n=0", "?p=0001&n=0", "?p=6000&n=2"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/people"+q, nil)
		handlePeople(w, r.WithContext(context.WithValue(r.Context(), mixKey{}, true)))
		if w.Code != 400 {
			t.Fatal(q, w.Code)
		}
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/people?p=2000&n=3", nil)
	if handlePeople(w, r.WithContext(context.WithValue(r.Context(), mixKey{}, true))); w.Code != 409 {
		t.Fatal("less than a crowd", w.Code)
	}
}
