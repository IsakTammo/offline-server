package main

// THE BOARD. "Online", "delivered", "read" and "typing" are not sent to anyone.
// A phone pins them up here as marks of 8 bytes, and everyone who has the app
// open gets every mark, from their gate. Only the phone it is for knows it
// again: the key it is made with is one that the two of them share
// (cryptoCore.js, MARKS). So nobody here learns whose a mark is or who it is
// for.
//
// Two kinds:
//
//	short  who opens the app a while later has no use for them
//	kept   a message lies ready (drops.go). They are kept as long as it is
//	       (package marks), for whoever has the app closed.
//
// They go out at once, together with whatever else came in the same few
// milliseconds, in any order.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	mrand "math/rand/v2"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"offline/marks"
)

const (
	markLen    = marks.Len
	marksMost  = 64                   // in one go
	keptMost   = 16                   // for one stamp
	boardAfter = 8 * time.Millisecond // what comes meanwhile goes along
	boardRate  = 8 << 10              // short marks, bytes a second on average: every phone gets them all
	boardBurst = 64 << 10
	boardWaits = 80 << 10 // more than that is refused, and comes again
)

var (
	board = struct {
		sync.Mutex
		small, full, kept []byte // came since the last turn
		hellos            []byte // for the list too, each in one piece (gates.go)
		room              float64
		at                time.Time
		told              time.Time
	}{room: boardBurst, at: time.Now()}
	boardNew = make(chan struct{}, 1)
	boardLog *marks.Log
)

func initBoard(dir string) {
	var err error
	if boardLog, err = marks.Open(filepath.Join(dir, "marks")); err != nil {
		log.Fatalf("the list of marks: %v", err)
	}
}

// POST /board {"m": base64}
// POST /board?k=1, stamp and marks as bytes: receipts for someone who does not
// have the app open. These are kept, so they cost a stamp.
func handleBoard(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && r.URL.Query().Get("k") == "1" {
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, stampLen+keptMost*markLen))
		if err != nil || len(b) <= stampLen || (len(b)-stampLen)%markLen != 0 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if !spendStamp(b[:stampLen]) {
			http.Error(w, "stamp", http.StatusForbidden)
			return
		}
		pinKept(b[stampLen:])
		w.Write([]byte("1"))
		return
	}
	var req struct {
		M string `json:"m"`
		F bool   `json:"f"` // who is here: also for whoever opens the app in the next minutes
	}
	if r.Method != http.MethodPost || json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	m, err := base64.StdEncoding.DecodeString(req.M)
	if err != nil || len(m) == 0 || len(m)%markLen != 0 || len(m) > marksMost*markLen {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !pinUp(m, req.F) {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	w.Write([]byte(`{"ok":true}`))
}

func nudgeBoard() {
	select {
	case boardNew <- struct{}{}:
	default:
	}
}

// real leaves out the empty places, and what looks like the beginning of a hello:
// that costs a ticket (gates.go).
func real(m []byte) []byte {
	var out []byte
	for ; len(m) >= markLen; m = m[markLen:] {
		if !bytes.Equal(m[:markLen], make([]byte, markLen)) && !bytes.Equal(m[:markLen], helloMark) {
			out = append(out, m[:markLen]...)
		}
	}
	return out
}

// pinUp puts marks on the board. False: there is no room now.
func pinUp(m []byte, sheet bool) bool {
	if m = real(m); len(m) == 0 {
		return true
	}
	board.Lock()
	defer board.Unlock()
	room := len(board.small)+len(board.full) < boardWaits
	if room && sheet {
		board.full = append(board.full, m...)
	} else if room {
		board.small = append(board.small, m...)
	} else if time.Since(board.told) > time.Hour {
		board.told = time.Now()
		log.Print("the board is full: more people have the app open than it has room for")
	}
	if room {
		nudgeBoard()
	}
	return room
}

// pinKept: a message lies ready.
func pinKept(m []byte) {
	if m = real(m); len(m) == 0 {
		return
	}
	board.Lock()
	board.kept = append(board.kept, m...)
	board.Unlock()
	nudgeBoard()
}

// pinHello: somebody writes to someone new.
func pinHello(h []byte) {
	board.Lock()
	board.hellos = append(append(board.hellos, helloMark...), h...)
	board.Unlock()
	nudgeBoard()
}

func takeMarks(from *[]byte, most int) []byte {
	n := min(len(*from), max(0, most)/markLen*markLen)
	m := append([]byte(nil), (*from)[:n]...)
	*from = append([]byte(nil), (*from)[n:]...)
	return m
}

// mixed: in any order. Nobody is told which ones came together.
func mixed(m []byte) []byte {
	mrand.Shuffle(len(m)/markLen, func(i, j int) {
		var x [markLen]byte
		a, b := m[i*markLen:(i+1)*markLen], m[j*markLen:(j+1)*markLen]
		copy(x[:], a)
		copy(a, b)
		copy(b, x[:])
	})
	return m
}

// turnBoard takes what is new. left: some has to wait.
func turnBoard(now time.Time) (small, full, kept, hellos []byte, left bool) {
	board.Lock()
	defer board.Unlock()
	board.room = min(boardBurst, board.room+now.Sub(board.at).Seconds()*boardRate)
	board.at = now
	full = mixed(takeMarks(&board.full, int(board.room)))
	small = mixed(takeMarks(&board.small, int(board.room)-len(full)))
	board.room -= float64(len(full) + len(small))
	kept, board.kept = mixed(board.kept), nil
	hellos, board.hellos = board.hellos, nil
	return small, full, kept, hellos, len(board.full)+len(board.small) > 0
}

func keepBoard() {
	for range boardNew {
		time.Sleep(boardAfter)
		small, full, kept, hellos, left := turnBoard(time.Now())
		all := append(append([]byte(nil), kept...), hellos...)
		if len(all) > 0 && boardLog != nil {
			if err := boardLog.Add(all); err != nil {
				log.Print("the list of marks can't be written")
				board.Lock()
				board.kept = append(kept, board.kept...)
				board.hellos = append(hellos, board.hellos...)
				board.Unlock()
				left, all = true, nil
			}
		}
		// F: who opens the app in the next minutes gets these too. They say who is here.
		tellGates(len(all) > 0, append([]byte("M"), small...), append([]byte("F"), full...))
		if left {
			time.AfterFunc(100*time.Millisecond, nudgeBoard)
		}
	}
}
