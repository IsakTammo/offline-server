package main

// DROPS. A photo, a video, a voice message or a long text is cut into pieces
// that fill one cell each (mix.go). A phone puts every piece here by itself, at
// an address that means nothing (cryptoCore.js, DROPS), and whoever has the
// key can work out where they lie and fetch them, one by one.
//
// So this server never learns that two pieces belong together, how big a file
// is, who put it here, who it is for or what it is. Phones with the app open
// put pieces here and fetch some all the time, at a pace of their own, whether
// anything is sent or not. A piece that means nothing looks like any other.
//
//	PUT  /drop  stamp(38) marks(32) address(16) piece(6928)
//	GET  /drop?a=<address, hex>  a piece. With &t=1 nobody else needs it: it
//	     goes ten minutes later.
//	DELETE /drop?a=<address, hex>  everyone who needs it has it: it goes now.
//	     Whoever got it alone says so, and of one for a whole group whoever
//	     put it here, once all of them have confirmed it.
//
// If nobody says so a piece is kept for 30 days, or for 7 after someone first
// fetched it. The marks are for the board (board.go): they ride along to save a
// cell. The first of them is kept for a month: it says that a message lies here.
// All that just fits in one cell.
//
// All of them lie in one file, each in a place of the same size. What goes is
// overwritten and its place is used again. No time of day is written down.

import (
	"encoding/binary"
	"encoding/hex"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

const (
	dropLen    = 6928
	dropMarks  = 4 * markLen
	dropAddr   = 16
	dropHead   = dropAddr + 4 + 4 // address, day it came, day it was first fetched (dropTaken: may go)
	dropRecord = dropHead + dropLen
	dropTaken  = 1 << 31

	dropGrace   = 10 * time.Minute // after "nobody else needs it", should the answer get lost
	dropGone    = 24 * time.Hour   // a late copy of one that was deleted is not stored
	dropGoneMax = 500000
	dropDays    = 30
	dropDaysGot = 7
)

type address [dropAddr]byte

type dropState struct {
	addr      address
	came, got uint32
}

type dropStore struct {
	sync.Mutex
	f     *os.File
	most  int // places
	place map[address]int
	at    []dropState
	free  []int
	going []goingDrop           // in the order they go
	gone  map[address]time.Time // deleted, and until when we remember that. Only in memory
}

type goingDrop struct {
	at time.Time
	a  address
}

var (
	drops    *dropStore
	dropsDir string // also for the stamps that have been used
)

func today() uint32 { return uint32(time.Now().Unix() / 86400) }

func initDrops() {
	if mediaDir == "" {
		return
	}
	gb, _ := strconv.Atoi(os.Getenv("DROPS_GB"))
	if gb <= 0 {
		gb = 20
	}
	dropsDir = filepath.Join(mediaDir, "drops")
	err := os.MkdirAll(dropsDir, 0o700)
	var s *dropStore
	if err == nil {
		s, err = openDrops(filepath.Join(dropsDir, "all"), gb<<30/dropRecord)
	}
	if err != nil {
		log.Printf("drops: the file can't be used, photos and long messages are not stored")
		return
	}
	drops = s
	go func() {
		for range time.Tick(time.Minute) {
			s.sweep(time.Now())
			saveStamps()
		}
	}()
}

func openDrops(name string, most int) (*dropStore, error) {
	f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	s := &dropStore{f: f, most: most, place: map[address]int{}, gone: map[address]time.Time{}}
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	head := make([]byte, dropHead)
	for i := 0; i < int(st.Size()/dropRecord); i++ {
		if _, err := f.ReadAt(head, int64(i)*dropRecord); err != nil {
			return nil, err
		}
		d := dropState{came: binary.BigEndian.Uint32(head[dropAddr:]), got: binary.BigEndian.Uint32(head[dropAddr+4:])}
		copy(d.addr[:], head)
		s.at = append(s.at, d)
		if d.came == 0 {
			s.empty(i)
			continue
		}
		s.place[d.addr] = i
		if d.got&dropTaken != 0 {
			// Our answer may have got lost when we stopped.
			s.going = append(s.going, goingDrop{time.Now().Add(dropGrace), d.addr})
		}
	}
	return s, nil
}

// empty overwrites a place. The lock is held, or nobody else has the store yet.
func (s *dropStore) empty(i int) {
	if s.at[i].came != 0 {
		if s.place[s.at[i].addr] == i {
			delete(s.place, s.at[i].addr)
		}
		s.f.WriteAt(make([]byte, dropRecord), int64(i)*dropRecord)
	}
	s.at[i] = dropState{}
	s.free = append(s.free, i)
}

func (s *dropStore) put(a address, piece []byte) int {
	s.Lock()
	defer s.Unlock()
	if i, ok := s.place[a]; ok {
		// Sent again because our answer got lost.
		s.at[i].got &^= dropTaken
		return http.StatusOK
	}
	if _, ok := s.gone[a]; ok {
		return http.StatusOK // the same, and everyone has it already
	}
	i := len(s.at)
	if n := len(s.free); n > 0 {
		i = s.free[n-1]
		s.free = s.free[:n-1]
	} else if i >= s.most || mediaFull.Load() {
		return http.StatusInsufficientStorage
	} else {
		s.at = append(s.at, dropState{})
	}
	d := dropState{addr: a, came: today()}
	b := make([]byte, dropRecord)
	copy(b, a[:])
	binary.BigEndian.PutUint32(b[dropAddr:], d.came)
	copy(b[dropHead:], piece)
	if _, err := s.f.WriteAt(b, int64(i)*dropRecord); err != nil {
		s.free = append(s.free, i)
		return http.StatusInsufficientStorage
	}
	s.at[i] = d
	s.place[a] = i
	return http.StatusOK
}

func (s *dropStore) get(a address, last bool) []byte {
	s.Lock()
	defer s.Unlock()
	i, ok := s.place[a]
	if !ok {
		return nil
	}
	b := make([]byte, dropLen)
	if _, err := s.f.ReadAt(b, int64(i)*dropRecord+dropHead); err != nil {
		return nil
	}
	was := s.at[i].got
	got := was
	if got == 0 {
		got = today()
	}
	if last && got&dropTaken == 0 {
		got |= dropTaken
		s.going = append(s.going, goingDrop{time.Now().Add(dropGrace), a})
	}
	if got != was {
		s.at[i].got = got
		var w [4]byte
		binary.BigEndian.PutUint32(w[:], got)
		s.f.WriteAt(w[:], int64(i)*dropRecord+dropAddr+4)
	}
	return b
}

// remove: nobody needs it any more.
func (s *dropStore) remove(a address) {
	s.Lock()
	defer s.Unlock()
	i, ok := s.place[a]
	if !ok {
		return // and nothing to remember: or somebody in a group could keep out what is not written yet
	}
	s.empty(i)
	if len(s.gone) < dropGoneMax {
		s.gone[a] = time.Now().Add(dropGone)
	}
}

// sweep removes what has been taken or has lain here for too long.
func (s *dropStore) sweep(now time.Time) {
	s.Lock()
	defer s.Unlock()
	for a, until := range s.gone {
		if now.After(until) {
			delete(s.gone, a)
		}
	}
	n := 0
	for ; n < len(s.going) && now.After(s.going[n].at); n++ {
		if i, ok := s.place[s.going[n].a]; ok && s.at[i].got&dropTaken != 0 {
			s.empty(i)
		}
	}
	s.going = append([]goingDrop(nil), s.going[n:]...)
	// The fuller, the shorter: nobody can stop others by filling it up.
	days := uint32(dropDays)
	switch full := len(s.place) * 100 / s.most; {
	case full > 90:
		days = 2
	case full > 75:
		days = 7
	}
	day := uint32(now.Unix() / 86400)
	left := 5000 // not all at once: nobody else gets in meanwhile
	for i, d := range s.at {
		if left == 0 {
			break
		}
		if d.came == 0 || d.got&dropTaken != 0 {
			continue
		}
		if d.came+days < day || (d.got != 0 && d.got+dropDaysGot < day) {
			s.empty(i)
			left--
		}
	}
}

func handleDrop(w http.ResponseWriter, r *http.Request) {
	if drops == nil {
		http.Error(w, "full", http.StatusInsufficientStorage)
		return
	}
	switch r.Method {
	case http.MethodPut:
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, stampLen+dropMarks+dropAddr+dropLen))
		if err != nil || len(b) != stampLen+dropMarks+dropAddr+dropLen {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		stamp, b := b[:stampLen], b[stampLen:]
		if !spendStamp(stamp) {
			http.Error(w, "stamp", http.StatusForbidden)
			return
		}
		var a address
		copy(a[:], b[dropMarks:])
		if status := drops.put(a, b[dropMarks+dropAddr:]); status != http.StatusOK {
			http.Error(w, "full", status)
			return
		}
		pinKept(b[:markLen])
		// 0: the marks did not fit on the board and have to come again.
		if pinUp(b[markLen:dropMarks], false) {
			w.Write([]byte("1"))
		} else {
			w.Write([]byte("0"))
		}
	case http.MethodGet, http.MethodDelete:
		q := r.URL.Query()
		var a address
		b, err := hex.DecodeString(q.Get("a"))
		if err != nil || len(b) != dropAddr {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		copy(a[:], b)
		if r.Method == http.MethodDelete {
			// The same answer whether it was here or not.
			drops.remove(a)
			w.Write([]byte("1"))
			return
		}
		b = drops.get(a, q.Get("t") == "1")
		if b == nil {
			http.Error(w, "not here", http.StatusNotFound)
			return
		}
		w.Write(b)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
