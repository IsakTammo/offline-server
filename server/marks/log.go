// Package marks keeps the marks that must not be missed: each says that a
// message lies ready (drops.go), and only the one it is for knows it again.
//
// They stand one after the other, 8 bytes each, and a phone remembers how far
// it has read. Everyone is given all of them, so nobody has to say which ones
// they wait for, or who they are. The relay has the list and each middle server
// a copy, so the relay does not even see when a phone reads it.
//
// One file per day. After Days they go, like the messages themselves.
package marks

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const (
	Len  = 8
	Days = 30
)

type day struct {
	day   int64
	first uint64 // number of its first mark
	n     uint64
	f     *os.File
}

type Log struct {
	mu   sync.Mutex
	dir  string
	id   [8]byte
	days []*day
	now  func() time.Time
}

// Open: dir is made if it is not there.
func Open(dir string) (*Log, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	l := &Log{dir: dir, now: time.Now}
	b, err := os.ReadFile(filepath.Join(dir, "id"))
	if err != nil || len(b) != 16 {
		rand.Read(l.id[:])
		if err := os.WriteFile(filepath.Join(dir, "id"), []byte(hex.EncodeToString(l.id[:])), 0o600); err != nil {
			return nil, err
		}
	} else if _, err := hex.Decode(l.id[:], b); err != nil {
		return nil, err
	}
	names, _ := filepath.Glob(filepath.Join(dir, "marks-*"))
	for _, n := range names {
		d := &day{}
		if _, err := fmt.Sscanf(filepath.Base(n), "marks-%d-%d", &d.day, &d.first); err != nil {
			continue
		}
		if d.f, err = os.OpenFile(n, os.O_RDWR, 0o600); err != nil {
			return nil, err
		}
		s, err := d.f.Stat()
		if err != nil {
			return nil, err
		}
		d.n = uint64(s.Size()) / Len // half a mark at the end: the power went
		l.days = append(l.days, d)
	}
	sort.Slice(l.days, func(i, j int) bool {
		return l.days[i].first < l.days[j].first || (l.days[i].first == l.days[j].first && l.days[i].day < l.days[j].day)
	})
	return l, nil
}

func (l *Log) ID() [8]byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.id
}

func (l *Log) end() uint64 {
	if len(l.days) == 0 {
		return 0
	}
	d := l.days[len(l.days)-1]
	return d.first + d.n
}

// End is the number that the next mark gets.
func (l *Log) End() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.end()
}

// Add puts marks at the end.
func (l *Log) Add(m []byte) error { return l.addAt(m, nil) }

// AddAt is for a copy: from is the number of the first one. What it has already
// is left out. A hole: it was away so long that some are gone, and starts again.
func (l *Log) AddAt(m []byte, from uint64) error { return l.addAt(m, &from) }

func (l *Log) addAt(m []byte, from *uint64) error {
	if len(m)%Len != 0 {
		return errors.New("half a mark")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	end := l.end()
	if from != nil {
		switch {
		case *from > end:
			for len(l.days) > 0 {
				l.drop()
			}
			end = *from
		case *from < end:
			m = m[min(uint64(len(m)), (end-*from)*Len):]
		}
	}
	if len(m) == 0 {
		return nil
	}
	today := l.now().Unix() / 86400
	if len(l.days) == 0 || l.days[len(l.days)-1].day < today {
		f, err := os.OpenFile(filepath.Join(l.dir, fmt.Sprintf("marks-%d-%d", today, end)), os.O_CREATE|os.O_TRUNC|os.O_RDWR, 0o600)
		if err != nil {
			return err
		}
		l.days = append(l.days, &day{day: today, first: end, f: f})
		for len(l.days) > 1 && l.days[0].day < today-Days {
			l.drop()
		}
	}
	d := l.days[len(l.days)-1]
	if _, err := d.f.WriteAt(m, int64(d.n)*Len); err != nil {
		return err
	}
	d.n += uint64(len(m)) / Len
	return nil
}

func (l *Log) drop() {
	d := l.days[0]
	d.f.Close()
	os.Remove(d.f.Name())
	l.days = l.days[1:]
}

// Since gives marks from that number on, most of them, and the number of the
// first one: later than asked for if the oldest are gone.
func (l *Log) Since(from uint64, most int) ([]byte, uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.days) == 0 {
		return nil, from
	}
	from = max(from, l.days[0].first)
	for _, d := range l.days {
		if from >= d.first+d.n {
			continue
		}
		b := make([]byte, min(uint64(most), d.first+d.n-from)*Len)
		if _, err := d.f.ReadAt(b, int64(from-d.first)*Len); err != nil {
			return nil, from
		}
		return b, from
	}
	return nil, l.end()
}

// Follow makes this a copy of another log. If it was one of a different log it
// starts again.
func (l *Log) Follow(id [8]byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.id == id {
		return nil
	}
	for len(l.days) > 0 {
		l.drop()
	}
	l.id = id
	return os.WriteFile(filepath.Join(l.dir, "id"), []byte(hex.EncodeToString(id[:])), 0o600)
}

// Head is what goes before marks on their way: id(8) number of the first(8).
func Head(id [8]byte, from uint64) []byte {
	return binary.BigEndian.AppendUint64(append([]byte{}, id[:]...), from)
}

func ReadHead(b []byte) (id [8]byte, from uint64, rest []byte, ok bool) {
	if len(b) < 16 {
		return
	}
	copy(id[:], b)
	return id, binary.BigEndian.Uint64(b[8:]), b[16:], true
}
