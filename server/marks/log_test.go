package marks

import (
	"bytes"
	"testing"
	"time"
)

func many(from, n int) []byte {
	var b []byte
	for i := from; i < from+n; i++ {
		b = append(b, bytes.Repeat([]byte{byte(i)}, Len)...)
	}
	return b
}

func TestLog(t *testing.T) {
	dir := t.TempDir()
	at := time.Unix(1_800_000_000, 0)
	open := func() *Log {
		l, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		l.now = func() time.Time { return at }
		return l
	}
	l := open()
	id := l.ID()
	l.Add(many(0, 10))
	at = at.Add(24 * time.Hour)
	l.Add(many(10, 5))
	l = open()
	if l.ID() != id || l.End() != 15 {
		t.Fatal("not the same after a start", l.End())
	}
	var all []byte
	for from := uint64(0); from < l.End(); {
		b, first := l.Since(from, 4)
		all, from = append(all, b...), first+uint64(len(b)/Len)
	}
	if !bytes.Equal(all, many(0, 15)) {
		t.Fatal("not what was written")
	}
	// a copy
	c, _ := Open(t.TempDir())
	c.Follow(id)
	b, from := l.Since(0, 100)
	c.AddAt(b, from)
	if c.AddAt(many(8, 4), 8) != nil || c.End() != 12 {
		t.Fatal("what it had already", c.End())
	}
	if c.AddAt(many(14, 1), 14) != nil || c.End() != 15 {
		t.Fatal("after a hole")
	}
	if b, from := c.Since(3, 100); from != 14 || len(b) != Len {
		t.Fatal("a hole must not be filled with others", from)
	}
	// the oldest go
	at = at.Add(Days * 24 * time.Hour)
	l.Add(many(15, 1))
	if b, from := l.Since(0, 100); from != 10 || len(b) != 5*Len {
		t.Fatal("the first day should be gone", from, len(b)/Len)
	}
	// a new copy can start in the middle
	n, _ := Open(t.TempDir())
	if n.Follow(id) != nil || n.AddAt(many(10, 5), 10) != nil || n.End() != 15 {
		t.Fatal("a copy that starts late")
	}
}
