package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"offline/marks"
	"offline/wire"
)

type fakeApple struct {
	sync.Mutex
	got []string
}

func (a *fakeApple) Alert(token, kind string) error {
	a.Lock()
	defer a.Unlock()
	a.got = append(a.got, "alert "+token[:2]+" "+kind)
	return nil
}

func (a *fakeApple) Ring(token, kind, hint string) error {
	a.Lock()
	defer a.Unlock()
	a.got = append(a.got, "ring "+token[:2]+" "+kind+" "+hint)
	return nil
}

// after: what Apple has got when `wait` has passed. A slow machine gets a little
// longer, but less than askMessage and backIn, so "at once" still means that.
func (a *fakeApple) after(t *testing.T, wait time.Duration, want ...string) {
	t.Helper()
	time.Sleep(wait)
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		a.Lock()
		n := len(a.got)
		a.Unlock()
		if n >= len(want) {
			break
		}
	}
	a.Lock()
	defer a.Unlock()
	if strings.Join(a.got, "|") != strings.Join(want, "|") {
		t.Fatalf("Apple got %q, not %q", a.got, want)
	}
	a.got = nil
}

func hereMsg(m map[string]any) []byte {
	b, _ := json.Marshal(m)
	out := make([]byte, wire.LinkHead+wire.CellLen)
	out[0] = wire.KindHere
	copy(out[wire.LinkHead:], b)
	return out
}

// wakeBox as a phone or the relay makes it.
func wakeBox(t *testing.T, g *gate, at time.Time, kind, hint string, wids ...string) []byte {
	t.Helper()
	var w [][]byte
	for _, x := range wids {
		b, _ := hex.DecodeString(x)
		w = append(w, b)
	}
	p, _ := json.Marshal(map[string]any{"w": w, "k": kind, "h": hint})
	head := binary.BigEndian.AppendUint32(nil, uint32(at.Unix()))
	head = append(binary.BigEndian.AppendUint16(head, uint16(len(p))), p...)
	b, _, _, err := wire.SealBigHead(g.keys.Public(), head)
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte("W"), b...)
}

func TestWaking(t *testing.T) {
	_, m, url, _ := setup(t)
	apple := &fakeApple{}
	m.g.push = apple
	secret := bytes.Repeat([]byte{7}, 32)
	tok := func(x string) string { return strings.Repeat(x, 32) }
	me := map[string]any{"s": secret, "n": []string{"p1", "r1"}, "a": tok("aa"), "v": tok("bb"), "o": "fg", "at": -1}
	p1, r1 := wid(secret, "p1"), wid(secret, "r1")
	now := func(kind, hint string, w ...string) {
		m.g.fromRelay(wakeBox(t, m.g, time.Now(), kind, hint, w...))
	}
	paid := func(kind, hint string, w ...string) {
		b := wakeBox(t, m.g, time.Now(), kind, hint, w...)
		b[0] = 'P'
		m.g.fromRelay(b)
	}
	c, err := dial(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.WriteMessage(websocket.BinaryMessage, hereMsg(me))
	read := func() []byte {
		t.Helper()
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, b, err := c.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if b := read(); b[0] != wire.KindMarks || b[1] != 'B' || len(b) != wire.LinkHead+16 {
		t.Fatal("not told where the log is", b)
	}

	// The app is open and says that it shows it: Apple hears nothing.
	now("", "", p1)
	b := read()
	if b[0] != wire.KindAsk || b[1] != 0 {
		t.Fatal(b)
	}
	c.WriteMessage(websocket.BinaryMessage, hereMsg(map[string]any{"saw": binary.BigEndian.Uint32(b[2:]), "ok": true}))
	apple.after(t, 100*time.Millisecond)
	// A stranger, without a ticket: nothing. With one, and the app says no: a
	// notification.
	now("", "", r1)
	paid("", "", r1)
	b = read()
	if b[0] != wire.KindAsk {
		t.Fatal(b)
	}
	c.WriteMessage(websocket.BinaryMessage, hereMsg(map[string]any{"saw": binary.BigEndian.Uint32(b[2:]), "ok": false}))
	apple.after(t, 100*time.Millisecond, "alert aa ")
	// A call, and no answer from the app.
	now("audio", "h1", p1)
	if b = read(); b[0] != wire.KindAsk || b[1] != 1 {
		t.Fatal(b)
	}
	apple.after(t, askCall+200*time.Millisecond, "ring bb audio h1")
	// The same call again does not ring again.
	c.WriteMessage(websocket.BinaryMessage, hereMsg(map[string]any{"o": "bg"}))
	time.Sleep(50 * time.Millisecond)
	now("audio", "h1", p1)
	apple.after(t, 100*time.Millisecond)
	// In the background: at once. A copy of a box: nothing.
	box := wakeBox(t, m.g, time.Now(), "", "", p1)
	m.g.fromRelay(box)
	m.g.fromRelay(box)
	apple.after(t, 100*time.Millisecond, "alert aa ")
	// Too old, for nobody we know, or locked to another gate.
	m.g.fromRelay(wakeBox(t, m.g, time.Now().Add(-time.Hour), "", "", p1))
	now("", "", wid(bytes.Repeat([]byte{8}, 32), "p1"))
	other, _ := newGate(t.TempDir())
	m.g.fromRelay(wakeBox(t, other, time.Now(), "", "", p1))
	// A call that lay on the relay for minutes is a missed one.
	m.g.fromRelay(wakeBox(t, m.g, time.Now().Add(-3*time.Minute), "video", "h2", p1))
	apple.after(t, 100*time.Millisecond, "alert aa ")

	// Gone without a word: not yet, they may be back in a moment. A call: at once.
	c.WriteMessage(websocket.BinaryMessage, hereMsg(map[string]any{"o": "fg"}))
	time.Sleep(50 * time.Millisecond)
	c.Close()
	time.Sleep(50 * time.Millisecond)
	now("", "", p1)
	now("video", "h3", p1)
	apple.after(t, 200*time.Millisecond, "ring bb video h3")
	k := m.g.byWid[p1]
	m.g.mu.Lock()
	later := k.later != nil
	m.g.mu.Unlock()
	if !later {
		t.Fatal("no notification waits")
	}

	// The gate starts again: it still knows the phone, and has no address or id.
	g2, err := newGate(filepath.Dir(m.g.dir))
	if err != nil || g2.byWid[p1] == nil || g2.byWid[r1] == nil || g2.byWid[p1].Voip != tok("bb") {
		t.Fatal("forgotten", err)
	}
	files, _ := filepath.Glob(filepath.Join(m.g.dir, "*"))
	f, _ := os.ReadFile(files[0])
	if len(files) != 1 || strings.Contains(string(f), "127.0.0.1") {
		t.Fatal(files, string(f))
	}

	// Someone who was blocked: the phone goes by another name now.
	c, _ = dial(url, nil)
	me["n"], me["o"] = []string{"p2", "r1"}, "bg"
	c.WriteMessage(websocket.BinaryMessage, hereMsg(me))
	// It is back, and not on the screen: what waited does not wait any more.
	apple.after(t, 100*time.Millisecond, "alert aa ")
	now("", "", p1)
	apple.after(t, 100*time.Millisecond)
	now("", "", wid(secret, "p2"))
	apple.after(t, 100*time.Millisecond, "alert aa ")
	me["o"] = "forget"
	c.WriteMessage(websocket.BinaryMessage, hereMsg(me))
	time.Sleep(50 * time.Millisecond)
	now("", "", wid(secret, "p2"))
	apple.after(t, 100*time.Millisecond)
	if files, _ := filepath.Glob(filepath.Join(m.g.dir, "*")); len(files) != 0 {
		t.Fatal("still on disk", files)
	}
}

// Every phone gets the same marks: what it missed first, then the rest.
func TestOddLogNames(t *testing.T) {
	_, _, url, _ := setup(t)
	for _, name := range []string{"", "zz", "0102", strings.Repeat("a", 17), strings.Repeat("a", 18), strings.Repeat("a", 900)} {
		c, err := dial(url, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.WriteMessage(websocket.BinaryMessage, hereMsg(map[string]any{"o": "fg", "log": name, "id": name, "at": 0}))
		c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		for err == nil {
			_, _, err = c.ReadMessage()
		}
		if e, ok := err.(net.Error); !ok || !e.Timeout() {
			t.Errorf("%.20q closed the connection: %v", name, err)
		}
		c.Close()
	}
}

func TestMarksReachEveryone(t *testing.T) {
	f, m, url, _ := setup(t)
	f.Lock()
	hello := f.hello
	f.Unlock()
	if len(hello) != 1 || len(hello[0]) != 17 || hello[0][0] != 'H' {
		t.Fatal("the relay is not told how far we have the log", hello)
	}
	id := [8]byte{1, 2, 3}
	mark := func(x byte) []byte { return bytes.Repeat([]byte{x}, marks.Len) }
	send := func(what string, parts ...[]byte) {
		f.Lock()
		f.cells.WriteMessage(websocket.TextMessage, append([]byte(what), bytes.Join(parts, nil)...))
		f.Unlock()
	}
	send("B", marks.Head(id, 0), mark(1), mark(2))
	send("F", bytes.Repeat(mark(3), 64))
	send("M", mark(4))
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		m.g.mu.Lock()
		n := len(m.g.recent)
		m.g.mu.Unlock()
		if n == 2 { // the full sheet and the last mark
			break
		}
	}
	read := func(at any, gone int) (got string, n int) {
		c, err := dial(url, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.WriteMessage(websocket.BinaryMessage, hereMsg(map[string]any{"o": "fg", "id": hex.EncodeToString(id[:]), "at": at, "gone": gone}))
		time.Sleep(50 * time.Millisecond)
		send("M", mark(5))
		for {
			c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			_, b, err := c.ReadMessage()
			if err != nil {
				return
			}
			got += string(b[1])
			b = b[wire.LinkHead:]
			if got[len(got)-1] == 'B' {
				b = b[16:]
			}
			for ; len(b) > 0; b = b[marks.Len:] {
				if got[len(got)-1] != b[0]+'0' {
					got += string(b[0] + '0')
				}
				n++
			}
		}
	}
	for at, want := range map[int]string{0: "B12F3M5", 1: "B2F3M5", 2: "BF3M5", -1: "B12F3M5"} {
		if got, _ := read(at, 0); got != want {
			t.Error("from", at, "got", got, "not", want)
		}
	}
	// Somebody new gets what was pinned up a moment before they came, and nothing older.
	m.g.mu.Lock()
	m.g.ends = []end{{time.Now().Add(-time.Hour), 0}, {time.Now().Add(-2 * newFor), 1}}
	m.g.grows()
	m.g.mu.Unlock()
	if got, _ := read(-1, 0); got != "B2F3M5" {
		t.Error("somebody new got", got)
	}
	// A connection that was away for a moment.
	if got, _ := read(2, 60); !strings.HasPrefix(got, "BF3M4") {
		t.Error("back after a minute, got", got)
	}
	if m.g.log.End() != 2 {
		t.Fatal(m.g.log.End())
	}
}

func TestListOfGates(t *testing.T) {
	_, m, url, _ := setup(t)
	g := m.g
	join := func() *websocket.Conn {
		c, err := dial(url, nil)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a := join()
	a.WriteMessage(websocket.BinaryMessage, hereMsg(map[string]any{"at": -1}))
	list := func(v string) []byte { return []byte(`{"body":"{\"v\":` + v + `}","sig":"AAAA"}`) }
	told := func(c *websocket.Conn, want byte) {
		t.Helper()
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		for {
			_, b, err := c.ReadMessage()
			if err != nil {
				t.Fatal("not told:", err)
			}
			if b[0] == wire.KindList {
				if len(b) != wire.LinkHead+4 || b[wire.LinkHead+3] != want {
					t.Fatal("told", b)
				}
				return
			}
		}
	}
	time.Sleep(50 * time.Millisecond)
	g.fromRelay(append([]byte{'L'}, list("3")...))
	told(a, 3)
	defer a.Close()
	b := join() // comes later, and to a gate that has been started again
	b.WriteMessage(websocket.BinaryMessage, hereMsg(map[string]any{"at": -1}))
	told(b, 3)
	g, err := newGate(filepath.Dir(g.dir))
	if err != nil || g.listV != 3 || !bytes.Equal(g.list, list("3")) {
		t.Fatal("it does not keep the list", err)
	}
}

func TestAboutOtherGates(t *testing.T) {
	_, m, _, _ := setup(t)
	file := filepath.Join(filepath.Dir(m.g.dir), "peers")
	m.g.fromRelay([]byte(`A{"peers":["10.9.0.2","10.9.0.5","rubbish; rm x"],"names":["mix3.sim"]}`))
	if b, _ := os.ReadFile(file); string(b) != "10.9.0.2\n10.9.0.5\n" {
		t.Fatalf("the call servers: %q", b)
	}
	if !m.g.oldName("mix3.sim") || m.g.oldName("mix4.sim") {
		t.Fatal("the names of gates that are gone")
	}
	m.g.fromRelay([]byte("Arubbish"))
	m.g.fromRelay([]byte(`A{"peers":[]}`))
	if b, _ := os.ReadFile(file); len(b) == 0 {
		t.Fatal("nothing told, and the addresses are gone")
	}
}
