package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"offline/keytree"
	"offline/wire"
)

// fakeRelay answers every cell and writes down all it can see.
type fakeRelay struct {
	sync.Mutex
	k       *wire.Keys
	order   []uint32
	seen    []string // headers and addresses
	marks   []byte
	pongs   int
	tunnels []*websocket.Conn
	cells   *websocket.Conn
	hello   [][]byte
}

func (f *fakeRelay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.Lock()
	for n, v := range r.Header {
		f.seen = append(f.seen, n+": "+strings.Join(v, ","))
	}
	f.Unlock()
	if r.URL.Path == "/keys" {
		p := f.k.Public()
		body, _ := json.Marshal(wire.KeyList{ID: p.ID, X25519: p.X.Bytes(), MLKEM768: p.Kem.Bytes()})
		json.NewEncoder(w).Encode(map[string]any{"body": string(body), "sig": []byte("x")})
		return
	}
	up := websocket.Upgrader{}
	c, err := up.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer c.Close()
	if r.URL.Path == "/tunnel" {
		c.SetPongHandler(func(string) error {
			f.Lock()
			f.pongs++
			f.Unlock()
			return nil
		})
		f.Lock()
		f.tunnels = append(f.tunnels, c)
		f.Unlock()
	}
	if r.URL.Path == "/cells" {
		f.Lock()
		f.cells = c
		f.Unlock()
	}
	for {
		kind, b, err := c.ReadMessage()
		if err != nil {
			return
		}
		if kind == websocket.TextMessage {
			f.Lock()
			f.hello = append(f.hello, b)
			f.Unlock()
			continue
		}
		if r.URL.Path == "/tunnel" {
			c.WriteMessage(websocket.BinaryMessage, b)
			continue
		}
		for len(b) > 0 {
			size := 5 + wire.CellLen
			if b[0]&wire.LinkSmall != 0 {
				size = 5 + wire.SmallCell
			}
			s, err := wire.OpenCell(f.k, b[5:size])
			if err != nil {
				return
			}
			f.Lock()
			f.order = append(f.order, binary.BigEndian.Uint32(b[1:]))
			if s.Plain[0] != 0 {
				f.marks = append(f.marks, s.Plain[0])
			}
			f.Unlock()
			out := append(append(append([]byte{}, b[1:5]...), 0), wire.SealReply(s, s.Plain[:1], len(s.Plain) > wire.SmallRoom)...)
			c.WriteMessage(websocket.BinaryMessage, out)
			b = b[size:]
		}
	}
}

func setup(t *testing.T) (*fakeRelay, *middle, string, *tls.Config) {
	t.Helper()
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	kem, _ := mlkem.GenerateKey768()
	f := &fakeRelay{k: &wire.Keys{ID: 5, X: x, Kem: kem}}
	relayCert, err := wire.OwnCert(t.TempDir(), "relay")
	if err != nil {
		t.Fatal(err)
	}
	midCert, err := wire.OwnCert(t.TempDir(), "mid")
	if err != nil {
		t.Fatal(err)
	}
	rs := httptest.NewUnstartedServer(f)
	rs.TLS = wire.LinkTLS(relayCert, func() []string { return []string{certPin(midCert)} })
	rs.StartTLS()
	t.Cleanup(rs.Close)
	t.Setenv("RELAY_PIN", certPin(relayCert))
	g, err := newGate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := newMiddle(rs.Listener.Addr().String(), midCert, g)
	for i := 0; !m.relayUp(); i++ {
		if i > 100 {
			t.Fatal("no connection to the relay")
		}
		time.Sleep(20 * time.Millisecond)
	}
	m.loadKeysForTest(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1", m.phone)
	ps := httptest.NewServer(mux)
	t.Cleanup(ps.Close)
	return f, m, "ws" + strings.TrimPrefix(ps.URL, "http") + "/v1", rs.TLS
}

func (m *middle) loadKeysForTest(t *testing.T) {
	linkClient.Do(func() {})
	linkClient.c = &http.Client{Transport: &http.Transport{TLSClientConfig: m.tls}}
	if m.loadKeys() == nil {
		t.Fatal("no keys")
	}
}

func cellFrom(t *testing.T, k *wire.PublicKeys, class byte, no uint32, mark byte) ([]byte, *wire.Answer) {
	c, a, err := wire.SealCell(k, []byte{mark})
	if err != nil {
		t.Fatal(err)
	}
	b := append([]byte{wire.KindCell, class}, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(b[2:], no)
	return append(b, c...), a
}

func dial(url string, h http.Header) (*websocket.Conn, error) {
	c, _, err := websocket.DefaultDialer.Dial(url, h)
	return c, err
}

func TestNothingWaitsAndTunnel(t *testing.T) {
	f, _, url, _ := setup(t)
	c, err := dial(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	at := time.Now()
	for _, class := range []byte{wire.ClassNormal, wire.ClassNow} {
		b, a := cellFrom(t, f.k.Public(), class, 1, 9)
		c.WriteMessage(websocket.BinaryMessage, b)
		if _, r, err := c.ReadMessage(); err != nil || r[1] != 0 {
			t.Fatal(err)
		} else if _, err := a.Open(r[wire.LinkHead:]); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(at); d > 100*time.Millisecond {
		t.Fatal("something waited", d)
	}
	c.WriteMessage(websocket.BinaryMessage, []byte{7})
	if _, r, err := c.ReadMessage(); err != nil || !bytes.Equal(r, []byte{7}) {
		t.Fatal("no sign of life", err)
	}
	fr := make([]byte, wire.LinkHead+wire.FrameLen)
	rand.Read(fr)
	copy(fr, []byte{wire.KindTunnel, 0, 0, 0, 0, 0})
	for i := 0; i < 3; i++ {
		c.WriteMessage(websocket.BinaryMessage, fr)
		if _, r, err := c.ReadMessage(); err != nil || !bytes.Equal(r, fr) {
			t.Fatal("tunnel", err)
		}
	}
	// Signed out: the connection to the relay closes, the phone's stays.
	c.WriteMessage(websocket.BinaryMessage, []byte{wire.KindTunnel})
	c.WriteMessage(websocket.BinaryMessage, []byte{7})
	if _, r, err := c.ReadMessage(); err != nil || !bytes.Equal(r, []byte{7}) {
		t.Fatal("signed out", err)
	}
	c.WriteMessage(websocket.BinaryMessage, fr)
	if _, r, err := c.ReadMessage(); err != nil || !bytes.Equal(r, fr) {
		t.Fatal("signed in again", err)
	}
	c.WriteMessage(websocket.BinaryMessage, fr[:100])
	if _, _, err := c.ReadMessage(); err == nil {
		t.Fatal("a frame of another size accepted")
	}
}

// The connections that wait for the next phone have to stay alive, and the
// ones that did not must never be given to a phone.
func TestSparesStayAlive(t *testing.T) {
	f, _, url, _ := setup(t)
	count := func(what func() int, n int) {
		t.Helper()
		for i := 0; ; i++ {
			f.Lock()
			got := what()
			f.Unlock()
			if got >= n {
				return
			}
			if i > 200 {
				t.Fatal("waited for", n, "got", got)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	count(func() int { return len(f.tunnels) }, sparTunnels)
	f.Lock()
	first := append([]*websocket.Conn{}, f.tunnels...)
	f.Unlock()
	for _, c := range first {
		c.WriteControl(websocket.PingMessage, nil, time.Now().Add(time.Second))
	}
	count(func() int { return f.pongs }, sparTunnels)
	for _, c := range first {
		c.Close()
	}
	time.Sleep(100 * time.Millisecond)
	c, err := dial(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fr := make([]byte, wire.LinkHead+wire.FrameLen)
	copy(fr, []byte{wire.KindTunnel, 0, 0, 0, 0, 0, 7})
	at := time.Now()
	c.WriteMessage(websocket.BinaryMessage, fr)
	if _, r, err := c.ReadMessage(); err != nil || !bytes.Equal(r, fr) {
		t.Fatal("tunnel over a dead connection", err)
	}
	if d := time.Since(at); d > 300*time.Millisecond {
		t.Fatal("slow", d)
	}
}

func TestStrangersCantConnect(t *testing.T) {
	_, m, _, _ := setup(t)
	bad, _ := wire.OwnCert(t.TempDir(), "mid")
	d := websocket.Dialer{TLSClientConfig: wire.LinkTLS(bad, relayPins)}
	if c, _, err := d.Dial("wss://"+m.link+"/cells", nil); err == nil {
		if _, _, err = c.ReadMessage(); err == nil {
			t.Fatal("a stranger was let in")
		}
	}
	d = websocket.Dialer{TLSClientConfig: wire.LinkTLS(bad, func() []string { return []string{"AAAA"} })}
	if _, _, err := d.Dial("wss://"+m.link+"/cells", nil); err == nil {
		t.Fatal("a false relay was believed")
	}
}

// ── Witness ─────────────────────────────────────────────────────────────────

type fakeLog struct {
	sync.Mutex
	key  ed25519.PrivateKey
	es   []keytree.Entry
	at   int64
	co   int
	root *keytree.Hash
}

func (l *fakeLog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.Lock()
	defer l.Unlock()
	switch r.URL.Path {
	case "/log/head":
		var tr keytree.Tree
		for _, e := range l.es {
			tr.Append(e.Leaf())
		}
		h := keytree.Head{Size: tr.Size(), Root: tr.Root(tr.Size()), Time: l.at}
		json.NewEncoder(w).Encode(map[string]any{"head": h.Text(), "sig": keytree.SignHead(l.key, h.Text())})
	case "/log/entries":
		from, _ := strconv.Atoi(r.URL.Query().Get("from"))
		var b []byte
		for _, e := range l.es[from:] {
			b = append(b, e[:]...)
		}
		json.NewEncoder(w).Encode(map[string]any{"entries": b})
	case "/log/cosign":
		l.co++
	}
}

func startWitness(t *testing.T, dir string) (*fakeLog, *witness) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	l := &fakeLog{key: priv, at: 100}
	for i := 0; i < 20; i++ {
		l.es = append(l.es, keytree.NewEntry("id"+strconv.Itoa(i), []byte{byte(i)}))
	}
	s := httptest.NewServer(l)
	t.Cleanup(s.Close)
	t.Setenv("LOG_URL", s.URL)
	t.Setenv("LOG_KEY", base64.StdEncoding.EncodeToString(pub))
	w, err := newWitness(dir)
	if err != nil {
		t.Fatal(err)
	}
	return l, w
}

func TestWitnessSignsAnHonestLog(t *testing.T) {
	dir := t.TempDir()
	l, w := startWitness(t, dir)
	if err := w.round(); err != nil || l.co != 1 {
		t.Fatal(err, l.co)
	}
	l.es = append(l.es, keytree.NewEntry("new", []byte("k")))
	l.at++
	if err := w.round(); err != nil || l.co != 2 {
		t.Fatal(err, l.co)
	}
	// After a restart it still knows everything.
	w2, err := newWitness(dir)
	if err != nil || w2.tree.Size() != 21 || w2.public() != w.public() {
		t.Fatal("restart", err)
	}
	l.at++
	if err := w2.round(); err != nil || l.co != 3 {
		t.Fatal(err)
	}
}

// What anyone can read at /witness: both public keys, and no part of ours that
// is secret, however it is written.
func TestWitnessShowsNoSecret(t *testing.T) {
	_, w := startWitness(t, t.TempDir())
	if err := w.round(); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/witness", w.show)
	mux.HandleFunc("/witness/entries", w.showEntries)
	for _, path := range []string{"/witness", "/witness/entries"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		var all any
		json.Unmarshal(rec.Body.Bytes(), &all)
		raw := rec.Body.Bytes()
		for _, v := range all.(map[string]any) {
			if s, ok := v.(string); ok {
				if b, err := base64.StdEncoding.DecodeString(s); err == nil {
					raw = append(raw, b...)
				}
			}
		}
		if bytes.Contains(raw, w.key.Seed()) || bytes.Contains(raw, w.key.Seed()[:8]) {
			t.Fatal(path, "shows the secret key")
		}
		if path == "/witness" {
			m := all.(map[string]any)
			if m["witness"] != w.public() || m["relay"] != base64.StdEncoding.EncodeToString(logKey()) || len(logKey()) != ed25519.PublicKeySize {
				t.Fatal("not the two public keys", m)
			}
		}
	}
}

func TestWitnessRefusesACheat(t *testing.T) {
	for name, cheat := range map[string]func(*fakeLog){
		"second key for an id": func(l *fakeLog) { l.es = append(l.es, keytree.NewEntry("id3", []byte("evil"))) },
		"twice among the new": func(l *fakeLog) {
			l.es = append(l.es, keytree.NewEntry("n", []byte("a")), keytree.NewEntry("n", []byte("b")))
		},
		"changed past": func(l *fakeLog) {
			l.es[4] = keytree.NewEntry("id4", []byte("evil"))
			l.es = append(l.es, keytree.NewEntry("x", nil))
		},
		"changed past, same size": func(l *fakeLog) { l.es[4] = keytree.NewEntry("id4", []byte("evil")) },
		"shorter":                 func(l *fakeLog) { l.es = l.es[:10] },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			l, w := startWitness(t, dir)
			if err := w.round(); err != nil {
				t.Fatal(err)
			}
			cheat(l)
			l.at++
			if err := w.round(); err != errStopped || l.co != 1 || w.bad == "" {
				t.Fatal("signed anyway", err)
			}
			if w2, _ := newWitness(dir); w2.bad == "" {
				t.Fatal("forgot it after a restart")
			}
			t.Log(w.bad)
		})
	}
	l, w := startWitness(t, t.TempDir())
	_, l.key, _ = ed25519.GenerateKey(rand.Reader)
	if err := w.round(); err == nil || l.co != 0 {
		t.Fatal("a head the relay did not sign")
	}
}
