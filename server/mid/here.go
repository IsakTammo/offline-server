package main

// What a gate does for its own phones, besides passing on their packets:
//
//	it shows them the board: every phone gets the same marks (package marks)
//	it wakes them when they don't have the app open
//	it hands them the list of gates
//
// For that a phone tells its gate, and only its gate, how Apple reaches it. The
// gate is not told an id or a name, or who wakes whom: the relay hands it a box
// that only this gate can open, and in it stands which phone. The relay in turn
// knows neither of it.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"offline/apns"
	"offline/marks"
	"offline/wire"
)

const (
	widLen     = 16
	mostWids   = 4                 // of one phone
	mostWoken  = 40                // by one box
	recentFor  = 150 * time.Second // full sheets of the board, for who opens the app now
	missedFor  = 180 * time.Second // all of it, for who had no connection for a moment
	newFor     = 10 * time.Minute  // somebody new gets the board from so long ago on
	newMost    = 16384             // and not more marks than this
	askCall    = 700 * time.Millisecond
	askMessage = 3 * time.Second
	backIn     = 10 * time.Second // someone without signal gets one notification after this, if they are not back
	boxGoes    = 20 * time.Minute
	phoneStays = 200 // days without a sign of life
)

// known is a phone that has told us how to wake it.
type known struct {
	Wids  []string `json:"wids"` // hex
	Paid  []string `json:"paid"` // of those, the ones that strangers know: only with a ticket (the relay looks at that)
	Alert string   `json:"alert,omitempty"`
	Voip  string   `json:"voip,omitempty"`
	Seen  int64    `json:"seen"` // day

	name   string // of its file
	on     map[*phone]bool
	lost   time.Time // gone without a word, with the app open
	later  *putOff   // a notification waits for backIn
	alerts bucket
	rings  bucket
	cold   bucket // calls from strangers
	hint   string
	rung   time.Time
}

type putOff struct{ kind, hint string }

type gate struct {
	id   int
	dir  string
	keys *wire.Keys
	log  *marks.Log
	push interface {
		Alert(token, kind string) error
		Ring(token, kind, hint string) error
	}

	mu     sync.Mutex
	phones map[string]*known // by name
	byWid  map[string]*known
	feeds  map[*phone]bool
	recent []sheet
	ends   []end                  // how far the board was, one for each minute
	seen   map[[16]byte]time.Time // boxes, so that a copy does nothing
	asks   map[uint32]chan bool
	askNo  uint32

	list  []byte // the signed list of gates, as the relay gave it to us
	listV uint32
	names []string // of gates that are gone
}

type end struct {
	at time.Time
	n  uint64
}

type sheet struct {
	at   time.Time
	what byte
	b    []byte // the frame
}

func newGate(dir string) (*gate, error) {
	id, _ := strconv.Atoi(env("GATE_ID", "1"))
	if id < 1 || id > 255 {
		return nil, errors.New("GATE_ID has to be from 1 to 255")
	}
	g := &gate{id: id, dir: filepath.Join(dir, "phones"), phones: map[string]*known{}, byWid: map[string]*known{}, feeds: map[*phone]bool{}, seen: map[[16]byte]time.Time{}, asks: map[uint32]chan bool{}}
	var err error
	if g.keys, err = gateKeys(filepath.Join(dir, "gate.key")); err != nil {
		return nil, err
	}
	if g.log, err = marks.Open(filepath.Join(dir, "marks")); err != nil {
		return nil, err
	}
	if c, err := apns.FromEnv(); err != nil {
		log.Printf("no notifications: %v", err)
	} else if c != nil {
		g.push = c
	}
	if err := os.MkdirAll(g.dir, 0o700); err != nil {
		return nil, err
	}
	if b, err := os.ReadFile(g.listFile()); err == nil {
		g.newList(b, false)
	}
	files, _ := filepath.Glob(filepath.Join(g.dir, "*.json"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		k := &known{}
		if err != nil || json.Unmarshal(b, k) != nil {
			continue
		}
		k.name = filepath.Base(f)
		g.add(k)
	}
	return g, nil
}

// gateKeys: made once. The public half is in the app and on the relay.
func gateKeys(file string) (*wire.Keys, error) {
	var f struct{ X, Kem []byte }
	b, err := os.ReadFile(file)
	if err != nil {
		x, err1 := ecdh.X25519().GenerateKey(rand.Reader)
		k, err2 := mlkem.GenerateKey768()
		if err1 != nil || err2 != nil {
			return nil, errors.New("no key could be made")
		}
		f.X, f.Kem = x.Bytes(), k.Bytes()
		b, _ = json.Marshal(f)
		if err := os.WriteFile(file, b, 0o600); err != nil {
			return nil, err
		}
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	x, err := ecdh.X25519().NewPrivateKey(f.X)
	if err != nil {
		return nil, err
	}
	k, err := mlkem.NewDecapsulationKey768(f.Kem)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(append(x.PublicKey().Bytes(), k.EncapsulationKey().Bytes()...))
	return &wire.Keys{ID: binary.BigEndian.Uint32(h[:]), X: x, Kem: k}, nil
}

// card is what the relay and the app have to know about this gate.
func (g *gate) card(pin string) string {
	b, _ := json.Marshal(map[string]any{"id": g.id, "pin": pin, "key": map[string]any{"id": g.keys.ID, "x25519": g.keys.X.PublicKey().Bytes(), "mlkem768": g.keys.Kem.EncapsulationKey().Bytes()}})
	return string(b)
}

func (g *gate) add(k *known) {
	k.on = map[*phone]bool{}
	k.alerts = bucket{rate: 1, burst: 60, tokens: 60, at: time.Now()}
	k.rings = bucket{rate: 0.1, burst: 5, tokens: 5, at: time.Now()}
	k.cold = bucket{rate: 0.02, burst: 4, tokens: 4, at: time.Now()}
	g.phones[k.name] = k
	for _, w := range k.Wids {
		g.byWid[w] = k
	}
}

func (g *gate) forget(k *known) {
	delete(g.phones, k.name)
	for _, w := range k.Wids {
		if g.byWid[w] == k {
			delete(g.byWid, w)
		}
	}
	os.Remove(filepath.Join(g.dir, k.name))
}

func (g *gate) save(k *known) {
	b, _ := json.Marshal(k)
	name := filepath.Join(g.dir, k.name)
	if os.WriteFile(name+".new", b, 0o600) != nil || os.Rename(name+".new", name) != nil {
		log.Print("the list of phones can't be written")
	}
}

// ── From a phone ────────────────────────────────────────────────────────────

type said struct {
	// A secret of the phone's own. What others know it by is made from it, so
	// nobody else can put themselves in its place.
	Secret []byte   `json:"s"`
	Names  []string `json:"n"` // r…: for strangers
	Alert  string   `json:"a"`
	Voip   string   `json:"v"`
	State  string   `json:"o"` // fg: on the screen. in: open, but not in front. bg: left. forget: we shall not know it any more
	Log    string   `json:"id"`
	At     *int64   `json:"at"`   // show me the board from here on; -1: only what is new
	Gone   uint8    `json:"gone"` // seconds since it got something the last time, with the app open
	Saw    uint32   `json:"saw"`
	Shown  bool     `json:"ok"`
}

func wid(secret []byte, name string) string {
	h := hmac.New(sha256.New, secret)
	h.Write([]byte("offline-wid-v1|" + name))
	return hex.EncodeToString(h.Sum(nil)[:widLen])
}

func token(t string) bool {
	_, err := hex.DecodeString(t)
	return t == "" || (err == nil && len(t) >= 32 && len(t) <= 200)
}

// hears: false if the phone does not speak like one.
func (g *gate) hears(p *phone, b []byte) bool {
	var s said
	b, _, _ = bytes.Cut(b, []byte{0})
	if json.Unmarshal(b, &s) != nil || (len(s.Secret) != 0 && len(s.Secret) != 32) || len(s.Names) > mostWids || !token(s.Alert) || !token(s.Voip) {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if s.Saw != 0 {
		if c := g.asks[s.Saw]; c != nil {
			select {
			case c <- s.Shown:
			default:
			}
		}
	}
	if len(s.Secret) == 32 {
		h := sha256.Sum256(append([]byte("offline-phone-v1|"), s.Secret...))
		name := hex.EncodeToString(h[:16]) + ".json"
		k := g.phones[name]
		if s.State == "forget" {
			if k != nil {
				g.forget(k)
			}
			p.who = nil
		} else if len(s.Names) > 0 {
			n := &known{name: name, Alert: s.Alert, Voip: s.Voip, Seen: time.Now().Unix() / 86400}
			for _, x := range s.Names {
				w := wid(s.Secret, x)
				n.Wids = append(n.Wids, w)
				if strings.HasPrefix(x, "r") {
					n.Paid = append(n.Paid, w)
				}
			}
			switch {
			case k == nil && len(g.phones) >= mostIPs:
				return true
			case k == nil:
				g.add(n)
				k = n
				g.save(k)
			default:
				if k.Alert != n.Alert || k.Voip != n.Voip || k.Seen != n.Seen || !slices.Equal(k.Wids, n.Wids) || !slices.Equal(k.Paid, n.Paid) {
					for _, w := range k.Wids {
						delete(g.byWid, w)
					}
					k.Wids, k.Paid, k.Alert, k.Voip, k.Seen = n.Wids, n.Paid, n.Alert, n.Voip, n.Seen
					for _, w := range k.Wids {
						g.byWid[w] = k
					}
					g.save(k)
				}
			}
			p.who = k
			k.on[p] = true
		}
	}
	switch s.State {
	case "fg", "in", "bg":
		p.state = s.State
		if p.who != nil {
			p.who.lost = time.Time{}
			// Back, and not on the screen: then there is nothing to wait for.
			w := p.who.later
			p.who.later = nil
			if w != nil && s.State == "bg" {
				g.notify(p.who, w.kind, w.hint, false)
			}
		}
	}
	if s.At != nil && !p.feeds {
		p.feeds = true
		if g.listV > 0 {
			go p.write(listFrame(g.listV))
		}
		g.feeds[p] = true
		at := g.lately()
		var id [8]byte
		if b, err := hex.DecodeString(s.Log); *s.At >= 0 && err == nil && copy(id[:], b) == 8 && len(b) == 8 {
			if id != g.log.ID() || uint64(*s.At) > g.log.End() {
				at = 0 // another log than the one it read: all there is
			} else {
				at = uint64(*s.At)
			}
		}
		var first [][]byte
		for _, x := range g.recent {
			// Whoever had the app open was not waited for: what came while the
			// connection was away is lost unless they get it now.
			if ago := time.Since(x.at); ago < min(time.Duration(s.Gone)*time.Second, missedFor) || (x.what == 'F' && ago < recentFor) {
				first = append(first, x.b)
			}
		}
		go p.feed(g.log, at, first)
	}
	return true
}

func frame(what byte, b ...[]byte) []byte {
	return append([]byte{wire.KindMarks, what, 0, 0, 0, 0}, bytes.Join(b, nil)...)
}

// feed shows it the board for as long as it is connected.
func (p *phone) feed(l *marks.Log, at uint64, recent [][]byte) {
	told := false
	for {
		for {
			m, from := l.Since(at, 8192)
			if len(m) == 0 && told {
				break
			}
			// The first one also says which log this is and how far it goes.
			id := l.ID()
			if p.write(frame('B', marks.Head(id, from), m)) != nil {
				return
			}
			at, told = from+uint64(len(m)/marks.Len), true
		}
		for _, b := range recent {
			if p.write(b) != nil {
				return
			}
		}
		recent = nil
		select {
		case <-p.more:
		case b := <-p.out:
			if p.write(b) != nil {
				return
			}
		case <-p.stop:
			return
		}
	}
}

// lately: with the lock held. Where somebody new begins to read. Others can have
// written to them already: they are known to the relay before they are here.
func (g *gate) lately() uint64 {
	end := g.log.End()
	at := end
	if len(g.ends) > 0 {
		at = min(g.ends[0].n, end)
	}
	if end-at > newMost {
		at = end - newMost
	}
	return at
}

// grows: with the lock held, before there is more on the board.
func (g *gate) grows() {
	now := time.Now()
	if n := len(g.ends); n == 0 || now.Sub(g.ends[n-1].at) > time.Minute {
		g.ends = append(g.ends, end{now, g.log.End()})
	}
	for len(g.ends) > 1 && now.Sub(g.ends[1].at) > newFor {
		g.ends = g.ends[1:]
	}
}

func (g *gate) left(p *phone) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.feeds, p)
	if p.who != nil {
		delete(p.who.on, p)
		if p.state == "fg" {
			p.who.lost = time.Now()
		}
	}
}

// ── From the relay ──────────────────────────────────────────────────────────

func (g *gate) fromRelay(b []byte) {
	if len(b) == 0 {
		return
	}
	switch what, b := b[0], b[1:]; what {
	case 'B':
		id, from, m, ok := marks.ReadHead(b)
		g.mu.Lock()
		g.grows()
		g.mu.Unlock()
		if !ok || g.log.Follow(id) != nil || g.log.AddAt(m, from) != nil {
			log.Print("the list of marks can't be written")
			return
		}
		g.mu.Lock()
		for p := range g.feeds {
			select {
			case p.more <- struct{}{}:
			default:
			}
		}
		g.mu.Unlock()
	case 'M', 'F':
		if len(b) == 0 || len(b)%marks.Len != 0 {
			return
		}
		f := frame(what, b)
		g.mu.Lock()
		for len(g.recent) > 0 && time.Since(g.recent[0].at) > missedFor {
			g.recent = g.recent[1:]
		}
		g.recent = append(g.recent, sheet{time.Now(), what, f})
		for p := range g.feeds {
			select {
			case p.out <- f:
			default:
				p.conn.Close() // it does not read. It gets what it needs when it is back.
			}
		}
		g.mu.Unlock()
	case 'L':
		g.newList(append([]byte(nil), b...), true)
	case 'A':
		g.newAbout(b)
	case 'W', 'P': // P: somebody paid for it with a ticket
		g.wake(append([]byte(nil), b...), what == 'P')
	}
}

// ── The list of gates ───────────────────────────────────────────────────────
//
// Signed by the owner of the servers with a key that is on none of them. The
// phones check that, we only hand it on (gatelist.go in the relay). They are
// told its number when they connect and when there is a new one.

// newAbout: what there is to know of the other gates. A small program of root's
// (care.sh, scripts/gates.sh) sees that the file is another and tells the call
// server on this machine, which passes sound and picture on to these addresses only.
func (g *gate) newAbout(b []byte) {
	var a wire.About
	if json.Unmarshal(b, &a) != nil {
		return
	}
	var ips []byte
	for _, ip := range a.Peers {
		if p := net.ParseIP(ip); p != nil {
			ips = append(ips, p.String()+"\n"...)
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.names = a.Names
	name := filepath.Join(filepath.Dir(g.dir), "peers")
	if old, _ := os.ReadFile(name); !bytes.Equal(old, ips) && len(ips) > 0 {
		os.WriteFile(name+".new", ips, 0o644)
		os.Rename(name+".new", name)
	}
}

// oldName: does it belong to a gate that is gone? Phones that were away for long
// may know only that one, so it leads to one that is there.
func (g *gate) oldName(host string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, n := range g.names {
		if n == host {
			return true
		}
	}
	return false
}

func (g *gate) listFile() string { return filepath.Join(filepath.Dir(g.dir), "gates.signed") }

func listFrame(v uint32) []byte {
	return append([]byte{wire.KindList, 0, 0, 0, 0, 0}, binary.BigEndian.AppendUint32(nil, v)...)
}

func (g *gate) newList(raw []byte, keep bool) {
	var s struct {
		Body string `json:"body"`
	}
	var l struct {
		V uint32 `json:"v"`
	}
	if json.Unmarshal(raw, &s) != nil || json.Unmarshal([]byte(s.Body), &l) != nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if bytes.Equal(raw, g.list) {
		return
	}
	g.list, g.listV = raw, l.V
	if keep {
		os.WriteFile(g.listFile(), raw, 0o600)
	}
	f := listFrame(l.V)
	for p := range g.feeds {
		select {
		case p.out <- f:
		default:
		}
	}
}

func (g *gate) showList(w http.ResponseWriter) {
	g.mu.Lock()
	raw := g.list
	g.mu.Unlock()
	if raw == nil {
		http.Error(w, "there is none", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(raw)
}

func (g *gate) wake(box []byte, paid bool) {
	s, err := wire.OpenBigHead(g.keys, box)
	if err != nil || len(s.Plain) < 6 {
		return
	}
	at := time.Unix(int64(binary.BigEndian.Uint32(s.Plain)), 0)
	n := int(binary.BigEndian.Uint16(s.Plain[4:]))
	if d := time.Since(at); d > boxGoes || d < -boxGoes || 6+n > len(s.Plain) {
		return
	}
	var w struct {
		Wids [][]byte `json:"w"`
		Kind string   `json:"k"`
		Hint string   `json:"h"`
	}
	if json.Unmarshal(s.Plain[6:6+n], &w) != nil || len(w.Wids) > mostWoken || len(w.Hint) > 64 {
		return
	}
	call := false
	switch w.Kind {
	case "audio", "video", "group_audio", "group_video":
		call = true
		if time.Since(at) > time.Minute {
			w.Kind, w.Hint = "", "" // too late to ring
			call = false
		}
	case "group_invite":
	default:
		w.Kind = ""
	}
	var h [16]byte
	sum := sha256.Sum256(box)
	copy(h[:], sum[:])
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, was := g.seen[h]; was {
		return
	}
	g.seen[h] = time.Now()
	for _, x := range w.Wids {
		name := hex.EncodeToString(x)
		k := g.byWid[name]
		if k == nil {
			continue
		}
		if slices.Contains(k.Paid, name) && (!paid || call && !k.cold.take(1)) {
			continue // a stranger, for nothing or too often
		}
		g.tell(k, w.Kind, w.Hint, call)
	}
}

// tell: with the lock held. Does this phone need a notification, or is its app
// open and shows it already? Only the phone knows, so it is asked.
func (g *gate) tell(k *known, kind, hint string, call bool) {
	var open []*phone
	for p := range k.on {
		if p.state == "fg" || p.state == "in" {
			open = append(open, p)
		}
	}
	if len(open) == 0 {
		if left := backIn - time.Since(k.lost); !call && !k.lost.IsZero() && left > 0 {
			if k.later == nil {
				w := &putOff{kind, hint}
				k.later = w
				time.AfterFunc(left, func() {
					g.mu.Lock()
					defer g.mu.Unlock()
					if k.later == w {
						k.later = nil
						g.notify(k, kind, hint, false)
					}
				})
			}
			return
		}
		g.notify(k, kind, hint, call)
		return
	}
	g.askNo++
	if g.askNo == 0 {
		g.askNo++
	}
	no, c := g.askNo, make(chan bool, 1)
	g.asks[no] = c
	ask := binary.BigEndian.AppendUint32([]byte{wire.KindAsk, 0}, no)
	wait := askMessage
	if call {
		ask[1], wait = 1, askCall
	}
	go func() {
		gone := make(chan struct{})
		go func() {
			for _, p := range open {
				p.write(ask)
			}
			for _, p := range open {
				<-p.stop
			}
			close(gone)
		}()
		shown := false
		select {
		case shown = <-c:
		case <-gone:
		case <-time.After(wait):
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		delete(g.asks, no)
		if !shown {
			g.notify(k, kind, hint, call)
		}
	}()
}

func (g *gate) notify(k *known, kind, hint string, call bool) {
	if g.push == nil {
		return
	}
	alert, voip := k.Alert, k.Voip
	if call && voip != "" {
		if (hint != "" && hint == k.hint && time.Since(k.rung) < 30*time.Second) || !k.rings.take(1) {
			return // a call rings once
		}
		k.hint, k.rung = hint, time.Now()
		go g.pushed(g.push.Ring, k, voip, kind, hint)
		return
	}
	if alert != "" && k.alerts.take(1) {
		go g.pushed(func(t, kind, _ string) error { return g.push.Alert(t, kind) }, k, alert, kind, "")
	}
}

func (g *gate) pushed(send func(token, kind, hint string) error, k *known, token, kind, hint string) {
	err := send(token, kind, hint)
	if err == nil {
		return
	}
	if err != apns.ErrGone {
		log.Printf("notification: %v", err)
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if k.Alert == token {
		k.Alert = ""
	}
	if k.Voip == token {
		k.Voip = ""
	}
	if k.Alert == "" && k.Voip == "" {
		g.forget(k)
	} else {
		g.save(k)
	}
}

func (g *gate) sweep() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for h, at := range g.seen {
		if time.Since(at) > 2*boxGoes {
			delete(g.seen, h)
		}
	}
	day := time.Now().Unix() / 86400
	for _, k := range g.phones {
		if len(k.on) == 0 && day-k.Seen > phoneStays {
			g.forget(k)
		}
	}
}
