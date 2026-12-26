package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"offline/marks"
	"offline/wire"
)

const (
	answerWait = 40 * time.Second

	sparTunnels = 6 // connections to the relay that stand ready, so nobody waits for one

	connsPerIP = 40
)

type middle struct {
	link  string
	tls   *tls.Config
	limit *limits

	mu     sync.Mutex
	next   uint32
	waits  map[uint32]*waiting
	cells  *websocket.Conn
	cellMu sync.Mutex // writes to cells

	g *gate

	spare chan *tube

	keyMu   sync.Mutex
	keyList []byte
	keyAt   time.Time
	pub     *wire.PublicKeys
}

type waiting struct {
	p  *phone
	no [4]byte
	at time.Time
}

func newMiddle(link string, own tls.Certificate, g *gate) *middle {
	m := &middle{g: g, link: link, tls: wire.LinkTLS(own, relayPins), limit: newLimits(), waits: map[uint32]*waiting{}, spare: make(chan *tube, sparTunnels)}
	var b [4]byte
	rand.Read(b[:])
	m.next = binary.BigEndian.Uint32(b[:])
	go m.keepCells()
	go m.keepSpares()
	go m.sweep()
	return m
}

func (m *middle) dial(path string) (*websocket.Conn, error) {
	d := websocket.Dialer{TLSClientConfig: m.tls, HandshakeTimeout: 10 * time.Second}
	c, _, err := d.Dial("wss://"+m.link+path, nil)
	return c, err
}

func (m *middle) relayUp() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cells != nil
}

// ── Cells to the relay and back ─────────────────────────────────────────────

func (m *middle) keepCells() {
	told := false
	for {
		c, err := m.dial("/cells")
		if err != nil {
			if !told {
				log.Printf("the relay can't be reached: %v", err)
				told = true
			}
			time.Sleep(time.Second)
			continue
		}
		log.Printf("connected to the relay")
		m.oldKeys()
		told = false
		c.SetReadLimit(1 << 20)
		// What the board had while we were away comes first (here.go).
		m.cellMu.Lock()
		c.SetWriteDeadline(time.Now().Add(20 * time.Second))
		err = c.WriteMessage(websocket.TextMessage, append([]byte("H"), marks.Head(m.g.log.ID(), m.g.log.End())...))
		m.cellMu.Unlock()
		if err != nil {
			c.Close()
			time.Sleep(time.Second)
			continue
		}
		m.mu.Lock()
		m.cells = c
		m.mu.Unlock()
		stop := make(chan struct{})
		alive(c, stop)
		for {
			kind, b, err := c.ReadMessage()
			if err != nil {
				break
			}
			if kind == websocket.TextMessage {
				if len(b) > 0 && b[0] == 'L' {
					m.oldKeys() // they say its number
				}
				m.g.fromRelay(b)
				continue
			}
			if !wire.IsReply(len(b) - 5) {
				break
			}
			m.answered(b)
		}
		close(stop)
		m.mu.Lock()
		m.cells = nil
		lost := m.waits
		m.waits = map[uint32]*waiting{}
		m.mu.Unlock()
		c.Close()
		for _, w := range lost {
			w.p.answer(wire.StatusNoRelay, w.no, nil)
		}
	}
}

func alive(c *websocket.Conn, stop chan struct{}) {
	const every = 20 * time.Second
	c.SetReadDeadline(time.Now().Add(3 * every))
	c.SetPongHandler(func(string) error { return c.SetReadDeadline(time.Now().Add(3 * every)) })
	c.SetPingHandler(func(d string) error {
		c.SetReadDeadline(time.Now().Add(3 * every))
		return c.WriteControl(websocket.PongMessage, []byte(d), time.Now().Add(5*time.Second))
	})
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if c.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second)) != nil {
					return
				}
			}
		}
	}()
}

func (m *middle) answered(b []byte) {
	no := binary.BigEndian.Uint32(b)
	m.mu.Lock()
	w := m.waits[no]
	delete(m.waits, no)
	m.mu.Unlock()
	if w != nil && w.p != nil {
		w.p.answer(b[4], w.no, b[5:])
	}
}

// cell takes one from a phone. The number the relay sees is ours.
func (m *middle) cell(p *phone, class byte, no, cell []byte) {
	rec := make([]byte, 0, 5+len(cell))
	if len(cell) == wire.SmallCell {
		class |= wire.LinkSmall
	}
	w := &waiting{p: p, at: time.Now()}
	copy(w.no[:], no)
	m.mu.Lock()
	if m.cells == nil {
		m.mu.Unlock()
		p.answer(wire.StatusNoRelay, w.no, nil)
		return
	}
	m.next++
	n := m.next
	m.waits[n] = w
	rec = append(binary.BigEndian.AppendUint32(append(rec, class), n), cell...)
	m.mu.Unlock()
	m.send(rec)
}

func (m *middle) send(b []byte) {
	m.mu.Lock()
	c := m.cells
	m.mu.Unlock()
	if c == nil {
		return // keepCells has told the phones
	}
	m.cellMu.Lock()
	defer m.cellMu.Unlock()
	c.SetWriteDeadline(time.Now().Add(20 * time.Second))
	if c.WriteMessage(websocket.BinaryMessage, b) != nil {
		c.Close()
	}
}

func (m *middle) sweep() {
	for {
		time.Sleep(10 * time.Second)
		var late []*waiting
		m.mu.Lock()
		for n, w := range m.waits {
			if time.Since(w.at) > answerWait {
				late = append(late, w)
				delete(m.waits, n)
			}
		}
		m.mu.Unlock()
		for _, w := range late {
			w.p.answer(wire.StatusNoRelay, w.no, nil)
		}
		m.limit.sweep()
		m.g.sweep()
	}
}

// ── Phones ──────────────────────────────────────────────────────────────────

type phone struct {
	conn *websocket.Conn
	ip   string
	mu   sync.Mutex
	stop chan struct{} // closed when it is gone

	// here.go. Only the goroutine that reads from the phone changes these.
	who   *known
	state string
	feeds bool
	out   chan []byte   // short marks on their way to it
	more  chan struct{} // the log has more
}

var fromPhones = websocket.Upgrader{ReadBufferSize: 16 << 10, WriteBufferSize: 16 << 10, CheckOrigin: func(r *http.Request) bool {
	return r.Header.Get("Origin") == "" || r.Header.Get("Origin") == "https://"+r.Host
}}

func (p *phone) write(b []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.conn.SetWriteDeadline(time.Now().Add(20 * time.Second))
	err := p.conn.WriteMessage(websocket.BinaryMessage, b)
	if err != nil {
		p.conn.Close()
	}
	return err
}

// answer: kind, status, the phone's number, and a reply, or something as long.
func (p *phone) answer(status byte, no [4]byte, reply []byte) {
	if reply == nil {
		reply = make([]byte, wire.SmallReply)
		rand.Read(reply)
	}
	p.write(append(append([]byte{wire.KindCell, status}, no[:]...), reply...))
}

func addr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	// One home has a whole /64 of IPv6 addresses.
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		return ip.Mask(net.CIDRMask(64, 128)).String()
	}
	return host
}

func (m *middle) phone(w http.ResponseWriter, r *http.Request) {
	ip := addr(r)
	if !m.limit.open(ip) {
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	}
	defer m.limit.close(ip)
	conn, err := fromPhones.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	p := &phone{conn: conn, ip: ip, stop: make(chan struct{}), out: make(chan []byte, 512), more: make(chan struct{}, 1)}
	defer conn.Close()
	conn.SetReadLimit(wire.LinkHead + wire.CellLen)
	defer m.g.left(p)
	defer close(p.stop)
	alive(conn, p.stop)
	pace := bucket{rate: 200, burst: 3000, tokens: 3000, at: time.Now()} // far more than an app sends
	var up *tube
	defer func() {
		if up != nil {
			up.conn.Close()
		}
	}()
	for {
		_, b, err := conn.ReadMessage()
		if err == nil && len(b) == 1 && pace.take(1) {
			if b[0] == wire.KindTunnel { // signed out: the relay need not know for how long the app stays open
				if up != nil {
					up.quit()
					up = nil
				}
				continue
			}
			p.write(b) // "are you there?"
			continue
		}
		if err != nil || len(b) < wire.LinkHead || b[0] != wire.KindHere && !wire.IsCell(len(b)-wire.LinkHead) || b[0] == wire.KindTunnel && len(b) != wire.LinkHead+wire.FrameLen {
			return
		}
		if !pace.take(1) {
			return
		}
		switch b[0] {
		case wire.KindCell:
			var no [4]byte
			copy(no[:], b[2:])
			class := b[1]
			if class > wire.ClassRegister || !m.limit.cell(ip, class) {
				p.answer(wire.StatusSlow, no, nil)
				continue
			}
			m.cell(p, class, no[:], b[wire.LinkHead:])
		case wire.KindHere:
			if !m.g.hears(p, b[wire.LinkHead:]) {
				return
			}
		case wire.KindTunnel:
			if up == nil {
				if up = m.takeSpare(func(f []byte) bool {
					return p.write(append([]byte{wire.KindTunnel, 0, 0, 0, 0, 0}, f...)) == nil
				}, func(newKeys bool) {
					// 4003: the relay has new keys, the phone should ask for them.
					if newKeys {
						m.oldKeys()
						conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(4003, ""), time.Now().Add(5*time.Second))
					}
					conn.Close()
				}); up == nil {
					return
				}
			}
			up.conn.SetWriteDeadline(time.Now().Add(20 * time.Second))
			if up.conn.WriteMessage(websocket.BinaryMessage, b[wire.LinkHead:]) != nil {
				return
			}
		default:
			return
		}
	}
}

// tube is a connection to the relay for the tunnel of one phone. Some wait
// ready for whoever comes next. They are read all that time, or the relay
// would get no answer to its pings and close them.
type tube struct {
	conn *websocket.Conn
	mu   sync.Mutex
	gone bool
	to   func([]byte) bool
	end  func(newKeys bool)
}

// quit: the phone needs it no more, and is not told that it closes.
func (t *tube) quit() {
	t.mu.Lock()
	t.to, t.end = nil, nil
	t.mu.Unlock()
	t.conn.Close()
}

func (t *tube) read() {
	stop := make(chan struct{})
	alive(t.conn, stop)
	defer close(stop)
	defer t.conn.Close()
	for {
		_, f, err := t.conn.ReadMessage()
		t.mu.Lock()
		to, end := t.to, t.end
		bad := err != nil || len(f) != wire.FrameLen || to == nil
		t.gone = t.gone || bad
		t.mu.Unlock()
		if bad || !to(f) {
			if end != nil {
				end(websocket.IsCloseError(err, 4003))
			}
			return
		}
	}
}

func (m *middle) keepSpares() {
	for {
		c, err := m.dial("/tunnel")
		if err != nil {
			time.Sleep(time.Second)
			continue
		}
		c.SetReadLimit(wire.FrameLen)
		t := &tube{conn: c}
		go t.read()
		m.spare <- t // waits while there are enough
	}
}

// takeSpare gives a connection to the relay that is still alive. `to` gets
// its frames, `end` is called when it closes.
func (m *middle) takeSpare(to func([]byte) bool, end func(newKeys bool)) *tube {
	late := time.After(12 * time.Second)
	for {
		select {
		case t := <-m.spare:
			t.mu.Lock()
			ok := !t.gone
			if ok {
				t.to, t.end = to, end
			}
			t.mu.Unlock()
			if ok {
				return t
			}
		case <-late:
			return nil
		}
	}
}

// ── The relay's public keys ─────────────────────────────────────────────────
//
// Everybody gets the same list from here, and the relay does not know who
// asks. So it can't hand one person a key of their own and know them by it.

func (m *middle) fetch(method, path string, head http.Header, body io.Reader, n int64) (*http.Response, error) {
	req, err := http.NewRequest(method, "https://"+m.link+path, body)
	if err != nil {
		return nil, err
	}
	req.ContentLength = n
	for k, v := range head {
		req.Header[k] = v
	}
	return m.client().Do(req)
}

var linkClient struct {
	sync.Once
	c *http.Client
}

func (m *middle) client() *http.Client {
	linkClient.Do(func() {
		linkClient.c = &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{TLSClientConfig: m.tls, MaxIdleConnsPerHost: 8, IdleConnTimeout: 90 * time.Second}}
	})
	return linkClient.c
}

// oldKeys: the relay may have others by now, ask it next time. Not more than
// once a second, however many phones have old ones.
func (m *middle) oldKeys() {
	m.keyMu.Lock()
	defer m.keyMu.Unlock()
	if time.Since(m.keyAt) > time.Second {
		m.keyAt = time.Time{}
	}
}

func (m *middle) loadKeys() []byte {
	m.keyMu.Lock()
	defer m.keyMu.Unlock()
	if m.keyList != nil && time.Since(m.keyAt) < time.Minute {
		return m.keyList
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+m.link+"/keys", nil)
	res, err := m.client().Do(req)
	if err != nil {
		return m.keyList
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 16<<10))
	if err != nil || res.StatusCode != 200 {
		return m.keyList
	}
	var s struct {
		Body string `json:"body"`
		Sig  []byte `json:"sig"`
	}
	if json.Unmarshal(b, &s) != nil {
		return m.keyList
	}
	pub, err := wire.ParseKeys([]byte(s.Body))
	if err != nil {
		return m.keyList
	}
	m.keyList, m.keyAt, m.pub = b, time.Now(), pub
	return b
}

func (m *middle) keys(w http.ResponseWriter, r *http.Request) {
	if !m.limit.other(addr(r)) {
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	}
	b := m.loadKeys()
	if b == nil {
		http.Error(w, "no relay", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(b)
}

func (m *middle) gates(w http.ResponseWriter, r *http.Request) {
	if !m.limit.other(addr(r)) {
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	}
	m.g.showList(w)
}

// ── Photos and videos ───────────────────────────────────────────────────────

func (m *middle) big(w http.ResponseWriter, r *http.Request) {
	most := int64(wire.BigMost + 16)
	if r.Method != http.MethodPost || r.ContentLength < 0 || r.ContentLength > most || len(r.Header.Get("X-Head")) > 3000 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	ip := addr(r)
	if !m.limit.big(ip, float64(r.ContentLength)) {
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	}
	// Whole, then on: the relay sees nothing of how fast the phone sends.
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, most))
	if err != nil {
		return
	}
	res, err := m.fetch("POST", "/big", http.Header{"X-Head": {r.Header.Get("X-Head")}}, newReader(body), int64(len(body)))
	if err != nil {
		http.Error(w, "no relay", http.StatusBadGateway)
		return
	}
	defer res.Body.Close()
	out, err := io.ReadAll(io.LimitReader(res.Body, most))
	if err != nil {
		http.Error(w, "no relay", http.StatusBadGateway)
		return
	}
	m.limit.bigOut(ip, float64(len(out)))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(res.StatusCode)
	w.Write(out)
}
