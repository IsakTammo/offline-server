package main

// The relay's side of the middle server (server/mid).
//
// The middle server connects here over mutual TLS and passes on what phones
// have locked to this relay. It never says who or where they are: a cell is
// just a cell, and a tunnel is a connection from the middle server.
//
// Nothing about a cell is logged, and a copy of one is refused, so replaying
// a cell to see whose phone wakes up does not work.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"log"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"offline/wire"
)

// What is inside a cell:
//
//	kind(1) part(1) parts(1) time(4) message(16) length(2) data
//
// data is "METHOD /path\n" and the body, cut in parts if it is long. And in
// the answer:
//
//	status(2) pieces(1) length(2) data
const (
	cellPretend = 0
	cellRequest = 1
	cellMore    = 2 // the next piece of a long answer

	cellHead  = 25
	replyHead = 5
	replyData = wire.ReplyRoom - replyHead

	statusPart  = 100 // the other parts are still on their way
	statusClock = 425 // the phone's clock is wrong; the body is ours
	partsWait   = 2 * time.Minute
	partsBytes  = 256 << 20
)

type mixKey struct{}

// viaMix: the request came in a cell. Its address is unknown, the middle
// server has counted it already.
func viaMix(r *http.Request) bool { return r.Context().Value(mixKey{}) != nil }

// ipAllows is a limit per address, for those who come directly.
func ipAllows(l *limiter, r *http.Request) bool { return viaMix(r) || l.allow(clientIP(r)) }

var mixMux = http.NewServeMux()

func initMix() {
	if !mixOn() {
		return
	}
	for path, h := range map[string]http.HandlerFunc{
		"/send": handleSend, "/identity/": handleIdentity, "/prekey/": handlePrekey, "/keys2": handleKeys2,
		"/access": handleAccess, "/register": handleRegister, "/report": handleReport, "/tickets": handleTickets,
		"/push/register": handlePushRegister, "/push/register-voip": handleVoIPPushRegister,
		"/delete-account": handleDeleteAccount, "/turn-credentials": handleTurnCredentials,
		"/media": handleMedia, "/log/": handleLog, "/board": handleBoard,
		"/drop": handleDrop, "/stamps": handleStamps, "/wake": handleWake, "/wakebox": handleWakebox,
		"/people": handlePeople, "/hello": handleHello,
	} {
		mixMux.HandleFunc(path, h)
	}
	addr := os.Getenv("LINK_ADDR")
	if addr == "" {
		return
	}
	cert, err := wire.OwnCert(relayKeys.dir, "offline-relay")
	if err != nil {
		log.Fatalf("link certificate: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) { w.Write(currentKeyList()) })
	mux.HandleFunc("/cells", handleCells)
	mux.HandleFunc("/tunnel", handleTunnel)
	mux.HandleFunc("/big", handleBig)
	srv := &http.Server{Addr: addr, Handler: knownOnly(mux), ReadHeaderTimeout: 10 * time.Second, ErrorLog: log.New(io.Discard, "", 0),
		TLSConfig: wire.LinkTLS(cert, linkPins)}
	initGateList()
	initBoard(relayKeys.dir)
	initPeople(context.Background())
	go sweepCells()
	go keepBoard()
	go func() {
		log.Printf("waiting for the middle server, our key is %s", linkPin(cert))
		log.Fatal(srv.ListenAndServeTLS("", ""))
	}()
}

// ── A gate that was taken away ──────────────────────────────────────────────
//
// It can't come in any more: its key is not among linkPins. What it still has
// open is closed too.

var linkSockets = struct {
	sync.Mutex
	all map[*websocket.Conn]string // and the key of the gate at the other end
}{all: map[*websocket.Conn]string{}}

func pinOf(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	return wire.Pin(r.TLS.PeerCertificates[0])
}

func knownOnly(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !slices.Contains(linkPins(), pinOf(r)) {
			w.Header().Set("Connection", "close")
			http.Error(w, "not one of our gates", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// linkSocket: a websocket from a gate. Call what it gives when it is over.
func linkSocket(c *websocket.Conn, r *http.Request) func() {
	linkSockets.Lock()
	defer linkSockets.Unlock()
	linkSockets.all[c] = pinOf(r)
	return func() {
		linkSockets.Lock()
		defer linkSockets.Unlock()
		delete(linkSockets.all, c)
	}
}

func closeUnknown() {
	pins := linkPins()
	linkSockets.Lock()
	defer linkSockets.Unlock()
	for c, pin := range linkSockets.all {
		if !slices.Contains(pins, pin) {
			c.Close()
		}
	}
}

// ── Cells ───────────────────────────────────────────────────────────────────

var linkUpgrader = websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}

var cellSlots = make(chan struct{}, 256)

// Messages from the middle server hold one or more cells:
// class(1) number(4) cell. Answers: number(4) status(1) reply.
func cellRecord(class byte) int {
	if class&wire.LinkSmall != 0 {
		return 5 + wire.SmallCell
	}
	return 5 + wire.CellLen
}

func handleCells(w http.ResponseWriter, r *http.Request) {
	conn, err := linkUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	defer linkSocket(conn, r)()
	conn.SetReadLimit(4 << 20)
	g := &gateConn{conn: conn, more: make(chan struct{}, 1), stop: make(chan struct{})}
	if pin := pinOf(r); pin != "" {
		g.id = gateByPin(pin)
	}
	keepAlive(conn, &g.mu, g.stop)
	g.join()
	defer g.leave()
	for {
		kind, b, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if kind == websocket.TextMessage {
			g.said(b)
			continue
		}
		for len(b) > 0 {
			size := cellRecord(b[0])
			if len(b) < size {
				return
			}
			class, no, cell := b[0]&^wire.LinkSmall, b[1:5], b[5:size]
			b = b[size:]
			cellSlots <- struct{}{}
			go func() {
				status, reply := answerCell(class, cell)
				<-cellSlots
				out := make([]byte, 0, 5+len(reply))
				g.write(websocket.BinaryMessage, append(append(append(out, no...), status), reply...))
			}()
		}
	}
}

func keepAlive(conn *websocket.Conn, mu *sync.Mutex, stop chan struct{}) {
	const every = 20 * time.Second
	conn.SetReadDeadline(time.Now().Add(3 * every))
	conn.SetPongHandler(func(string) error { return conn.SetReadDeadline(time.Now().Add(3 * every)) })
	conn.SetPingHandler(func(d string) error {
		conn.SetReadDeadline(time.Now().Add(3 * every))
		return conn.WriteControl(websocket.PongMessage, []byte(d), time.Now().Add(5*time.Second))
	})
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second)) != nil {
					return
				}
			}
		}
	}()
}

// seenCells: a cell counts once. Only as long as its time is accepted.
var seenCells = struct {
	sync.Mutex
	now, before map[[16]byte]struct{}
	turned      time.Time
}{now: map[[16]byte]struct{}{}, before: map[[16]byte]struct{}{}}

func firstTime(tag [16]byte) bool {
	seenCells.Lock()
	defer seenCells.Unlock()
	if time.Since(seenCells.turned) > 21*time.Minute { // times are accepted 10 minutes either way
		seenCells.before, seenCells.now, seenCells.turned = seenCells.now, map[[16]byte]struct{}{}, time.Now()
	}
	if _, ok := seenCells.now[tag]; ok {
		return false
	}
	if _, ok := seenCells.before[tag]; ok {
		return false
	}
	seenCells.now[tag] = struct{}{}
	return true
}

type halfMessage struct {
	parts [][]byte
	left  int
	bytes int
	at    time.Time
}

type longAnswer struct {
	data []byte
	at   time.Time
}

var halves = struct {
	sync.Mutex
	in    map[[16]byte]*halfMessage
	out   map[[16]byte]*longAnswer
	bytes int
}{in: map[[16]byte]*halfMessage{}, out: map[[16]byte]*longAnswer{}}

func sweepCells() {
	for {
		time.Sleep(30 * time.Second)
		halves.Lock()
		for id, h := range halves.in {
			if time.Since(h.at) > partsWait {
				halves.bytes -= h.bytes
				delete(halves.in, id)
			}
		}
		for id, a := range halves.out {
			if time.Since(a.at) > partsWait {
				halves.bytes -= len(a.data)
				delete(halves.out, id)
			}
		}
		halves.Unlock()
	}
}

const statusUnknownKey = 3 // to the phone, by way of the middle server: fetch the key list again

func answerCell(class byte, cell []byte) (byte, []byte) {
	w := weekByID(wire.KeyID(cell))
	if w == nil {
		return statusUnknownKey, make([]byte, wire.SmallReply)
	}
	s, err := wire.OpenCell(&w.Keys, cell)
	if err != nil {
		return statusUnknownKey, make([]byte, wire.SmallReply)
	}
	status, pieces, data := 0, 0, []byte(nil)
	if firstTime(s.Tag) {
		status, pieces, data = runCell(class, s.Plain)
	}
	p := make([]byte, replyHead, wire.ReplyRoom)
	binary.BigEndian.PutUint16(p, uint16(status))
	p[2] = byte(pieces)
	binary.BigEndian.PutUint16(p[3:], uint16(len(data)))
	return wire.StatusOK, wire.SealReply(s, append(p, data...), status == http.StatusNotFound)
}

func runCell(class byte, p []byte) (status, pieces int, data []byte) {
	kind, part, parts := p[0], int(p[1]), int(p[2])
	at := int64(binary.BigEndian.Uint32(p[3:]))
	var id [16]byte
	copy(id[:], p[7:23])
	n := int(binary.BigEndian.Uint16(p[23:]))
	if kind == cellPretend {
		return 200, 0, nil
	}
	if !fresh(at) {
		return statusClock, 0, []byte(strconv.FormatInt(time.Now().Unix(), 10))
	}
	if n > len(p)-cellHead {
		return 400, 0, nil
	}
	body := p[cellHead : cellHead+n]
	switch kind {
	case cellRequest:
		if parts == 0 || part >= parts {
			return 400, 0, nil
		}
		if parts > 1 {
			if body, status = joinParts(id, part, parts, body); status != 0 {
				return status, 0, nil
			}
		}
		status, data = runRequest(class, body)
		return cutAnswer(id, status, data)
	case cellMore:
		halves.Lock()
		defer halves.Unlock()
		a := halves.out[id]
		if a == nil || part*replyData >= len(a.data) {
			return 404, 0, nil
		}
		return 200, 0, a.data[part*replyData : min(len(a.data), (part+1)*replyData)]
	}
	return 400, 0, nil
}

func joinParts(id [16]byte, part, parts int, b []byte) ([]byte, int) {
	halves.Lock()
	defer halves.Unlock()
	h := halves.in[id]
	if h == nil {
		h = &halfMessage{parts: make([][]byte, parts), left: parts, at: time.Now()}
		halves.in[id] = h
	}
	if len(h.parts) != parts || h.parts[part] != nil {
		return nil, 400
	}
	if halves.bytes+len(b) > partsBytes {
		return nil, http.StatusTooManyRequests
	}
	h.parts[part] = append([]byte{}, b...)
	h.bytes += len(b)
	halves.bytes += len(b)
	h.left--
	if h.left > 0 {
		return nil, statusPart
	}
	halves.bytes -= h.bytes
	delete(halves.in, id)
	return bytes.Join(h.parts, nil), 0
}

// cutAnswer gives the first piece; the phone asks for the rest.
func cutAnswer(id [16]byte, status int, data []byte) (int, int, []byte) {
	if len(data) <= replyData {
		return status, 1, data
	}
	pieces := (len(data) + replyData - 1) / replyData
	halves.Lock()
	defer halves.Unlock()
	if pieces > 255 || halves.bytes+len(data) > partsBytes {
		return http.StatusInsufficientStorage, 1, nil
	}
	if old := halves.out[id]; old != nil {
		halves.bytes -= len(old.data)
	}
	halves.out[id] = &longAnswer{data: data, at: time.Now()}
	halves.bytes += len(data)
	return status, pieces, data[:replyData]
}

type recorder struct {
	head   http.Header
	status int
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header { return r.head }
func (r *recorder) WriteHeader(s int) {
	if r.status == 0 {
		r.status = s
	}
}
func (r *recorder) Write(b []byte) (int, error) {
	r.WriteHeader(200)
	return r.body.Write(b)
}

// serveInside runs one request as if it had come over HTTP, without a sender.
func serveInside(method, target string, head http.Header, body []byte) (int, []byte) {
	if !strings.HasPrefix(target, "/") {
		return 400, nil
	}
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), mixKey{}, true), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://relay"+target, bytes.NewReader(body))
	if err != nil {
		return 400, nil
	}
	if head != nil {
		req.Header = head
	}
	rec := &recorder{head: http.Header{}}
	func() {
		// One request that goes wrong is not the end of the others.
		defer func() {
			if recover() != nil {
				log.Printf("a request could not be answered")
				rec = &recorder{status: 500}
			}
		}()
		mixMux.ServeHTTP(rec, req)
	}()
	if rec.status == 0 {
		rec.status = 200
	}
	return rec.status, rec.body.Bytes()
}

func runRequest(class byte, b []byte) (int, []byte) {
	line, body, ok := bytes.Cut(b, []byte("\n"))
	method, target, ok2 := strings.Cut(string(line), " ")
	if !ok || !ok2 {
		return 400, nil
	}
	// New ids are counted per address by the middle server, so they have to
	// come marked as such.
	if strings.HasPrefix(target, "/register") != (class == wire.ClassRegister) {
		return 400, nil
	}
	return serveInside(method, target, nil, body)
}

// ── Photos, videos and long messages ───────────────────────────────────────────────────────
//
// X-Head is a sealed head: time(4) length(2) "METHOD /path\nName: value\n…".
// The body and the answer are locked once more on the way through the middle
// server: what is put up and what is fetched by someone else never look alike.

func handleBig(w http.ResponseWriter, r *http.Request) {
	raw, err := base64.StdEncoding.DecodeString(r.Header.Get("X-Head"))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	k := weekByID(wire.KeyID(raw))
	if k == nil {
		http.Error(w, "keys", http.StatusConflict)
		return
	}
	s, err := wire.OpenBigHead(&k.Keys, raw)
	if err != nil {
		http.Error(w, "keys", http.StatusConflict)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, wire.BigMost+64))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if len(body) > 0 {
		plain, err := wire.OpenBody(s.Body(), body)
		if err == nil {
			body, err = wire.UnpadBig(plain)
		}
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
	}
	status, data := runBig(s, body)
	out := append(binary.BigEndian.AppendUint16(make([]byte, 0, len(data)+2), uint16(status)), data...)
	out = wire.SealBody(s.Reply(), wire.PadBig(out))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(out)))
	w.Write(out)
}

func runBig(s *wire.Sealed, body []byte) (int, []byte) {
	at, n := int64(binary.BigEndian.Uint32(s.Plain)), int(binary.BigEndian.Uint16(s.Plain[4:]))
	if !firstTime(s.Tag) || n > len(s.Plain)-6 {
		return 400, nil
	}
	if !fresh(at) {
		return statusClock, []byte(strconv.FormatInt(time.Now().Unix(), 10))
	}
	lines := strings.Split(string(s.Plain[6:6+n]), "\n")
	method, target, ok := strings.Cut(lines[0], " ")
	if !ok || !(strings.HasPrefix(target, "/media") || strings.HasPrefix(target, "/people?") || target == "/send") {
		return 400, nil
	}
	head := http.Header{}
	for _, l := range lines[1:] {
		if name, v, ok := strings.Cut(l, ": "); ok {
			head.Set(name, v)
		}
	}
	return serveInside(method, target, head, body)
}
