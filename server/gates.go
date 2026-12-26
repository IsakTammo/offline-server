package main

// The middle servers, or GATES. There are several, run on machines of their
// own, and every phone keeps to one of them: its gate.
//
//	A gate sees the address of its phones, when they have the app open and
//	when something goes back and forth. Not what, and not with whom: people
//	who write to each other keep to different gates (the app sees to that),
//	so one gate only has one end of a conversation.
//	This server sees that something was left and that something was fetched.
//	Not by whom, and it is never told who has the app open.
//
// What goes from here to all gates, besides answers to cells:
//
//	marks      the board (board.go), the same for every phone
//	wake       a locked box for one gate. In it stands which phone to wake.
//	           Whoever sent the message locked it (gates' keys are in the app),
//	           so this server does not see who is woken either.
//	list       the signed list of gates (gatelist.go)
//	about      the addresses of all call servers, so that they pass calls on to
//	           each other, and the names of gates that are gone and may lead to
//	           another one now
//	hello      somebody writes to someone new (see handleHello). The box says
//	           the same, and was paid for: only then does the gate wake a phone
//	           by the name that strangers have for it.
//
// GATES names a file: [{"id": 1, "pin": "…", "key": {…}}, …], one for each, as
// `offline-mid keys` prints it, with what scripts/gates.sh adds: ip, host, gone.
// LINK_PINS still names gates without a key.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"offline/marks"
	"offline/wire"
)

type gateInfo struct {
	ID  int             `json:"id"`
	Pin string          `json:"pin"`
	Key json.RawMessage `json:"key"`
	pub *wire.PublicKeys

	IP   string `json:"ip,omitempty"`
	Host string `json:"host,omitempty"`
	Gone bool   `json:"gone,omitempty"`
}

var gateFile struct {
	sync.Mutex
	at    time.Time
	all   []gateInfo // but for those that are gone
	about []byte     // what gates are told of each other
}

// gates reads the file again when it has changed.
func gates() []gateInfo {
	name := os.Getenv("GATES")
	if name == "" {
		return nil
	}
	s, err := os.Stat(name)
	if err != nil {
		return nil
	}
	gateFile.Lock()
	defer gateFile.Unlock()
	if s.ModTime().Equal(gateFile.at) {
		return gateFile.all
	}
	b, err := os.ReadFile(name)
	var file, all []gateInfo
	if err != nil || json.Unmarshal(b, &file) != nil {
		log.Print("the file with the gates can't be read")
		return gateFile.all
	}
	about := wire.About{}
	for _, g := range file {
		if g.Gone {
			about.Names = append(about.Names, g.Host)
			continue
		}
		if g.pub, err = wire.ParseKeys(g.Key); err != nil || g.ID < 1 || g.ID > 255 {
			log.Printf("gate %d has no good key", g.ID)
			return gateFile.all
		}
		if g.IP != "" {
			about.Peers = append(about.Peers, g.IP)
		}
		all = append(all, g)
	}
	gateFile.at, gateFile.all = s.ModTime(), all
	gateFile.about, _ = json.Marshal(about)
	return all
}

func aboutGates() []byte {
	gates()
	gateFile.Lock()
	defer gateFile.Unlock()
	return gateFile.about
}

func gateByPin(pin string) int {
	for _, g := range gates() {
		if g.Pin == pin {
			return g.ID
		}
	}
	return 0
}

func gateKey(id int) *wire.PublicKeys {
	for _, g := range gates() {
		if g.ID == id {
			return g.pub
		}
	}
	return nil
}

func linkPins() []string {
	pins := readPins(os.Getenv("LINK_PINS"))
	for _, g := range gates() {
		pins = append(pins, g.Pin)
	}
	return pins
}

// gateConn is the connection that a gate's cells come on.
type gateConn struct {
	id    int
	conn  *websocket.Conn
	mu    sync.Mutex // writes
	more  chan struct{}
	stop  chan struct{}
	reads bool // it wants marks
}

var gateConns = struct {
	sync.Mutex
	all map[*gateConn]bool
	// for a gate that is away: its phones still have to be woken when it is back
	wakes map[int][]lateWake
}{all: map[*gateConn]bool{}, wakes: map[int][]lateWake{}}

type lateWake struct {
	at  time.Time
	box []byte // with the letter that says what it is
}

const (
	wakeFree = 'W'
	wakePaid = 'P'
)

const (
	wakeLen   = wire.BigHeadLen
	wakesMost = 3 // in one cell
	wakeWaits = 15 * time.Minute
	lateMost  = 5000
)

func (g *gateConn) write(kind int, b []byte) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.conn.SetWriteDeadline(time.Now().Add(20 * time.Second))
	if g.conn.WriteMessage(kind, b) != nil {
		g.conn.Close()
		return false
	}
	return true
}

func (g *gateConn) join() {
	gateConns.Lock()
	gateConns.all[g] = true
	late := gateConns.wakes[g.id]
	delete(gateConns.wakes, g.id)
	gateConns.Unlock()
	if raw, _ := currentGateList(); raw != nil {
		g.write(websocket.TextMessage, append([]byte{'L'}, raw...))
	}
	if about := aboutGates(); about != nil {
		g.write(websocket.TextMessage, append([]byte{'A'}, about...))
	}
	for _, w := range late {
		if time.Since(w.at) < wakeWaits {
			g.write(websocket.TextMessage, w.box)
		}
	}
}

func (g *gateConn) leave() {
	gateConns.Lock()
	delete(gateConns.all, g)
	gateConns.Unlock()
	close(g.stop)
}

// said: the gate has the log up to here, and wants the rest and what is new.
func (g *gateConn) said(b []byte) {
	if len(b) != 17 || b[0] != 'H' || g.reads || boardLog == nil {
		return
	}
	g.reads = true
	id, from, _, _ := marks.ReadHead(b[1:])
	if id != boardLog.ID() || from > boardLog.End() {
		from = 0
	}
	go func() {
		for {
			m, first := boardLog.Since(from, 8192)
			if len(m) > 0 || first != from {
				from = first + uint64(len(m)/marks.Len)
				if !g.write(websocket.TextMessage, append(append([]byte("B"), marks.Head(boardLog.ID(), first)...), m...)) {
					return
				}
				continue
			}
			select {
			case <-g.more:
			case <-g.stop:
				return
			}
		}
	}()
}

// tellGates: more marks in the log, and these that nobody keeps.
func tellGates(kept bool, sheets ...[]byte) {
	gateConns.Lock()
	var all []*gateConn
	for g := range gateConns.all {
		if g.reads {
			all = append(all, g)
		}
	}
	gateConns.Unlock()
	for _, g := range all {
		if kept {
			select {
			case g.more <- struct{}{}:
			default:
			}
		}
		for _, s := range sheets {
			if len(s) > 1 {
				g.write(websocket.TextMessage, s)
			}
		}
	}
}

// ── Waking ──────────────────────────────────────────────────────────────────

// passWake: to that gate, or kept for it if it is away.
func passWake(gate int, what byte, box []byte) bool {
	box = append([]byte{what}, box...)
	gateConns.Lock()
	var to *gateConn
	for g := range gateConns.all {
		if g.id == gate {
			to = g
		}
	}
	if to == nil {
		if gateKey(gate) != nil && len(gateConns.wakes[gate]) < lateMost {
			gateConns.wakes[gate] = append(gateConns.wakes[gate], lateWake{time.Now(), box})
		}
		gateConns.Unlock()
		return false
	}
	gateConns.Unlock()
	return to.write(websocket.TextMessage, box)
}

// POST /wake: up to three times gate(1) box(2048). It comes in a cell, so it
// says nothing of who sent it, and only the gate can read who it is for.
func handleWake(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, wakesMost*(1+wakeLen)))
	if r.Method != http.MethodPost || !viaMix(r) || err != nil || len(b) == 0 || len(b)%(1+wakeLen) != 0 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var out []byte
	for ; len(b) > 0; b = b[1+wakeLen:] {
		if passWake(int(b[0]), wakeFree, b[1:1+wakeLen]) {
			out = append(out, '1')
		} else {
			out = append(out, '0')
		}
	}
	w.Write(out)
}

// ── Someone new ─────────────────────────────────────────────────────────────
//
// The first message to somebody goes like any other: as a piece that lies at an
// address that means nothing (drops.go). Only, they don't know yet where to look.
// So there is a HELLO on the board, in the list of kept marks, which every phone
// reads:
//
//	helloMark(8) public key(32) tag(8)
//
// The public key is a new one each time. Together with the prekey of the one it
// is for it gives a secret, and from that follow the tag and where the message
// lies (cryptoCore.js, HELLO). Everyone tries, and one person finds that it is
// for them. Nobody else can tell who, and neither can we.
//
// It stands there for a month and every phone reads it, so it costs a ticket. The
// same ticket pays for the notification. Boxes for other gates come along, with
// names in them that nobody has, so that we don't see where the person is.
//
//	POST /hello  ticket(292) hellos(1): 0 or 1, public key and tag, then up to three times gate(1) box(2048)

const helloLen = 32 + markLen

var helloMark = func() []byte {
	h := sha256.Sum256([]byte("offline-hello-v1"))
	return h[:markLen]
}()

var limHello = newLimiter(4, 20000) // all together: every phone reads them

func handleHello(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, ticketLen+1+helloLen+wakesMost*(1+wakeLen)))
	if r.Method != http.MethodPost || !viaMix(r) || err != nil || len(b) <= ticketLen || b[ticketLen] > 1 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	rest := b[ticketLen+1:]
	n := int(b[ticketLen]) * helloLen
	if len(rest) < n || (len(rest)-n)%(1+wakeLen) != 0 || len(rest) == 0 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if k := weekByID(binary.BigEndian.Uint32(b)); k == nil || !checkTicket(&k.Ticket.PublicKey, b[4:36], b[36:ticketLen]) {
		refuseTicket(w, errTicket)
		return
	}
	if n > 0 && !limHello.allow("") { // before the ticket is used up
		tooMany(w)
		return
	}
	again, err := spendTicketOn(r.Context(), b[:ticketLen], b[ticketLen:])
	if err != nil {
		refuseTicket(w, err)
		return
	}
	if !again {
		if n > 0 {
			pinHello(rest[:n])
		}
		for rest = rest[n:]; len(rest) > 0; rest = rest[1+wakeLen:] {
			passWake(int(rest[0]), wakePaid, rest[1:1+wakeLen])
		}
	}
	w.Write([]byte("1"))
}

// ── What still has an id on it ──────────────────────────────────────────────
//
// What older apps send, and what is sent to them, comes with the receiver's id.
// It lies in the queue until they fetch it, and to do that they
// have to say who they are. So that nobody has to do that every time they open
// the app, there is a mark on the board when something lies there: made with a
// key that the phone has given us, so that only that phone knows it again.

type wakebox struct {
	gate int
	wid  []byte // what their gate knows the phone by. Not the one their contacts have: the one for strangers.
	key  []byte
}

var boxesOf = struct {
	sync.Mutex
	m      map[string]*wakebox
	marked map[string]bool // there is a mark they have not acted on
}{m: map[string]*wakebox{}, marked: map[string]bool{}}

func wakeboxOf(id string) *wakebox {
	boxesOf.Lock()
	b, ok := boxesOf.m[id]
	boxesOf.Unlock()
	if ok {
		return b
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b = &wakebox{}
	if db.QueryRow(ctx, `SELECT gate, wid, key FROM wakeboxes WHERE user_id = $1`, id).Scan(&b.gate, &b.wid, &b.key) != nil {
		return nil
	}
	boxesOf.Lock()
	boxesOf.m[id] = b
	boxesOf.Unlock()
	return b
}

func forgetWakebox(id string) {
	boxesOf.Lock()
	delete(boxesOf.m, id)
	delete(boxesOf.marked, id)
	boxesOf.Unlock()
}

// POST /wakebox {user_id, gate, wid, key, ts, sig, way_ts, way}
// Signed: offline-wakebox-v1|<user_id>|<gate>|<wid>|<key>|<ts>
// way: offline-way-v1|<user_id>|<gate>|<wid>|<way_ts>, for strangers to see that we
// have not made up where they are (people.go).
// With it we no longer need to know the phone at Apple, and forget it.
func handleWakebox(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UserID string `json:"user_id"`
		Gate   int    `json:"gate"`
		Wid    string `json:"wid"`
		Key    string `json:"key"`
		Ts     int64  `json:"ts"`
		Sig    string `json:"sig"`
		WayTs  int64  `json:"way_ts"`
		Way    string `json:"way"`
	}
	if r.Method != http.MethodPost || json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req) != nil || req.UserID == "" || len(req.UserID) > 64 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	wid, err1 := base64.StdEncoding.DecodeString(req.Wid)
	key, err2 := base64.StdEncoding.DecodeString(req.Key)
	way, err3 := base64.StdEncoding.DecodeString(req.Way)
	if err1 != nil || err2 != nil || err3 != nil || len(wid) != 16 || len(key) != 32 || gateKey(req.Gate) == nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !fresh(req.Ts) || !verifyUser(r.Context(), req.UserID, "offline-wakebox-v1|"+req.UserID+"|"+itoa(int64(req.Gate))+"|"+req.Wid+"|"+req.Key+"|"+itoa(req.Ts), req.Sig) ||
		!verifyUser(r.Context(), req.UserID, "offline-way-v1|"+req.UserID+"|"+itoa(int64(req.Gate))+"|"+req.Wid+"|"+itoa(req.WayTs), req.Way) {
		http.Error(w, "bad signature", http.StatusForbidden)
		return
	}
	if _, err := db.Exec(r.Context(), `INSERT INTO wakeboxes (user_id, gate, wid, key, ts, way) VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (user_id) DO UPDATE SET gate = $2, wid = $3, key = $4, ts = $5, way = $6, n = CASE WHEN wakeboxes.key = $4 THEN wakeboxes.n ELSE 0 END`, req.UserID, req.Gate, wid, key, req.WayTs, way); err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	db.Exec(r.Context(), `DELETE FROM push_tokens WHERE user_id = $1`, req.UserID)
	db.Exec(r.Context(), `DELETE FROM voip_push_tokens WHERE user_id = $1`, req.UserID)
	forgetWakebox(req.UserID)
	personChanged(req.UserID)
	w.Write([]byte(`{"ok":true}`))
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func inboxMark(key []byte, n int64) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte("inbox|" + itoa(n)))
	return h.Sum(nil)[:markLen]
}

// markInbox: something lies in the queue. One mark until they have been here.
func markInbox(id string, b *wakebox) {
	boxesOf.Lock()
	was := boxesOf.marked[id]
	boxesOf.marked[id] = true
	boxesOf.Unlock()
	if was {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var n int64
	if db.QueryRow(ctx, `UPDATE wakeboxes SET n = n + 1 WHERE user_id = $1 RETURNING n - 1`, id).Scan(&n) != nil {
		return
	}
	pinKept(inboxMark(b.key, n))
}

// sawInbox: they have signed in. Gives the number of the next mark.
func sawInbox(id string) (n int64) {
	boxesOf.Lock()
	delete(boxesOf.marked, id)
	boxesOf.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if db.QueryRow(ctx, `SELECT n FROM wakeboxes WHERE user_id = $1`, id).Scan(&n) != nil {
		return -1
	}
	return n
}

// leftSomething: they signed out again. What came just before that got no mark,
// because they seemed to be here.
func leftSomething(id string) {
	b := wakeboxOf(id)
	if b == nil {
		return
	}
	time.Sleep(time.Second) // what they said they have is being taken away
	clientsMu.RLock()
	here := len(clients[id]) > 0
	clientsMu.RUnlock()
	if here {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var some bool
	if db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM message_queue WHERE to_id = $1)`, id).Scan(&some) == nil && some {
		// A mark from while they were here says nothing to them any more.
		boxesOf.Lock()
		delete(boxesOf.marked, id)
		boxesOf.Unlock()
		markInbox(id, b)
	}
}

// wakeUp: as any phone would do it.
func (b *wakebox) wakeUp(kind, hint string) {
	pub := gateKey(b.gate)
	if pub == nil {
		return
	}
	p, _ := json.Marshal(map[string]any{"w": [][]byte{b.wid}, "k": kind, "h": hint})
	head := binary.BigEndian.AppendUint32(nil, uint32(time.Now().Unix()))
	head = append(binary.BigEndian.AppendUint16(head, uint16(len(p))), p...)
	if box, _, _, err := wire.SealBigHead(pub, head); err == nil {
		passWake(b.gate, wakePaid, box)
	}
}

// routeToBox: like routeMessage, for someone whose gate wakes them. We don't
// know if they have the app open. Their gate does.
func routeToBox(msg EncryptedMessage, b *wakebox, hint string, keep bool) {
	clientsMu.RLock()
	var recips []*Client
	for _, rc := range clients[msg.ToID] {
		recips = append(recips, rc)
	}
	clientsMu.RUnlock()
	payload, _ := json.Marshal(msg)
	call := isRealCall(msg.CallKind)
	if msg.CallSignal && !msg.CallTerminal && (!msg.cold || limColdReplay.allowN("", float64(len(payload)))) {
		bufferCallSignal(msg.ToID, payload)
	}
	reliable := !msg.Ephemeral && !msg.CallSignal && !call
	if reliable && keep {
		queueMessage(msg) // until they say that they have it
	}
	here := false
	for _, rc := range recips {
		select {
		case rc.Send <- payload:
			here = true
		default:
		}
	}
	if !here && !msg.Ephemeral && keep {
		if !reliable {
			queueMessage(msg)
		}
		markInbox(msg.ToID, b)
	}
	if !msg.Ephemeral && !msg.Silent && keep && (reliable || (call && (!msg.cold || limColdRing.allow(msg.ToID)))) {
		b.wakeUp(msg.CallKind, hint)
	}
}
