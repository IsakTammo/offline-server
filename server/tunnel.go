package main

// A phone's signed-in connection by way of the middle server: the same
// messages as on /ws, inside frames of one size that only the phone and this
// relay can open.
//
// A phone opens one only to fetch what came with its id on it (gates.go), and
// closes it after that.

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"offline/wire"
)

const (
	tunnelIdle   = 20 * time.Second // a sign of life when nothing else goes out
	tunnelBuffer = 16 << 20
)

const (
	laneNormal = 0
	laneNow    = 1
)

// sock is what a Client talks through: a WebSocket or a tunnel.
type sock interface {
	ReadMessage() (int, []byte, error)
	WriteMessage(int, []byte) error
	WriteJSON(any) error
	ReadJSON(any) error
	SetReadLimit(int64)
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
	EnableWriteCompression(bool)
	Close() error
}

type tunnel struct {
	conn *websocket.Conn
	up   *wire.Pipe
	down *wire.Pipe

	mu   sync.Mutex
	room *sync.Cond
	out  [2][]byte // waiting, per lane: length(4) message, …
	at   time.Time // when the next frame leaves by itself
	dead bool
	wake chan struct{}

	in    [2][]byte
	limit int
}

var errTunnel = errors.New("tunnel closed")

func newTunnel(conn *websocket.Conn, up, down *wire.Pipe) *tunnel {
	t := &tunnel{conn: conn, up: up, down: down, wake: make(chan struct{}, 1), limit: 4096}
	t.room = sync.NewCond(&t.mu)
	go t.writeFrames()
	return t
}

func (t *tunnel) nudge() {
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

func (t *tunnel) Close() error {
	t.mu.Lock()
	t.dead = true
	t.room.Broadcast()
	t.mu.Unlock()
	t.nudge()
	return t.conn.Close()
}

// urgent: part of a call. The flags stand outside the sealed envelope, which
// can't contain a quotation mark.
func urgent(msg []byte) bool {
	return bytes.Contains(msg, []byte(`"call_signal":true`)) || bytes.Contains(msg, []byte(`"call_terminal":true`)) ||
		bytes.Contains(msg, []byte(`"call_kind":"a`)) || bytes.Contains(msg, []byte(`"call_kind":"v`)) || bytes.Contains(msg, []byte(`"call_kind":"g`))
}

func (t *tunnel) WriteMessage(kind int, msg []byte) error {
	if kind == websocket.CloseMessage {
		return t.Close()
	}
	if kind == websocket.PingMessage {
		return nil // frames are sent anyway
	}
	lane := laneNormal
	if urgent(msg) {
		lane = laneNow
	}
	t.mu.Lock()
	for !t.dead && lane == laneNormal && len(t.out[lane]) > tunnelBuffer {
		t.room.Wait()
	}
	if t.dead {
		t.mu.Unlock()
		return errTunnel
	}
	t.out[lane] = append(binary.BigEndian.AppendUint32(t.out[lane], uint32(len(msg))), msg...)
	t.mu.Unlock()
	t.nudge()
	return nil
}

// next takes what goes in the next frame.
func (t *tunnel) next(lane int) []byte {
	n := min(len(t.out[lane]), wire.FrameData)
	b := append([]byte{}, t.out[lane][:n]...)
	t.out[lane] = t.out[lane][n:]
	if len(t.out[lane]) == 0 {
		t.out[lane] = nil
	}
	t.room.Broadcast()
	return b
}

func (t *tunnel) writeFrames() {
	defer t.Close()
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		t.mu.Lock()
		if t.dead {
			t.mu.Unlock()
			return
		}
		now := time.Now()
		lane, data := laneNormal, []byte(nil)
		switch {
		case len(t.out[laneNow]) > 0:
			lane, data = laneNow, t.next(laneNow)
		case len(t.out[laneNormal]) > 0, !now.Before(t.at):
			data, t.at = t.next(laneNormal), now.Add(tunnelIdle)
		default:
			wait := t.at.Sub(now)
			t.mu.Unlock()
			timer.Reset(wait)
			select {
			case <-timer.C:
			case <-t.wake:
			}
			continue
		}
		t.mu.Unlock()
		t.conn.SetWriteDeadline(now.Add(20 * time.Second))
		if t.conn.WriteMessage(websocket.BinaryMessage, t.down.Seal(byte(lane), data)) != nil {
			return
		}
	}
}

func (t *tunnel) ReadMessage() (int, []byte, error) {
	for {
		for lane := range t.in {
			b := t.in[lane]
			if len(b) < 4 {
				continue
			}
			n := int(binary.BigEndian.Uint32(b))
			if n > t.limit {
				t.Close()
				return 0, nil, errTunnel
			}
			if len(b) >= 4+n {
				msg := append([]byte{}, b[4:4+n]...)
				t.in[lane] = b[4+n:]
				if len(t.in[lane]) == 0 {
					t.in[lane] = nil
				}
				return websocket.TextMessage, msg, nil
			}
		}
		_, b, err := t.conn.ReadMessage()
		if err != nil {
			return 0, nil, err
		}
		lane, data, err := t.up.Open(b)
		if err != nil || int(lane) >= len(t.in) {
			t.Close()
			return 0, nil, errTunnel
		}
		t.in[lane] = append(t.in[lane], data...)
	}
}

func (t *tunnel) WriteJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return t.WriteMessage(websocket.TextMessage, b)
}

func (t *tunnel) ReadJSON(v any) error {
	_, b, err := t.ReadMessage()
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func (t *tunnel) SetReadLimit(n int64)              { t.limit = int(n) }
func (t *tunnel) SetReadDeadline(d time.Time) error { return t.conn.SetReadDeadline(d) }
func (t *tunnel) SetWriteDeadline(time.Time) error  { return nil }
func (t *tunnel) EnableWriteCompression(bool)       {} // frames are random to everyone else, there is nothing to press

// handleTunnel: hello, welcome with the challenge inside, then the phone says
// who it is and proves it, all where the middle server can't see it.
func handleTunnel(w http.ResponseWriter, r *http.Request) {
	conn, err := linkUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer linkSocket(conn, r)()
	conn.SetReadLimit(wire.FrameLen)
	// The middle server keeps some of these ready: nothing comes for a while.
	stop := make(chan struct{})
	defer close(stop)
	var mu sync.Mutex
	keepAlive(conn, &mu, stop)
	_, hello, err := conn.ReadMessage()
	if err != nil {
		conn.Close()
		return
	}
	k := weekByID(wire.KeyID(hello))
	if k == nil {
		conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(4003, ""), time.Now().Add(5*time.Second))
		conn.Close()
		return
	}
	nb := make([]byte, 32)
	rand.Read(nb)
	nonce := hex.EncodeToString(nb)
	inside, _ := json.Marshal(map[string]string{"type": "challenge", "nonce": nonce})
	welcome, up, down, err := wire.Accept(&k.Keys, hello, append(inside, '\n'))
	if err != nil {
		conn.Close()
		return
	}
	conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if conn.WriteMessage(websocket.BinaryMessage, welcome) != nil {
		conn.Close()
		return
	}
	t := newTunnel(conn, up, down)
	defer t.Close()
	var auth struct {
		Type    string `json:"type"`
		UserID  string `json:"user_id"`
		Session string `json:"session"`
		Sig     string `json:"sig"`
	}
	giveUp := time.AfterFunc(15*time.Second, func() { t.Close() })
	if err := t.ReadJSON(&auth); err != nil || auth.Type != "auth" {
		return
	}
	pub, err := identityKey(r.Context(), auth.UserID)
	if err != nil {
		t.WriteJSON(map[string]string{"type": "auth_failed", "why": "unknown user"})
		time.Sleep(time.Second)
		return
	}
	if !verifyWith(pub, "offline-ws-v1|"+auth.UserID+"|"+nonce, auth.Sig) {
		t.WriteJSON(map[string]string{"type": "auth_failed", "why": "signature"})
		time.Sleep(time.Second)
		return
	}
	giveUp.Stop()
	if t.WriteJSON(map[string]string{"type": "auth_ok"}) != nil {
		return
	}
	serveClient(t, auth.UserID, auth.Session)
}
