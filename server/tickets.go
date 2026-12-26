package main

// Tickets: the right to send one message to a stranger, or one piece of a
// photo, without saying who you are.
//
// A phone makes a random number, hides it (RFC 9474, blind RSA signatures)
// and asks for a signature with its id and name on the request. What it gets
// back it can turn into a ticket the relay has never seen: the relay can tell
// that it signed it, not for whom. So every id has a limited number a day,
// and still nobody knows who uses one.

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/cloudflare/circl/blindsign/blindrsa"
)

const (
	ticketsAtOnce = 20
	ticketLen     = 4 + 32 + 256 // key id, number, signature
)

var limTickets = newLimiter(150.0/86400, 150) // tickets per id

// POST /tickets {user_id, key_id, blinded: [...], ts, sig}
// Signed: offline-tickets-v1|<user_id>|<key_id>|<sha256 of all blinded, hex>|<ts>
func handleTickets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	var req struct {
		UserID  string   `json:"user_id"`
		KeyID   uint32   `json:"key_id"`
		Blinded [][]byte `json:"blinded"`
		Ts      int64    `json:"ts"`
		Sig     string   `json:"sig"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.UserID == "" || len(req.Blinded) == 0 || len(req.Blinded) > ticketsAtOnce || !fresh(req.Ts) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	k := weekByID(req.KeyID)
	if k == nil {
		http.Error(w, "keys", http.StatusConflict)
		return
	}
	all := sha256.New()
	for _, b := range req.Blinded {
		if len(b) != 256 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		all.Write(b)
	}
	msg := "offline-tickets-v1|" + req.UserID + "|" + strconv.FormatUint(uint64(req.KeyID), 10) + "|" + hex.EncodeToString(all.Sum(nil)) + "|" + strconv.FormatInt(req.Ts, 10)
	if !verifyUser(r.Context(), req.UserID, msg, req.Sig) {
		http.Error(w, "bad signature", http.StatusForbidden)
		return
	}
	if !limTickets.allowN(req.UserID, float64(len(req.Blinded))) {
		tooMany(w)
		return
	}
	signer := blindrsa.NewSigner(k.Ticket)
	out := make([][]byte, len(req.Blinded))
	for i, b := range req.Blinded {
		var err error
		if out[i], err = signer.BlindSign(b); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
	}
	json.NewEncoder(w).Encode(map[string]any{"key_id": req.KeyID, "signed": out})
}

var (
	errTicket = errors.New("ticket not valid")
	errSpent  = errors.New("ticket used")
	errTryNow = errors.New("try again")
)

func checkTicket(pub *rsa.PublicKey, number, sig []byte) bool {
	h := sha512.Sum384(number)
	return rsa.VerifyPSS(pub, crypto.SHA384, h[:], sig, &rsa.PSSOptions{SaltLength: 48, Hash: crypto.SHA384}) == nil
}

// A phone that changes connection asks again for what it got no answer to. So
// for a moment we remember what a ticket was used for: the same once more is
// not a second use. Only in memory.
var ticketFor = struct {
	sync.Mutex
	now, before map[[32]byte][32]byte
	since       time.Time
}{now: map[[32]byte][32]byte{}}

const askAgain = 2 * time.Minute

func ticketUsedFor(h [32]byte, what []byte, first bool) bool {
	w := sha256.Sum256(what)
	ticketFor.Lock()
	defer ticketFor.Unlock()
	if t := time.Now(); t.Sub(ticketFor.since) > askAgain {
		ticketFor.before, ticketFor.now, ticketFor.since = ticketFor.now, map[[32]byte][32]byte{}, t
	}
	if first {
		ticketFor.now[h] = w
		return true
	}
	x, ok := ticketFor.now[h]
	if !ok {
		x, ok = ticketFor.before[h]
	}
	return ok && x == w
}

// spendTicketOn is spendTicketBytes for one certain thing. again: this very
// thing has been done already, a moment ago.
func spendTicketOn(ctx context.Context, b, what []byte) (again bool, err error) {
	err = spendTicketBytes(ctx, b)
	if err == nil {
		ticketUsedFor(sha256.Sum256(b[:36]), what, true)
	} else if errors.Is(err, errSpent) && ticketUsedFor(sha256.Sum256(b[:36]), what, false) {
		return true, nil
	}
	return false, err
}

// refuseTicket says why not. Only 403 means that the ticket is no good.
func refuseTicket(w http.ResponseWriter, err error) {
	code := http.StatusForbidden
	if errors.Is(err, errTryNow) {
		code = http.StatusServiceUnavailable
	}
	http.Error(w, err.Error(), code)
}

// spendTicket accepts a ticket once.
func spendTicket(ctx context.Context, ticket string) error {
	b, err := base64.StdEncoding.DecodeString(ticket)
	if err != nil {
		return errTicket
	}
	return spendTicketBytes(ctx, b)
}

func spendTicketBytes(ctx context.Context, b []byte) error {
	if len(b) != ticketLen {
		return errTicket
	}
	id := binary.BigEndian.Uint32(b)
	k := weekByID(id)
	if k == nil || !checkTicket(&k.Ticket.PublicKey, b[4:36], b[36:]) {
		return errTicket
	}
	h := sha256.Sum256(b[:36])
	tag, err := db.Exec(ctx, `INSERT INTO spent_tickets (h, key_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, h[:], int64(id))
	if err != nil {
		return errTryNow
	}
	if tag.RowsAffected() == 0 {
		return errSpent
	}
	return nil
}

// pruneTickets forgets used tickets whose key is gone: they are refused anyway.
func pruneTickets(ctx context.Context) {
	if !mixOn() {
		return
	}
	relayKeys.RLock()
	ids := make([]int64, 0, len(relayKeys.weeks))
	for _, w := range relayKeys.weeks {
		ids = append(ids, int64(w.ID))
	}
	relayKeys.RUnlock()
	db.Exec(ctx, `DELETE FROM spent_tickets WHERE NOT (key_id = ANY($1))`, ids)
}
