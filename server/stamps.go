package main

// Stamps: the right to put one piece on the server (drops.go), without a trace
// of who it was given to.
//
// A phone makes random numbers, turns each into a point of the curve P-256 and
// multiplies it with a secret of its own. For one ticket (tickets.go), which
// does not say whose it is either, this server multiplies 400 of them with its
// key of the day. The phone takes its own secret away and has 400 stamps. When
// one is used the server can tell that it is good, not when it was given out
// or together with which others. (An oblivious pseudorandom function, as in
// RFC 9497, with only the x coordinate of the points.)
//
//	POST /stamps  ticket(292), x(32) of each point
//	answers       week(4) day(2), x(32) of each
//	a stamp       week(4) day(2) number(16) proof(16)
//
// The server could mark a phone by using another key for it. It does not know
// which phone asks, and each hides a point it has seen the answer to among the
// others (src/services/stamps.js), so it would be found out.

import (
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

const (
	stampsAtOnce = 400
	stampLen     = 4 + 2 + 16 + 16
)

type stampDay struct {
	week uint32
	day  uint16
}

var stampKeys = struct {
	sync.Mutex
	keys  map[stampDay]*ecdh.PrivateKey
	spent map[stampDay]*spentStamps
}{keys: map[stampDay]*ecdh.PrivateKey{}, spent: map[stampDay]*spentStamps{}}

func stampGoes(d stampDay) bool {
	t := uint16(today())
	return (d.day == t || d.day == t-1) && weekByID(d.week) != nil
}

func stampSecret(d stampDay, what string) []byte {
	w := weekByID(d.week)
	if w == nil {
		return nil
	}
	b, _ := hkdf.Key(sha256.New, w.kem, nil, what+"|"+strconv.Itoa(int(d.day)), 32)
	return b
}

func stampKey(d stampDay) *ecdh.PrivateKey {
	stampKeys.Lock()
	defer stampKeys.Unlock()
	if k := stampKeys.keys[d]; k != nil {
		return k
	}
	for n := 0; n < 100; n++ {
		b := stampSecret(d, "offline-stamp-v1|"+strconv.Itoa(n))
		if b == nil {
			return nil
		}
		if k, err := ecdh.P256().NewPrivateKey(b); err == nil {
			stampKeys.keys[d] = k
			return k
		}
	}
	return nil
}

var errPoint = errors.New("not a point")

// timesKey: the x coordinate of k times the point with this x coordinate.
func timesKey(k *ecdh.PrivateKey, x []byte) ([]byte, error) {
	px, py := elliptic.UnmarshalCompressed(elliptic.P256(), append([]byte{2}, x...))
	if px == nil {
		return nil, errPoint
	}
	p := make([]byte, 65)
	p[0] = 4
	px.FillBytes(p[1:33])
	py.FillBytes(p[33:])
	pub, err := ecdh.P256().NewPublicKey(p)
	if err != nil {
		return nil, errPoint
	}
	return k.ECDH(pub)
}

// stampPoint: the x coordinate of the point that belongs to a number.
func stampPoint(t []byte) []byte {
	for n := 0; n < 256; n++ {
		h := sha256.Sum256(append([]byte("offline-stamp-point-v1|"+string(b32(uint32(n)))+"|"), t...))
		if x, _ := elliptic.UnmarshalCompressed(elliptic.P256(), append([]byte{2}, h[:]...)); x != nil {
			return h[:]
		}
	}
	return nil
}

func stampProof(t, x []byte) []byte {
	h := sha256.New()
	h.Write([]byte("offline-stamp-v1|"))
	h.Write(t)
	h.Write(x)
	return h.Sum(nil)[:16]
}

func handleStamps(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, ticketLen+stampsAtOnce*32))
	if r.Method != http.MethodPost || err != nil || len(b) < ticketLen+32 || (len(b)-ticketLen)%32 != 0 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	relayKeys.RLock()
	d := stampDay{day: uint16(today())}
	if len(relayKeys.weeks) > 0 {
		d.week = relayKeys.weeks[0].ID
	}
	relayKeys.RUnlock()
	k := stampKey(d)
	if k == nil {
		http.Error(w, "no keys", http.StatusServiceUnavailable)
		return
	}
	out := make([]byte, 6, 6+len(b)-ticketLen)
	binary.BigEndian.PutUint32(out, d.week)
	binary.BigEndian.PutUint16(out[4:], d.day)
	for x := b[ticketLen:]; len(x) > 0; x = x[32:] {
		y, err := timesKey(k, x[:32])
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		out = append(out, y...)
	}
	if _, err := spendTicketOn(r.Context(), b[:ticketLen], b[ticketLen:]); err != nil {
		refuseTicket(w, err)
		return
	}
	w.Write(out)
}

// spendStamp accepts a stamp once.
func spendStamp(b []byte) bool {
	d := stampDay{binary.BigEndian.Uint32(b), binary.BigEndian.Uint16(b[4:])}
	if !stampGoes(d) {
		return false
	}
	t, proof := b[6:22], b[22:38]
	k, p := stampKey(d), stampPoint(t)
	if k == nil || p == nil {
		return false
	}
	x, err := timesKey(k, p)
	return err == nil && subtle.ConstantTimeCompare(proof, stampProof(t, x)) == 1 && spentOf(d).add(t)
}

// ── Which ones have been used ───────────────────────────────────────────────
//
// Millions a day, so not the numbers themselves: a Bloom filter for each
// 700 000 of them, 24 bits for each. One good stamp in 20 000 is refused by
// mistake, and the phone takes the next one.

const (
	spentBits = 1 << 24
	spentRoom = 700_000
)

type spentStamps struct {
	sync.Mutex
	key    []byte
	file   string // the parts lie in file-0, file-1, …
	parts  [][]byte
	n      int // in the last part
	stored bool
}

func spentOf(d stampDay) *spentStamps {
	key := stampSecret(d, "offline-stamp-spent-v1")
	stampKeys.Lock()
	defer stampKeys.Unlock()
	s := stampKeys.spent[d]
	if s != nil {
		return s
	}
	s = &spentStamps{key: key, stored: true}
	if dropsDir != "" {
		s.file = filepath.Join(dropsDir, "stamps-"+strconv.Itoa(int(d.day))+"-"+string(b32(d.week)))
	}
	for i := 0; s.file != ""; i++ {
		b, err := os.ReadFile(s.file + "-" + strconv.Itoa(i))
		if err != nil || len(b) != spentBits/8 {
			break
		}
		s.parts = append(s.parts, b)
	}
	// How many are in the last one is not known: it is taken as full.
	s.n = spentRoom
	stampKeys.spent[d] = s
	return s
}

func (s *spentStamps) add(t []byte) bool {
	h := sha256.Sum256(append(append([]byte(nil), s.key...), t...))
	var at [8]uint32
	for i := range at {
		at[i] = binary.BigEndian.Uint32(h[4*i:]) % spentBits
	}
	s.Lock()
	defer s.Unlock()
	for _, p := range s.parts {
		all := true
		for _, x := range at {
			all = all && p[x/8]&(1<<(x%8)) != 0
		}
		if all {
			return false
		}
	}
	if s.n >= spentRoom {
		s.save()
		s.parts, s.n = append(s.parts, make([]byte, spentBits/8)), 0
	}
	p := s.parts[len(s.parts)-1]
	for _, x := range at {
		p[x/8] |= 1 << (x % 8)
	}
	s.n++
	s.stored = false
	return true
}

func (s *spentStamps) save() {
	if s.stored || s.file == "" || len(s.parts) == 0 {
		return
	}
	i := len(s.parts) - 1
	name := s.file + "-" + strconv.Itoa(i)
	if os.WriteFile(name+".new", s.parts[i], 0o600) == nil && os.Rename(name+".new", name) == nil {
		s.stored = true
	}
}

// saveStamps (every minute and when the server stops), and forgets the days
// whose stamps are refused anyway.
func saveStamps() {
	stampKeys.Lock()
	all := map[stampDay]*spentStamps{}
	for d, s := range stampKeys.spent {
		all[d] = s
	}
	stampKeys.Unlock()
	for d, s := range all {
		if stampGoes(d) {
			s.Lock()
			s.save()
			s.Unlock()
			continue
		}
		stampKeys.Lock()
		delete(stampKeys.spent, d)
		delete(stampKeys.keys, d)
		stampKeys.Unlock()
	}
	if dropsDir == "" {
		return
	}
	names, _ := filepath.Glob(filepath.Join(dropsDir, "stamps-*"))
	for _, n := range names {
		var d stampDay
		p := strings.Split(filepath.Base(n), "-")
		if len(p) >= 3 {
			day, _ := strconv.Atoi(p[1])
			week, _ := hex.DecodeString(p[2])
			if len(week) == 4 {
				d = stampDay{binary.BigEndian.Uint32(week), uint16(day)}
			}
		}
		if !stampGoes(d) {
			os.Remove(n)
		}
	}
}
