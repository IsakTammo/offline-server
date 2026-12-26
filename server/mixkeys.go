package main

// The relay's own keys, made on this machine and kept in KEYS_DIR:
//
//	relay.key     Ed25519, for good. Signs the key list below and the key log.
//	              Its public half is built into the app.
//	link.key/crt  how the middle server knows this machine
//	week-<id>.key X25519 + ML-KEM-768 (cells, tunnels) and RSA (tickets),
//	              new every week, deleted two days after the next one: a
//	              recording can't be opened later, not even with this machine.
//
// Without KEYS_DIR all of this is off and only the old, direct way works.

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"offline/wire"
)

const (
	weekLen  = 7 * 24 * time.Hour
	weekOver = 2 * 24 * time.Hour // the old keys still work this long
)

type weekKeys struct {
	wire.Keys
	Ticket *rsa.PrivateKey
	From   time.Time
	kem    []byte // seed
}

var relayKeys struct {
	sync.RWMutex
	dir    string
	sign   ed25519.PrivateKey
	weeks  []*weekKeys // newest first
	signed []byte      // the public list, signed
}

// mixOn: the middle server can be used.
func mixOn() bool { return relayKeys.sign != nil }

func initRelayKeys() {
	dir := os.Getenv("KEYS_DIR")
	if dir == "" {
		log.Printf("middle server: KEYS_DIR is not set, only direct connections")
		return
	}
	if err := loadRelayKeys(dir); err != nil {
		log.Fatalf("the relay's keys can't be used: %v", err)
	}
	go func() {
		for {
			time.Sleep(time.Hour)
			if err := turnWeek(time.Now()); err != nil {
				log.Printf("new weekly keys failed: %v", err)
			}
		}
	}()
}

func loadRelayKeys(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	relayKeys.dir = dir
	name := filepath.Join(dir, "relay.key")
	seed, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		seed = make([]byte, ed25519.SeedSize)
		rand.Read(seed)
		err = writeKey(name, seed)
	}
	if err != nil {
		return err
	}
	if len(seed) != ed25519.SeedSize {
		return errors.New("relay.key is damaged")
	}
	relayKeys.sign = ed25519.NewKeyFromSeed(seed)
	files, _ := filepath.Glob(filepath.Join(dir, "week-*.key"))
	for _, f := range files {
		w, err := readWeek(f)
		if err != nil {
			log.Printf("%s can't be read, left out", filepath.Base(f))
			continue
		}
		relayKeys.weeks = append(relayKeys.weeks, w)
	}
	return turnWeek(time.Now())
}

func writeKey(name string, b []byte) error {
	tmp := name + ".new"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, name)
}

type weekFile struct {
	ID     uint32 `json:"id"`
	From   int64  `json:"from"`
	X      []byte `json:"x25519"`
	Kem    []byte `json:"mlkem768"`
	Ticket []byte `json:"rsa"`
}

func readWeek(name string) (*weekKeys, error) {
	b, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	var f weekFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	w := &weekKeys{From: time.Unix(f.From, 0), kem: f.Kem}
	w.ID = f.ID
	if w.X, err = ecdh.X25519().NewPrivateKey(f.X); err != nil {
		return nil, err
	}
	if w.Kem, err = mlkem.NewDecapsulationKey768(f.Kem); err != nil {
		return nil, err
	}
	w.Ticket, err = x509.ParsePKCS1PrivateKey(f.Ticket)
	return w, err
}

func newWeek(now time.Time) (*weekKeys, error) {
	w := &weekKeys{From: now}
	var id [4]byte
	rand.Read(id[:])
	w.ID = binary.BigEndian.Uint32(id[:]) | 1
	var err error
	if w.X, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
		return nil, err
	}
	if w.Kem, err = mlkem.GenerateKey768(); err != nil {
		return nil, err
	}
	w.kem = w.Kem.Bytes()
	w.Ticket, err = rsa.GenerateKey(rand.Reader, 2048)
	return w, err
}

func (w *weekKeys) file() string {
	return filepath.Join(relayKeys.dir, "week-"+string(b32(w.ID))+".key")
}

func b32(n uint32) []byte {
	const hexd = "0123456789abcdef"
	out := make([]byte, 8)
	for i := 7; i >= 0; i-- {
		out[i] = hexd[n&15]
		n >>= 4
	}
	return out
}

// turnWeek makes new keys when it is time and forgets the old ones for good.
func turnWeek(now time.Time) error {
	relayKeys.Lock()
	defer relayKeys.Unlock()
	var newest *weekKeys
	for _, w := range relayKeys.weeks {
		if newest == nil || w.From.After(newest.From) {
			newest = w
		}
	}
	if newest == nil || now.Sub(newest.From) >= weekLen || newest.From.After(now.Add(time.Hour)) {
		w, err := newWeek(now)
		if err != nil {
			return err
		}
		b, _ := json.Marshal(weekFile{ID: w.ID, From: w.From.Unix(), X: w.X.Bytes(), Kem: w.kem, Ticket: x509.MarshalPKCS1PrivateKey(w.Ticket)})
		if err := writeKey(w.file(), b); err != nil {
			return err
		}
		relayKeys.weeks = append(relayKeys.weeks, w)
		newest = w
	}
	keep := []*weekKeys{newest}
	for _, w := range relayKeys.weeks {
		if w == newest {
			continue
		}
		if now.Sub(newest.From) < weekOver && now.Sub(w.From) < 3*weekLen {
			keep = append(keep, w)
			continue
		}
		os.Remove(w.file())
	}
	relayKeys.weeks = keep
	return signKeyList(newest)
}

// The list a phone gets. Everybody gets the same: the middle server hands it
// out, so the relay can't give one person a key of their own to know them by.
type signedList struct {
	Body string `json:"body"`
	Sig  []byte `json:"sig"`
}

const keyListLabel = "offline-relay-keys-v1\n"

// minApp: the oldest app that may go on (MIN_APP). Never above what we speak.
func minApp() int {
	n, _ := strconv.Atoi(os.Getenv("MIN_APP"))
	return max(0, min(n, wire.Level))
}

func signKeyList(w *weekKeys) error {
	pub := w.Public()
	_, list := currentGateList()
	body, err := json.Marshal(wire.KeyList{ID: w.ID, X25519: pub.X.Bytes(), MLKEM768: pub.Kem.Bytes(), Ticket: w.Ticket.N.Bytes(),
		From: w.From.Unix(), Until: w.From.Add(weekLen).Unix(), Level: wire.Level, Min: minApp(), Crowd: crowdSize(), List: list})
	if err != nil {
		return err
	}
	sig := ed25519.Sign(relayKeys.sign, append([]byte(keyListLabel), body...))
	relayKeys.signed, err = json.Marshal(signedList{Body: string(body), Sig: sig})
	return err
}

func currentKeyList() []byte {
	relayKeys.RLock()
	defer relayKeys.RUnlock()
	return relayKeys.signed
}

func weekByID(id uint32) *weekKeys {
	relayKeys.RLock()
	defer relayKeys.RUnlock()
	for _, w := range relayKeys.weeks {
		if w.ID == id && id != 0 {
			return w
		}
	}
	return nil
}

func relayPublic() ed25519.PublicKey { return relayKeys.sign.Public().(ed25519.PublicKey) }

// ── The link between the two servers ────────────────────────────────────────
//
// TLS 1.3 both ways, each side with a certificate it made itself. The other
// side knows its public key (the install script swaps them), so no certificate
// authority is involved and nobody else can connect.

func linkPin(c tls.Certificate) string {
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return ""
	}
	return wire.Pin(leaf)
}

// readPins: one public key per line; # starts a comment.
func readPins(name string) []string {
	b, err := os.ReadFile(name)
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		l, _, _ = strings.Cut(l, "#")
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
