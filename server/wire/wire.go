// Package wire is what the phone, the middle server and the relay agree on:
// sizes, classes and the encryption of cells and tunnels.
//
// The phone talks only to the middle server. What it sends there is locked
// to the relay's key: the middle server sees an address on the internet and
// packets of two sizes, never who they are for. The relay opens them, and
// never sees where they come from.
//
//	cell    one request nobody can tie to a person, and its answer
//	tunnel  the signed-in connection, in frames of one size
//
// Both are protected against a quantum computer too: X25519 and ML-KEM-768
// together.
package wire

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
)

const (
	Version = 1

	// Two sizes each way. A message has something in it, long or short: the
	// big one. Asking for one, receipts and the like fit in one packet on the
	// line. The middle server could tell them apart anyway, by what comes when,
	// and it learns no more about who writes to whom (tests/traffic/gates.mjs in
	// the app's repository, with and without "blur").
	CellLen    = 8192
	SmallCell  = 1368
	ReplyLen   = 7168 // one whole piece (drops.go). "Not there" is as long.
	SmallReply = 256
	FrameLen   = 8192 // a piece of the tunnel, either way

	kemCT   = mlkem.CiphertextSize768 // 1088
	kemPub  = mlkem.EncapsulationKeySize768
	headLen = 1 + 4 + 32 + kemCT // version, key id, X25519, ML-KEM

	// What fits in a cell and in an answer.
	CellRoom  = CellLen - headLen - 16
	SmallRoom = SmallCell - headLen - 16
	ReplyRoom = ReplyLen - 16
	FrameRoom = FrameLen - 16
)

// Classes of cells: all that the middle server is told. They only have
// different limits. All of them are sent on at once.
const (
	ClassNormal   = 0
	ClassNow      = 1 // part of a call
	ClassRegister = 2 // a new id: few per address
)

// Between phone and middle server, every message starts with six bytes:
// kind, class or status, and a number that pairs an answer with its cell.
const (
	LinkHead   = 6
	KindCell   = 1
	KindTunnel = 2
	KindHere   = 4 // from the phone: what its gate has to know, see mid/here.go
	KindMarks  = 5 // to the phone: marks from the board. Of any length, the same for everyone.
	KindList   = 8 // to the phone: the number of the newest list of gates (7 is what it asks "are you there" with)
	KindAsk    = 6 // to the phone: something has come for you. Is it on the screen?

	// Between middle server and relay: with the class, this cell is a small one.
	LinkSmall = 0x80

	StatusOK      = 0
	StatusNoRelay = 1
	StatusSlow    = 2
)

var ErrOpen = errors.New("can't be opened")

// Keys the relay uses for about a week.
type Keys struct {
	ID  uint32
	X   *ecdh.PrivateKey
	Kem *mlkem.DecapsulationKey768
}

// PublicKeys is what the phones get.
type PublicKeys struct {
	ID  uint32
	X   *ecdh.PublicKey
	Kem *mlkem.EncapsulationKey768
}

func (k *Keys) Public() *PublicKeys {
	return &PublicKeys{ID: k.ID, X: k.X.PublicKey(), Kem: k.Kem.EncapsulationKey()}
}

func derive(ikm, salt []byte, info string) cipher.AEAD {
	key, err := hkdf.Key(sha256.New, ikm, salt, info, 32)
	if err != nil {
		panic(err)
	}
	return gcm(key)
}

func gcm(key []byte) cipher.AEAD {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return g
}

var zero [12]byte // each key below locks one single thing

// Sealed is something locked to the relay by a phone, once opened.
type Sealed struct {
	Plain []byte
	Tag   [16]byte // tells a copy from the original
	secret
}

type secret struct{ ikm, salt []byte }

// Reply returns the lock for the answer.
func (s secret) Reply() cipher.AEAD { return derive(s.ikm, s.salt, "offline-reply-v1") }

// Body returns the lock for a big body that follows a sealed head.
func (s secret) Body() cipher.AEAD { return derive(s.ikm, s.salt, "offline-body-v1") }

// KeyID of a cell or a hello, or 0.
func KeyID(b []byte) uint32 {
	if len(b) < headLen || b[0] != Version {
		return 0
	}
	return binary.BigEndian.Uint32(b[1:5])
}

func open(k *Keys, b []byte, what string) (*Sealed, error) {
	if len(b) < headLen+16 || KeyID(b) != k.ID {
		return nil, ErrOpen
	}
	peer, err := ecdh.X25519().NewPublicKey(b[5:37])
	if err != nil {
		return nil, ErrOpen
	}
	dh, err := k.X.ECDH(peer)
	if err != nil {
		return nil, ErrOpen
	}
	ss, err := k.Kem.Decapsulate(b[37:headLen])
	if err != nil {
		return nil, ErrOpen
	}
	salt := sha256.Sum256(b[:headLen])
	s := &Sealed{secret: secret{ikm: append(dh, ss...), salt: salt[:]}}
	copy(s.Tag[:], salt[:])
	s.Plain, err = derive(s.ikm, s.salt, "offline-"+what+"-v1").Open(nil, zero[:], b[headLen:], nil)
	if err != nil {
		return nil, ErrOpen
	}
	return s, nil
}

func seal(k *PublicKeys, plain []byte, what string) ([]byte, secret, error) {
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, secret{}, err
	}
	dh, err := eph.ECDH(k.X)
	if err != nil {
		return nil, secret{}, err
	}
	ss, ct := k.Kem.Encapsulate()
	out := make([]byte, 0, headLen+len(plain)+16)
	out = append(out, Version)
	out = binary.BigEndian.AppendUint32(out, k.ID)
	out = append(append(out, eph.PublicKey().Bytes()...), ct...)
	salt := sha256.Sum256(out)
	s := secret{ikm: append(dh, ss...), salt: salt[:]}
	return derive(s.ikm, s.salt, "offline-"+what+"-v1").Seal(out, zero[:], plain, nil), s, nil
}

// IsCell and IsReply: is it of a size that there is?
func IsCell(n int) bool  { return n == CellLen || n == SmallCell }
func IsReply(n int) bool { return n == ReplyLen || n == SmallReply }

// OpenCell and SealCell: plain is always CellRoom or SmallRoom long.
func OpenCell(k *Keys, b []byte) (*Sealed, error) {
	if !IsCell(len(b)) {
		return nil, ErrOpen
	}
	return open(k, b, "cell")
}

type Answer struct{ aead cipher.AEAD }

func SealCell(k *PublicKeys, plain []byte) ([]byte, *Answer, error) {
	if len(plain) > CellRoom {
		return nil, nil, ErrOpen
	}
	full := make([]byte, CellRoom)
	if len(plain) <= SmallRoom {
		full = full[:SmallRoom]
	}
	copy(full, plain)
	b, s, err := seal(k, full, "cell")
	if err != nil {
		return nil, nil, err
	}
	return b, &Answer{s.Reply()}, nil
}

func (a *Answer) Open(b []byte) ([]byte, error) {
	p, err := a.aead.Open(nil, zero[:], b, nil)
	if err != nil {
		return nil, ErrOpen
	}
	return p, nil
}

// SealReply answers a cell; plain is filled up. big: also when it would fit in a small one.
func SealReply(s *Sealed, plain []byte, big bool) []byte {
	full := make([]byte, ReplyRoom)
	if !big && len(plain) <= SmallReply-16 {
		full = full[:SmallReply-16]
	}
	copy(full, plain)
	return s.Reply().Seal(nil, zero[:], full, nil)
}

// ── Sealed head for big bodies (photos and videos) ──────────────────────────

const (
	BigHeadLen  = 2048
	BigHeadRoom = BigHeadLen - headLen - 16
)

func OpenBigHead(k *Keys, b []byte) (*Sealed, error) {
	if len(b) != BigHeadLen {
		return nil, ErrOpen
	}
	return open(k, b, "big")
}

func SealBigHead(k *PublicKeys, plain []byte) ([]byte, cipher.AEAD, cipher.AEAD, error) {
	if len(plain) > BigHeadRoom {
		return nil, nil, nil, ErrOpen
	}
	full := make([]byte, BigHeadRoom)
	copy(full, plain)
	b, s, err := seal(k, full, "big")
	if err != nil {
		return nil, nil, nil, err
	}
	return b, s.Body(), s.Reply(), nil
}

// SealBody and OpenBody: one body per head, so the nonce can be fixed.
func SealBody(a cipher.AEAD, plain []byte) []byte { return a.Seal(nil, zero[:], plain, nil) }
func OpenBody(a cipher.AEAD, b []byte) ([]byte, error) {
	p, err := a.Open(nil, zero[:], b, nil)
	if err != nil {
		return nil, ErrOpen
	}
	return p, nil
}

// ── Tunnel ──────────────────────────────────────────────────────────────────
//
// hello (phone):  version, key id, X25519, ML-KEM ciphertext to the relay's
//                 key, a new ML-KEM key of the phone's own; filled up
// welcome (relay): X25519, ML-KEM ciphertext to the phone's new key, then a
//                 locked box with the sign-in challenge
//
// The keys come from all four secrets: only the real relay can answer, and
// once the connection is over nobody can open a recording of it.

// Pipe locks frames one way: a number that goes up by one is the nonce.
type Pipe struct {
	aead cipher.AEAD
	n    uint64
}

func (p *Pipe) nonce() []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint64(b[4:], p.n)
	p.n++
	return b
}

// Seal makes one frame: lane, length, data, filled up.
func (p *Pipe) Seal(lane byte, data []byte) []byte {
	full := make([]byte, FrameRoom, FrameLen)
	full[0] = lane
	binary.BigEndian.PutUint16(full[1:], uint16(len(data)))
	copy(full[3:], data)
	return p.aead.Seal(full[:0], p.nonce(), full, nil)
}

const FrameData = FrameRoom - 3

func (p *Pipe) Open(b []byte) (lane byte, data []byte, err error) {
	if len(b) != FrameLen {
		return 0, nil, ErrOpen
	}
	full, err := p.aead.Open(nil, p.nonce(), b, nil)
	if err != nil {
		return 0, nil, ErrOpen
	}
	n := int(binary.BigEndian.Uint16(full[1:]))
	if n > FrameData {
		return 0, nil, ErrOpen
	}
	return full[0], full[3 : 3+n], nil
}

const (
	helloUsed   = headLen + kemPub
	welcomeHead = 32 + kemCT
	WelcomeRoom = FrameLen - welcomeHead - 16
)

func pipes(ikm, transcript []byte) (up, down *Pipe, box cipher.AEAD) {
	salt := sha256.Sum256(transcript)
	return &Pipe{aead: derive(ikm, salt[:], "offline-tunnel-up-v1")}, &Pipe{aead: derive(ikm, salt[:], "offline-tunnel-down-v1")},
		derive(ikm, salt[:], "offline-tunnel-welcome-v1")
}

// Accept answers a hello. inside goes back in the locked box.
func Accept(k *Keys, hello, inside []byte) (welcome []byte, up, down *Pipe, err error) {
	if len(hello) != FrameLen || KeyID(hello) != k.ID || len(inside) > WelcomeRoom {
		return nil, nil, nil, ErrOpen
	}
	peer, err := ecdh.X25519().NewPublicKey(hello[5:37])
	if err != nil {
		return nil, nil, nil, ErrOpen
	}
	theirKem, err := mlkem.NewEncapsulationKey768(hello[headLen:helloUsed])
	if err != nil {
		return nil, nil, nil, ErrOpen
	}
	s1, err := k.X.ECDH(peer)
	if err != nil {
		return nil, nil, nil, ErrOpen
	}
	s2, err := k.Kem.Decapsulate(hello[37:headLen])
	if err != nil {
		return nil, nil, nil, ErrOpen
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	s3, err := eph.ECDH(peer)
	if err != nil {
		return nil, nil, nil, ErrOpen
	}
	s4, ct := theirKem.Encapsulate()
	head := append(append(make([]byte, 0, FrameLen), eph.PublicKey().Bytes()...), ct...)
	up, down, box := pipes(join(s1, s2, s3, s4), join(hello, head))
	full := make([]byte, WelcomeRoom)
	copy(full, inside)
	return box.Seal(head, zero[:], full, nil), up, down, nil
}

func join(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// Hello is the phone's side (for tests, and a reference for the app).
type Hello struct {
	Bytes  []byte
	eph    *ecdh.PrivateKey
	kem    *mlkem.DecapsulationKey768
	s1, s2 []byte
}

func NewHello(k *PublicKeys) (*Hello, error) {
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	s1, err := eph.ECDH(k.X)
	if err != nil {
		return nil, err
	}
	s2, ct := k.Kem.Encapsulate()
	b := make([]byte, FrameLen)
	b[0] = Version
	binary.BigEndian.PutUint32(b[1:], k.ID)
	copy(b[5:], eph.PublicKey().Bytes())
	copy(b[37:], ct)
	copy(b[headLen:], dk.EncapsulationKey().Bytes())
	rand.Read(b[helloUsed:])
	return &Hello{Bytes: b, eph: eph, kem: dk, s1: s1, s2: s2}, nil
}

func (h *Hello) Finish(welcome []byte) (inside []byte, up, down *Pipe, err error) {
	if len(welcome) != FrameLen {
		return nil, nil, nil, ErrOpen
	}
	peer, err := ecdh.X25519().NewPublicKey(welcome[:32])
	if err != nil {
		return nil, nil, nil, ErrOpen
	}
	s3, err := h.eph.ECDH(peer)
	if err != nil {
		return nil, nil, nil, ErrOpen
	}
	s4, err := h.kem.Decapsulate(welcome[32:welcomeHead])
	if err != nil {
		return nil, nil, nil, ErrOpen
	}
	up, down, box := pipes(join(h.s1, h.s2, s3, s4), join(h.Bytes, welcome[:welcomeHead]))
	inside, err = box.Open(nil, zero[:], welcome[welcomeHead:], nil)
	if err != nil {
		return nil, nil, nil, ErrOpen
	}
	return inside, up, down, nil
}

// ── The list of keys a phone gets ───────────────────────────────────────────

type KeyList struct {
	ID       uint32 `json:"id"`
	X25519   []byte `json:"x25519"`
	MLKEM768 []byte `json:"mlkem768"`
	Ticket   []byte `json:"ticket"` // RSA modulus, exponent 65537
	From     int64  `json:"from"`
	Until    int64  `json:"until"`
	// Level: what this server speaks. Min: apps below it have to be updated.
	// Both are signed. An app never goes back to a server with a lower level.
	Level int `json:"level"`
	Min   int `json:"min"`
	// Crowd: how many bits of the hash somebody is looked up by (people.go).
	Crowd int `json:"crowd"`
	// List: the number of the newest list of gates (gatelist.go).
	List int `json:"list"`
}

// Level goes up when something that protects people is added, so that nobody
// can be talked into doing without it.
const Level = 5

// ParseKeys reads a list. Its signature is for the caller to check.
func ParseKeys(body []byte) (*PublicKeys, error) {
	var l KeyList
	if err := json.Unmarshal(body, &l); err != nil {
		return nil, err
	}
	x, err := ecdh.X25519().NewPublicKey(l.X25519)
	if err != nil {
		return nil, err
	}
	k, err := mlkem.NewEncapsulationKey768(l.MLKEM768)
	if err != nil {
		return nil, err
	}
	return &PublicKeys{ID: l.ID, X: x, Kem: k}, nil
}

// About is what the relay tells the gates of each other (server/gates.go).
type About struct {
	Peers []string `json:"peers"` // addresses of the call servers
	Names []string `json:"names"` // of gates that are gone
}
