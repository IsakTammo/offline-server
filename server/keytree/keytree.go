// Package keytree is the public key log: an append-only Merkle tree (hashed as
// in RFC 6962, Certificate Transparency) with one entry per Offline id.
//
// An id gets its identity key once, when it is made, and can never get
// another. So one rule is enough: an id stands in the log at most once. A
// witness that has read the whole log signs only if that is true. A phone that
// sees "this id has this key" in a log a witness has signed then knows that
// everybody else is shown the same key.
//
// An entry is two hashes, so the log does not tell which ids exist. Random
// entries are mixed in, so its size does not tell how many there are either.
package keytree

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/bits"
	"strconv"
	"strings"
)

type Hash [32]byte

const EntryLen = 64

// Entry: which id (hashed) has which key (hashed).
type Entry [EntryLen]byte

func Who(id string) Hash  { return sha256.Sum256([]byte("offline-log-id|" + id)) }
func Key(pub []byte) Hash { return sha256.Sum256(append([]byte("offline-log-key|"), pub...)) }

func NewEntry(id string, pub []byte) Entry {
	var e Entry
	who, key := Who(id), Key(pub)
	copy(e[:32], who[:])
	copy(e[32:], key[:])
	return e
}

func leafOf(b []byte) Hash { return sha256.Sum256(append([]byte{0}, b...)) }

func (e Entry) Leaf() Hash { return leafOf(e[:]) }

func node(l, r Hash) Hash {
	b := make([]byte, 0, 65)
	b = append(append(append(b, 1), l[:]...), r[:]...)
	return sha256.Sum256(b)
}

// Tree keeps the hash of every complete subtree. Not safe for concurrent use.
type Tree struct {
	levels [][]Hash
}

func (t *Tree) Size() uint64 {
	if len(t.levels) == 0 {
		return 0
	}
	return uint64(len(t.levels[0]))
}

func (t *Tree) Append(leaf Hash) {
	h := leaf
	for k := 0; ; k++ {
		if k == len(t.levels) {
			t.levels = append(t.levels, nil)
		}
		t.levels[k] = append(t.levels[k], h)
		n := len(t.levels[k])
		if n%2 == 1 {
			return
		}
		h = node(t.levels[k][n-2], t.levels[k][n-1])
	}
}

// split is the largest power of two smaller than n (n > 1).
func split(n uint64) uint64 { return 1 << (bits.Len64(n-1) - 1) }

func (t *Tree) hash(lo, hi uint64) Hash {
	n := hi - lo
	if n&(n-1) == 0 {
		return t.levels[bits.TrailingZeros64(n)][lo/n]
	}
	k := split(n)
	return node(t.hash(lo, lo+k), t.hash(lo+k, hi))
}

// Root of the first n entries.
func (t *Tree) Root(n uint64) Hash {
	if n == 0 {
		return sha256.Sum256(nil)
	}
	return t.hash(0, n)
}

// Inclusion proves that entry i is among the first n.
func (t *Tree) Inclusion(i, n uint64) []Hash {
	var path func(i, lo, hi uint64) []Hash
	path = func(i, lo, hi uint64) []Hash {
		if hi-lo == 1 {
			return nil
		}
		k := split(hi - lo)
		if i < lo+k {
			return append(path(i, lo, lo+k), t.hash(lo+k, hi))
		}
		return append(path(i, lo+k, hi), t.hash(lo, lo+k))
	}
	if i >= n || n > t.Size() {
		return nil
	}
	return path(i, 0, n)
}

// Consistency proves that the first m entries are unchanged among the first n.
func (t *Tree) Consistency(m, n uint64) []Hash {
	var sub func(m, lo, hi uint64, whole bool) []Hash
	sub = func(m, lo, hi uint64, whole bool) []Hash {
		if m == hi {
			if whole {
				return nil
			}
			return []Hash{t.hash(lo, hi)}
		}
		k := split(hi - lo)
		if m <= lo+k {
			return append(sub(m, lo, lo+k, whole), t.hash(lo+k, hi))
		}
		return append(sub(m, lo+k, hi, false), t.hash(lo, lo+k))
	}
	if m == 0 || m >= n || n > t.Size() {
		return nil
	}
	return sub(m, 0, n, true)
}

// VerifyInclusion: RFC 9162, section 2.1.3.2.
func VerifyInclusion(leaf Hash, i, n uint64, proof []Hash, root Hash) bool {
	if i >= n {
		return false
	}
	fn, sn, r := i, n-1, leaf
	for _, p := range proof {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			r = node(p, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = node(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && r == root
}

// VerifyConsistency: RFC 9162, section 2.1.4.2.
func VerifyConsistency(m, n uint64, proof []Hash, rm, rn Hash) bool {
	switch {
	case m > n:
		return false
	case m == n:
		return len(proof) == 0 && rm == rn
	case m == 0:
		return len(proof) == 0
	}
	if m&(m-1) == 0 {
		proof = append([]Hash{rm}, proof...)
	}
	if len(proof) == 0 {
		return false
	}
	fn, sn := m-1, n-1
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	fr, sr := proof[0], proof[0]
	for _, c := range proof[1:] {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			fr = node(c, fr)
			sr = node(c, sr)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			sr = node(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && fr == rm && sr == rn
}

// ── Heads ───────────────────────────────────────────────────────────────────

const Origin = "offlineapp.org/keylog"

// Head is what gets signed: this many entries, with this root, at this time.
type Head struct {
	Size uint64
	Root Hash
	Time int64
}

func (h Head) Text() string {
	return Origin + "\n" + strconv.FormatUint(h.Size, 10) + "\n" + base64.StdEncoding.EncodeToString(h.Root[:]) + "\n" + strconv.FormatInt(h.Time, 10) + "\n"
}

var ErrHead = errors.New("not a head of the key log")

func ParseHead(text string) (Head, error) {
	var h Head
	l := strings.Split(text, "\n")
	if len(l) != 5 || l[0] != Origin || l[4] != "" {
		return h, ErrHead
	}
	size, e1 := strconv.ParseUint(l[1], 10, 53)
	root, e2 := base64.StdEncoding.DecodeString(l[2])
	at, e3 := strconv.ParseInt(l[3], 10, 64)
	if e1 != nil || e2 != nil || e3 != nil || len(root) != 32 {
		return h, ErrHead
	}
	h.Size, h.Time = size, at
	copy(h.Root[:], root)
	if h.Text() != text {
		return h, ErrHead
	}
	return h, nil
}

// SignHead: the relay's own signature.
func SignHead(k ed25519.PrivateKey, text string) []byte {
	return ed25519.Sign(k, []byte("offline-log-v1\n"+text))
}

func VerifyHead(pub ed25519.PublicKey, text string, sig []byte) bool {
	return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, []byte("offline-log-v1\n"+text), sig)
}

// Cosign: a witness has read every entry up to here, no id stands there twice
// and nothing it saw before has changed.
func Cosign(k ed25519.PrivateKey, text string) []byte {
	return ed25519.Sign(k, []byte("offline-witness-v1\n"+text))
}

func VerifyCosign(pub ed25519.PublicKey, text string, sig []byte) bool {
	return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, []byte("offline-witness-v1\n"+text), sig)
}

func Encode(hs []Hash) []string {
	out := make([]string, len(hs))
	for i, h := range hs {
		out[i] = base64.StdEncoding.EncodeToString(h[:])
	}
	return out
}

func Decode(ss []string) ([]Hash, error) {
	out := make([]Hash, len(ss))
	for i, s := range ss {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(b) != 32 {
			return nil, ErrHead
		}
		copy(out[i][:], b)
	}
	return out, nil
}

// Clone shares what is there; both can grow on their own.
func (t *Tree) Clone() *Tree {
	c := &Tree{levels: make([][]Hash, len(t.levels))}
	for i, l := range t.levels {
		c.levels[i] = l[:len(l):len(l)]
	}
	return c
}
