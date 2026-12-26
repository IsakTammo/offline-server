package wire

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"testing"
)

func keys(t *testing.T) *Keys {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	return &Keys{ID: 77, X: x, Kem: k}
}

func TestCell(t *testing.T) {
	k := keys(t)
	for n, size := range map[int]int{0: SmallCell, SmallRoom: SmallCell, SmallRoom + 1: CellLen, CellRoom: CellLen} {
		if b, _, err := SealCell(k.Public(), make([]byte, n)); err != nil || len(b) != size || !IsCell(len(b)) {
			t.Fatal(n, len(b), err)
		}
	}
	a, ans, err := SealCell(k.Public(), []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := OpenCell(k, a)
	if err != nil || !bytes.HasPrefix(s.Plain, []byte("hello\x00")) || len(s.Plain) != SmallRoom {
		t.Fatal(err)
	}
	if _, err := OpenCell(k, append(append([]byte{}, a...), 0)); err == nil {
		t.Fatal("a cell of another size")
	}
	if len(SealReply(s, []byte("answer"), true)) != ReplyLen || len(SealReply(s, make([]byte, SmallReply-15), false)) != ReplyLen {
		t.Fatal("a big answer")
	}
	r := SealReply(s, []byte("answer"), false)
	if len(r) != SmallReply {
		t.Fatal(len(r))
	}
	if p, err := ans.Open(r); err != nil || !bytes.HasPrefix(p, []byte("answer\x00")) {
		t.Fatal(err)
	}
	for _, i := range []int{0, 2, 10, 500, headLen + 3, SmallCell - 1} {
		c := append([]byte{}, a...)
		c[i] ^= 1
		if _, err := OpenCell(k, c); err == nil {
			t.Fatalf("changed byte %d accepted", i)
		}
	}
	if _, err := OpenCell(keys(t), a); err == nil {
		t.Fatal("another relay could open it")
	}
}

func TestTunnel(t *testing.T) {
	k := keys(t)
	h, err := NewHello(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	w, up, down, err := Accept(k, h.Bytes, []byte("challenge"))
	if err != nil || len(w) != FrameLen {
		t.Fatal(err, len(w))
	}
	inside, up2, down2, err := h.Finish(w)
	if err != nil || !bytes.HasPrefix(inside, []byte("challenge")) {
		t.Fatal(err)
	}
	f1, f2 := up2.Seal(1, []byte("a")), up2.Seal(0, bytes.Repeat([]byte("b"), FrameData))
	if len(f1) != FrameLen || len(f2) != FrameLen {
		t.Fatal("frames differ in size")
	}
	if l, d, err := up.Open(f1); err != nil || l != 1 || string(d) != "a" {
		t.Fatal(err)
	}
	if _, _, err := up.Open(f1); err == nil {
		t.Fatal("the same frame twice")
	}
	g := down.Seal(0, nil)
	if _, _, err := up.Open(g); err == nil {
		t.Fatal("a frame turned around")
	}
	if l, d, err := down2.Open(g); err != nil || l != 0 || len(d) != 0 {
		t.Fatal(err)
	}
	// Someone in the middle who puts in keys of their own.
	h2, _ := NewHello(k.Public())
	if _, _, _, err := h2.Finish(w); err == nil {
		t.Fatal("a welcome for somebody else")
	}
	other := keys(t)
	other.ID = k.ID
	w2, _, _, err := Accept(other, h2.Bytes, nil)
	if err == nil {
		if _, _, _, err := h2.Finish(w2); err == nil {
			t.Fatal("another relay could answer")
		}
	}
}

func TestBig(t *testing.T) {
	k := keys(t)
	head, body, reply, err := SealBigHead(k.Public(), []byte("GET /media"))
	if err != nil || len(head) != BigHeadLen {
		t.Fatal(err)
	}
	s, err := OpenBigHead(k, head)
	if err != nil {
		t.Fatal(err)
	}
	photo := bytes.Repeat([]byte{7}, 70000)
	locked := SealBody(body, PadBig(photo))
	if len(locked) != 72<<10+1<<10+16 {
		t.Fatal(len(locked))
	}
	p, err := OpenBody(s.Body(), locked)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := UnpadBig(p); err != nil || !bytes.Equal(got, photo) {
		t.Fatal(err)
	}
	if _, err := OpenBody(reply, locked); err == nil {
		t.Fatal("body and answer share a key")
	}
}

func TestBigSize(t *testing.T) {
	for n, want := range map[int]int{1: 1 << 10, 1 << 10: 1 << 10, 1<<10 + 1: 2 << 10, 60000: 61 << 10, 2<<20 + 64: 2<<20 + 1<<10, 8 << 20: 8<<20 + 0} {
		if got := BigSize(n); got != want && !(n == 8<<20 && got <= BigMost) {
			t.Error(n, got, want)
		}
	}
	last := 0
	for n := 1; n < 9<<20; n += 1 + n/97 {
		s := BigSize(n)
		if s < n || s < last || float64(s) > float64(n)*1.126+2<<10 {
			t.Fatal(n, s)
		}
		last = s
	}
}
