package keytree

import (
	"crypto/ed25519"
	"encoding/hex"
	"strconv"
	"testing"
)

func entry(i int) Entry { return NewEntry("id"+strconv.Itoa(i), []byte("key"+strconv.Itoa(i))) }

// Roots of the first 1..8 of the test entries in RFC 6962's reference code.
func TestReferenceRoots(t *testing.T) {
	inputs := []string{"", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"}
	roots := []string{
		"6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
		"fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
		"aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
		"d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
		"4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
		"76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
		"ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
		"5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
	}
	var tr Tree
	for i, in := range inputs {
		b, _ := hex.DecodeString(in)
		tr.Append(leafOf(b))
		if r := tr.Root(uint64(i + 1)); hex.EncodeToString(r[:]) != roots[i] {
			t.Fatalf("root %d", i+1)
		}
	}
}

func TestProofs(t *testing.T) {
	const N = 70
	var tr Tree
	for i := 0; i < N; i++ {
		tr.Append(entry(i).Leaf())
	}
	for n := uint64(1); n <= N; n++ {
		root := tr.Root(n)
		for i := uint64(0); i < n; i++ {
			p := tr.Inclusion(i, n)
			if !VerifyInclusion(entry(int(i)).Leaf(), i, n, p, root) {
				t.Fatalf("inclusion %d of %d", i, n)
			}
			if VerifyInclusion(entry(int(i)+1).Leaf(), i, n, p, root) || (n > 1 && VerifyInclusion(entry(int(i)).Leaf(), (i+1)%n, n, p, root)) {
				t.Fatalf("wrong entry accepted, %d of %d", i, n)
			}
			if len(p) > 0 {
				p[0][3] ^= 1
				if VerifyInclusion(entry(int(i)).Leaf(), i, n, p, root) {
					t.Fatalf("damaged proof accepted")
				}
			}
		}
		for m := uint64(1); m < n; m++ {
			p := tr.Consistency(m, n)
			if !VerifyConsistency(m, n, p, tr.Root(m), root) {
				t.Fatalf("consistency %d to %d", m, n)
			}
			bad := tr.Root(m)
			bad[0] ^= 1
			if VerifyConsistency(m, n, p, bad, root) {
				t.Fatalf("changed history accepted")
			}
		}
	}
}

func TestHead(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	h := Head{Size: 12, Root: entry(1).Leaf(), Time: 1700000000}
	got, err := ParseHead(h.Text())
	if err != nil || got != h {
		t.Fatal("round trip")
	}
	if _, err := ParseHead(h.Text() + "x"); err == nil {
		t.Fatal("trailing text accepted")
	}
	s := SignHead(priv, h.Text())
	if !VerifyHead(pub, h.Text(), s) || VerifyCosign(pub, h.Text(), s) {
		t.Fatal("signature kinds mixed up")
	}
}
