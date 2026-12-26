package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"offline/wire"
)

func testStore(t *testing.T, most int) (*dropStore, string) {
	name := filepath.Join(t.TempDir(), "all")
	s, err := openDrops(name, most)
	if err != nil {
		t.Fatal(err)
	}
	return s, name
}

func aDrop() (a address, piece []byte) {
	rand.Read(a[:])
	piece = make([]byte, dropLen)
	rand.Read(piece)
	return
}

func TestDrops(t *testing.T) {
	s, name := testStore(t, 3)
	a, p := aDrop()
	if s.get(a, false) != nil {
		t.Fatal("something where nothing was put")
	}
	if s.put(a, p) != http.StatusOK || !bytes.Equal(s.get(a, false), p) {
		t.Fatal("not what was put there")
	}
	if s.put(a, make([]byte, dropLen)) != http.StatusOK || !bytes.Equal(s.get(a, false), p) {
		t.Fatal("a second one at the same address changed it")
	}
	b, q := aDrop()
	s.put(b, q)
	if !bytes.Equal(s.get(b, true), q) || !bytes.Equal(s.get(b, true), q) {
		t.Fatal("not here for those whose answer got lost")
	}
	s.sweep(time.Now())
	if s.get(b, false) == nil {
		t.Fatal("gone at once")
	}
	if s.get(b, true); len(s.going) != 1 {
		t.Fatal("counted twice")
	}
	s.sweep(time.Now().Add(dropGrace + time.Second))
	if s.get(b, false) != nil || !bytes.Equal(s.get(a, false), p) {
		t.Fatal("the wrong one went, or none")
	}
	all, _ := os.ReadFile(name)
	if bytes.Contains(all, q[:64]) || bytes.Contains(all, b[:]) || !bytes.Contains(all, p[:64]) {
		t.Fatal("what went is still in the file")
	}
	// Its place is used again, and when all are taken there is no room.
	c, r := aDrop()
	d, _ := aDrop()
	e, _ := aDrop()
	if s.put(c, r) != 200 || len(s.at) != 2 || s.put(d, r) != 200 || s.put(e, r) != http.StatusInsufficientStorage {
		t.Fatal("places")
	}
	// The same after a restart. What was taken a moment ago is still there:
	// the answer may have got lost when we stopped.
	s.get(d, true)
	s.f.Close()
	s, err := openDrops(name, 3)
	if err != nil || !bytes.Equal(s.get(a, false), p) || !bytes.Equal(s.get(c, false), r) || !bytes.Equal(s.get(d, false), r) {
		t.Fatal("after a restart")
	}
	s.sweep(time.Now().Add(dropGrace + time.Second))
	if s.get(d, false) != nil || !bytes.Equal(s.get(c, false), r) {
		t.Fatal("what was taken before a restart stays for ever, or something else went")
	}
}

func TestDropsGoWhenEveryoneHasThem(t *testing.T) {
	s, name := testStore(t, 3)
	was := drops
	drops = s
	defer func() { drops = was }()
	a, p := aDrop()
	b, q := aDrop()
	s.put(a, p)
	s.put(b, q)
	s.get(a, true)
	del := func(what string) (int, string) {
		w := httptest.NewRecorder()
		handleDrop(w, httptest.NewRequest("DELETE", "/drop?a="+what, nil))
		return w.Code, w.Body.String()
	}
	never, _ := aDrop()
	for _, x := range []address{a, a, never} { // twice, and one that was not here: the same answer
		if code, said := del(hex.EncodeToString(x[:])); code != 200 || said != "1" {
			t.Fatal(code, said)
		}
	}
	for _, bad := range []string{"", "zz", hex.EncodeToString(a[:8]), hex.EncodeToString(a[:]) + "00"} {
		if code, _ := del(bad); code != http.StatusBadRequest {
			t.Fatal("took", bad, code)
		}
	}
	if s.get(a, false) != nil || !bytes.Equal(s.get(b, false), q) {
		t.Fatal("the wrong one went, or none")
	}
	if all, _ := os.ReadFile(name); bytes.Contains(all, p[:64]) || bytes.Contains(all, a[:]) || !bytes.Contains(all, q[:64]) {
		t.Fatal("what went is still in the file")
	}
	// The one who put it there got no answer and sends it again: it does not come back.
	if s.put(a, p) != 200 || s.get(a, false) != nil || len(s.place) != 1 {
		t.Fatal("it came back")
	}
	// Deleted before it was written: that does not keep it out.
	if s.put(never, p) != 200 || !bytes.Equal(s.get(never, false), p) {
		t.Fatal("kept out")
	}
	s.remove(never)
	// Its place is used again, and what is there now does not go in its stead.
	c, r := aDrop()
	s.put(c, r)
	s.sweep(time.Now().Add(dropGrace + time.Second))
	if !bytes.Equal(s.get(c, false), r) || len(s.at) != 2 {
		t.Fatal("the next one in that place went too")
	}
	if s.sweep(time.Now().Add(dropGone + time.Minute)); len(s.gone) != 0 {
		t.Fatal("remembered for ever", len(s.gone))
	}
}

func TestOddRequests(t *testing.T) {
	s, _ := testStore(t, 3)
	was := drops
	drops = s
	defer func() { drops = was }()
	mux := mixMux
	mixMux = http.NewServeMux()
	defer func() { mixMux = mux }()
	mixMux.HandleFunc("/drop", handleDrop)
	mixMux.HandleFunc("/falls", func(http.ResponseWriter, *http.Request) { panic("test") })
	for _, m := range []string{"GET", "DELETE"} {
		for _, n := range []int{0, 1, 31, 33, 34, 5000} {
			if code, _ := serveInside(m, "/drop?a="+strings.Repeat("a", n), nil, nil); code != 400 {
				t.Error(m, n, code)
			}
		}
	}
	// Whatever goes wrong in one request, the others go on.
	if code, _ := serveInside("GET", "/falls", nil, nil); code != 500 {
		t.Error("falls", code)
	}
}

func TestOneCell(t *testing.T) {
	if n := len("PUT /drop\n") + stampLen + dropMarks + dropAddr + dropLen; n > wire.CellRoom-cellHead {
		t.Fatal("a piece takes more than one cell", n)
	}
	if dropLen > replyData {
		t.Fatal("a piece takes more than one answer")
	}
}

func TestDropsGoWithTime(t *testing.T) {
	s, _ := testStore(t, 100)
	day := 24 * time.Hour
	got, p := aDrop()
	not, _ := aDrop()
	s.put(got, p)
	s.put(not, p)
	s.get(got, false)
	s.sweep(time.Now().Add(6 * day))
	if len(s.place) != 2 {
		t.Fatal("too early")
	}
	s.sweep(time.Now().Add(9 * day))
	if _, ok := s.place[got]; ok || len(s.place) != 1 {
		t.Fatal("a fetched one goes after a week")
	}
	s.sweep(time.Now().Add(32 * day))
	if len(s.place) != 0 {
		t.Fatal("the others after a month")
	}
	// Fuller: sooner.
	for i := 0; i < 95; i++ {
		a, _ := aDrop()
		s.put(a, p)
	}
	s.sweep(time.Now().Add(4 * day))
	if len(s.place) != 0 {
		t.Fatal("full, and nothing goes")
	}
}

// what a phone does
func makeStamps(t *testing.T, n int) (numbers [][]byte, secrets []*ecdh.PrivateKey, points []byte) {
	for i := 0; i < n; i++ {
		num := make([]byte, 16)
		rand.Read(num)
		k, _ := ecdh.P256().GenerateKey(rand.Reader)
		x, err := timesKey(k, stampPoint(num))
		if err != nil {
			t.Fatal(err)
		}
		numbers, secrets, points = append(numbers, num), append(secrets, k), append(points, x...)
	}
	return
}

func TestStamps(t *testing.T) {
	if err := loadRelayKeys(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	dropsDir = t.TempDir()
	defer func() { dropsDir, relayKeys.weeks, relayKeys.sign = "", nil, nil }()
	d := stampDay{relayKeys.weeks[0].ID, uint16(today())}
	k := stampKey(d)
	order, _ := new(big.Int).SetString("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
	numbers, secrets, points := makeStamps(t, 4)
	var stamps [][]byte
	for i := range numbers {
		y, _ := timesKey(k, points[32*i:32*i+32])
		inv := new(big.Int).ModInverse(new(big.Int).SetBytes(secrets[i].Bytes()), order)
		r, _ := ecdh.P256().NewPrivateKey(inv.FillBytes(make([]byte, 32)))
		x, _ := timesKey(r, y)
		if plain, _ := timesKey(k, stampPoint(numbers[i])); !bytes.Equal(x, plain) {
			t.Fatal("the secret does not go away")
		}
		b := make([]byte, 6)
		binary.BigEndian.PutUint32(b, d.week)
		binary.BigEndian.PutUint16(b[4:], d.day)
		stamps = append(stamps, append(append(b, numbers[i]...), stampProof(numbers[i], x)...))
	}
	if !spendStamp(stamps[0]) || spendStamp(stamps[0]) || !spendStamp(stamps[1]) {
		t.Fatal("each is good once")
	}
	for i := range stamps[2] {
		bad := append([]byte(nil), stamps[2]...)
		bad[i] ^= 1
		if spendStamp(bad) {
			t.Fatal("a changed stamp was taken, byte", i)
		}
	}
	// A receipt for someone who is away: kept, for one stamp.
	clearBoard()
	defer clearBoard()
	keep := func(b []byte) int {
		w := httptest.NewRecorder()
		handleBoard(w, httptest.NewRequest(http.MethodPost, "/board?k=1", bytes.NewReader(b)))
		return w.Code
	}
	two := append(append([]byte(nil), stamps[3]...), bytes.Repeat([]byte{7}, 2*markLen)...)
	if keep(two[:len(two)-1]) != 400 || keep(two[:stampLen]) != 400 || keep(two) != 200 || keep(two) != 403 {
		t.Fatal("receipts that are kept")
	}
	if _, _, k, _, _ := turnBoard(time.Now()); len(k) != 2*markLen {
		t.Fatal("not kept", len(k))
	}
	// Used ones are remembered over a restart.
	saveStamps()
	stampKeys.spent, stampKeys.keys = map[stampDay]*spentStamps{}, map[stampDay]*ecdh.PrivateKey{}
	if spendStamp(stamps[0]) || !spendStamp(stamps[2]) {
		t.Fatal("after a restart")
	}
	old := filepath.Join(dropsDir, "stamps-3-00000001-0")
	os.WriteFile(old, []byte("x"), 0o600)
	saveStamps()
	if _, err := os.Stat(old); err == nil {
		t.Fatal("old ones are not forgotten")
	}
	if files, _ := os.ReadDir(dropsDir); len(files) == 0 {
		t.Fatal("nothing saved")
	}
}

func BenchmarkSpendStamp(b *testing.B) {
	k, _ := ecdh.P256().GenerateKey(rand.Reader)
	n := make([]byte, 16)
	for i := 0; i < b.N; i++ {
		binary.BigEndian.PutUint64(n, uint64(i))
		timesKey(k, stampPoint(n))
	}
}
