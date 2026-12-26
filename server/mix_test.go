package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/blindsign/blindrsa"

	"offline/wire"
)

func testKeys(t *testing.T) *weekKeys {
	t.Helper()
	relayKeys.weeks = nil
	if err := loadRelayKeys(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	return relayKeys.weeks[0]
}

func inside(kind, part, parts byte, at time.Time, id [16]byte, data []byte) []byte {
	b := []byte{kind, part, parts}
	b = binary.BigEndian.AppendUint32(b, uint32(at.Unix()))
	b = append(b, id[:]...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}

func ask(t *testing.T, k *weekKeys, class byte, plain []byte) (status, pieces int, data []byte, again func() byte) {
	t.Helper()
	cell, ans, err := wire.SealCell(k.Public(), plain)
	if err != nil {
		t.Fatal(err)
	}
	st, reply := answerCell(class, cell)
	if st != wire.StatusOK || !wire.IsReply(len(reply)) {
		t.Fatal(st, len(reply))
	}
	p, err := ans.Open(reply)
	if err != nil {
		t.Fatal(err)
	}
	n := int(binary.BigEndian.Uint16(p[3:]))
	return int(binary.BigEndian.Uint16(p)), int(p[2]), p[replyHead : replyHead+n], func() byte {
		_, r := answerCell(class, cell)
		q, _ := ans.Open(r)
		return byte(binary.BigEndian.Uint16(q))
	}
}

func TestCells(t *testing.T) {
	k := testKeys(t)
	old := mixMux
	defer func() { mixMux = old }()
	mixMux = http.NewServeMux()
	hits := 0
	mixMux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		hits++
		if !viaMix(r) || r.RemoteAddr != "" {
			t.Error("a cell has an address")
		}
		w.WriteHeader(201)
		io.Copy(w, r.Body)
	})
	mixMux.HandleFunc("/register", func(w http.ResponseWriter, r *http.Request) {})
	now := time.Now()
	id := func() (b [16]byte) { rand.Read(b[:]); return }

	st, n, data, again := ask(t, k, 0, inside(cellRequest, 0, 1, now, id(), []byte("POST /echo\nhi")))
	if st != 201 || n != 1 || string(data) != "hi" {
		t.Fatal(st, n, string(data))
	}
	if again() != 0 || hits != 1 {
		t.Fatal("a copied cell ran again")
	}
	if st, _, _, _ := ask(t, k, 0, nil); st != 200 || hits != 1 {
		t.Fatal("pretend cell", st)
	}
	if st, _, data, _ := ask(t, k, 0, inside(cellRequest, 0, 1, now.Add(-time.Hour), id(), []byte("POST /echo\nhi"))); st != statusClock || len(data) != 10 || hits != 1 {
		t.Fatal("an old cell", st)
	}
	if st, _, _, _ := ask(t, k, 0, inside(cellRequest, 0, 1, now, id(), []byte("POST /register\n{}"))); st != 400 {
		t.Fatal("a new id that is not marked as one", st)
	}
	if st, _, _, _ := ask(t, k, wire.ClassRegister, inside(cellRequest, 0, 1, now, id(), []byte("POST /register\n{}"))); st != 200 {
		t.Fatal(st)
	}
	// A long message in parts, out of order, and its long answer.
	long := bytes.Repeat([]byte("0123456789"), 2000)
	msg := append([]byte("POST /echo\n"), long...)
	room := wire.CellRoom - cellHead
	var cut [][]byte
	for b := msg; len(b) > 0; b = b[min(room, len(b)):] {
		cut = append(cut, b[:min(room, len(b))])
	}
	mid := id()
	var got []byte
	for _, i := range []int{2, 0, 1} {
		st, n, data, _ := ask(t, k, 0, inside(cellRequest, byte(i), byte(len(cut)), now, mid, cut[i]))
		if i != 1 {
			if st != statusPart {
				t.Fatal(st)
			}
			continue
		}
		if st != 201 || n != (len(long)+replyData-1)/replyData {
			t.Fatal(st, n)
		}
		got = append(got, data...)
		for j := 1; j < n; j++ {
			_, _, more, _ := ask(t, k, 0, inside(cellMore, byte(j), 0, now, mid, nil))
			got = append(got, more...)
		}
	}
	if !bytes.Equal(got, long) {
		t.Fatal("long answer", len(got))
	}
	if halves.bytes != len(long) || len(halves.in) != 0 {
		t.Fatal("accounting", halves.bytes, len(halves.in))
	}
}

func TestWeeklyKeys(t *testing.T) {
	first := testKeys(t)
	at := first.From
	if err := turnWeek(at.Add(weekLen - time.Minute)); err != nil || len(relayKeys.weeks) != 1 {
		t.Fatal("too early", err)
	}
	if err := turnWeek(at.Add(weekLen + time.Minute)); err != nil || len(relayKeys.weeks) != 2 || weekByID(first.ID) == nil {
		t.Fatal("new keys, the old ones still work", err)
	}
	if err := turnWeek(at.Add(weekLen + weekOver + time.Hour)); err != nil || len(relayKeys.weeks) != 1 || weekByID(first.ID) != nil {
		t.Fatal("the old ones are gone", err)
	}
	dir := relayKeys.dir
	id := relayKeys.weeks[0].ID
	relayKeys.weeks = nil
	if err := loadRelayKeys(dir); err != nil || weekByID(id) == nil {
		t.Fatal("after a restart", err)
	}
	if strings.Contains(string(currentKeyList()), "PRIVATE") {
		t.Fatal()
	}
}

func TestTickets(t *testing.T) {
	k := testKeys(t)
	number := make([]byte, 32)
	rand.Read(number)
	c, err := blindrsa.NewClient(blindrsa.SHA384PSSDeterministic, &k.Ticket.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	blinded, state, err := c.Blind(rand.Reader, number)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := blindrsa.NewSigner(k.Ticket).BlindSign(blinded)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := c.Finalize(state, signed)
	if err != nil || !checkTicket(&k.Ticket.PublicKey, number, sig) {
		t.Fatal("ticket refused", err)
	}
	number[0] ^= 1
	if checkTicket(&k.Ticket.PublicKey, number, sig) {
		t.Fatal("a made-up number accepted")
	}
	h := sha512.Sum384(number)
	if s, _ := rsa.SignPKCS1v15(nil, k.Ticket, 0, h[:]); checkTicket(&k.Ticket.PublicKey, number, s) {
		t.Fatal("another kind of signature accepted")
	}
}

func TestTicketAskedAgain(t *testing.T) {
	a, b := sha256.Sum256([]byte("a")), sha256.Sum256([]byte("b"))
	ticketUsedFor(a, []byte("one"), true)
	if !ticketUsedFor(a, []byte("one"), false) {
		t.Fatal("the same once more is refused")
	}
	if ticketUsedFor(a, []byte("two"), false) || ticketUsedFor(b, []byte("one"), false) {
		t.Fatal("a ticket is good for something else too")
	}
	for i := 0; i < 2; i++ { // it is forgotten soon
		ticketFor.since = time.Now().Add(-2 * askAgain)
		ticketUsedFor(b, []byte("x"), false)
	}
	if ticketUsedFor(a, []byte("one"), false) {
		t.Fatal("it is remembered for ever")
	}
}
