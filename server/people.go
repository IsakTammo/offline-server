package main

// FINDING SOMEONE. Whoever writes to somebody new has to have their key first.
// If they asked for it by id, this server would see that right after it a first
// message leaves, and for whom. So nobody asks for one person. They ask for a
// whole CROWD, some hundred people whose ids happen to begin alike (by a hash),
// and find the one they want in it by themselves.
//
//	GET /people?p=<how the hash begins, 4 hex digits>&n=<how many bits of it count>
//
// The bits that don't count have to be 0: nobody says more than that, not even
// by mistake.
//
// The answer is the same for everyone: a line of JSON, then one record for each
// person, all of one size:
//
//	tag(8) nonce(12) locked(…)
//
// tag is the hash of the id. The rest is locked with a key made from the id: who
// does not know the id already learns nothing from the record. In it stand the
// identity key, the signed prekeys, the proof out of the key log (keylog.go) and
// what their gate knows them by when a stranger wakes them (gates.go), signed.
//
// How many bits count stands in the signed key list, the same for everyone. As
// long as there are few people it is none: then the answer is everybody.
//
// What is left: this server learns that somebody looks for one of a hundred or
// more, and it could make the crowd smaller by filling it with people who do not
// exist. The app has a limit for how far that goes (src/services/lookup.js).

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"log"
	"math/bits"
	mrand "math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"offline/keytree"
)

const (
	crowdLeast  = 128 // people in one answer, once there are that many
	crowdBits   = 16  // at the most
	crowdMost   = 6 << 20
	crowdKept   = 64 << 20 // bytes of answers kept ready
	crowdLasts  = 10 * time.Minute
	crowdSoon   = 5 * time.Second // if there is someone in it whose key is not proven yet
	crowdNew    = 10 * time.Second
	crowdKemLen = 1184
	crowdLabel  = "offline-people-v1"
)

type crowd struct {
	mu    sync.Mutex
	turn  uint64
	day   int64
	until time.Time
	bytes []byte
}

var people = struct {
	sync.Mutex
	on    bool
	ids   [1 << crowdBits][]string
	turns [1 << crowdBits]uint32 // goes up with every change
	n     int
	born  map[string]time.Time // just now: the witness may not have seen them yet
	made  map[uint32]*crowd
	size  int
}{made: map[uint32]*crowd{}, born: map[string]time.Time{}}

func personTag(id string) []byte {
	h := sha256.Sum256([]byte("offline-people-tag|" + id))
	return h[:8]
}
func personPlace(id string) int { return int(binary.BigEndian.Uint16(personTag(id))) }

func personLock(id string) cipher.AEAD {
	k := sha256.Sum256([]byte("offline-people-key|" + id))
	b, _ := aes.NewCipher(k[:])
	a, _ := cipher.NewGCM(b)
	return a
}

func initPeople(ctx context.Context) {
	rows, err := db.Query(ctx, `SELECT id FROM users`)
	if err != nil {
		log.Fatalf("the people can't be read: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			log.Fatalf("the people can't be read: %v", err)
		}
		personNew(id)
	}
	people.Lock()
	people.on = true
	people.Unlock()
	if err := turnWeek(time.Now()); err != nil { // the key list says how many there are
		log.Printf("key list: %v", err)
	}
}

func personNew(id string) {
	people.Lock()
	defer people.Unlock()
	i := personPlace(id)
	if slices.Contains(people.ids[i], id) {
		return
	}
	people.ids[i] = append(people.ids[i], id)
	people.turns[i]++
	people.n++
	if people.on {
		people.born[id] = time.Now()
		for x, t := range people.born {
			if time.Since(t) > crowdNew {
				delete(people.born, x)
			}
		}
	}
}

func anyJustBorn(all []*personRecord) bool {
	people.Lock()
	defer people.Unlock()
	return slices.ContainsFunc(all, func(p *personRecord) bool { t, ok := people.born[p.id]; return ok && time.Since(t) < crowdNew })
}

func personGone(id string) {
	people.Lock()
	defer people.Unlock()
	i := personPlace(id)
	if k := slices.Index(people.ids[i], id); k >= 0 {
		people.ids[i] = slices.Delete(people.ids[i], k, k+1)
		people.n--
	}
	people.turns[i]++
}

// personChanged: new prekeys, or another gate.
func personChanged(id string) {
	people.Lock()
	people.turns[personPlace(id)]++
	people.Unlock()
}

// crowdSize is how many bits count now.
func crowdSize() int {
	people.Lock()
	defer people.Unlock()
	return min(crowdBits, max(0, bits.Len(uint(people.n/crowdLeast))-1))
}

type personRecord struct {
	Key  []byte `json:"k"`
	Spk  []byte `json:"s,omitempty"`
	SpkN int64  `json:"sn,omitempty"`
	KemN int64  `json:"kn,omitempty"`
	Ts   int64  `json:"t,omitempty"`
	Sig  []byte `json:"q,omitempty"`
	Gate int    `json:"g,omitempty"`
	Wid  []byte `json:"w,omitempty"`
	WayT int64  `json:"wt,omitempty"`
	Way  []byte `json:"wq,omitempty"` // their signature on where they are
	// Their entry in the key log and which of the heads proves it. -1: none yet.
	Index uint64 `json:"i"`
	Head  int    `json:"h"`
	id    string
	kem   []byte
	path  []keytree.Hash
}

func readPeople(ctx context.Context, ids []string) ([]*personRecord, error) {
	rows, err := db.Query(ctx, `SELECT u.id, u.identity_key, u.spk, coalesce(u.spk_id, 0), u.kem2, coalesce(u.kem_id, 0), coalesce(u.keys_ts, 0), u.keys_sig, coalesce(w.gate, 0), w.wid, coalesce(w.ts, 0), w.way
		FROM users u LEFT JOIN wakeboxes w ON w.user_id = u.id WHERE u.id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []*personRecord
	for rows.Next() {
		p := &personRecord{Head: -1}
		if err := rows.Scan(&p.id, &p.Key, &p.Spk, &p.SpkN, &p.kem, &p.KemN, &p.Ts, &p.Sig, &p.Gate, &p.Wid, &p.WayT, &p.Way); err != nil {
			return nil, err
		}
		if len(p.kem) != crowdKemLen || len(p.Spk) != 32 {
			p.Spk, p.Sig, p.kem, p.SpkN, p.KemN, p.Ts = nil, nil, nil, 0, 0, 0
		}
		all = append(all, p)
	}
	return all, rows.Err()
}

// provePeople adds the proofs: against the head of the day, and for whoever is
// newer than that against the newest one a witness has signed. until: when it
// has to be done again.
//
// The witness needs a moment for somebody who has just signed up. Then everyone
// who asks for this crowd waits, so that nobody has to ask twice: that would say
// whom they look for.
func provePeople(all []*personRecord) (heads []headJSON, grow []string, until time.Time) {
	wait := anyJustBorn(all)
	until = time.Now().Add(crowdLasts)
	defer func() {
		if slices.ContainsFunc(all, func(p *personRecord) bool { return p.Head < 0 }) {
			until = time.Now().Add(crowdSoon)
		}
	}()
	keyLog.Lock()
	defer keyLog.Unlock()
	grow = []string{}
	last, some := uint64(0), false
	for _, p := range all {
		i, ok := keyLog.where[keytree.Who(p.id)]
		if !ok {
			continue
		}
		p.Index, p.Head = i, 0
		last, some = max(last, i), true
	}
	first := ofToday()
	newest := first
	if some && (first == nil || first.Size <= last) {
		end := time.Now()
		if wait || first == nil {
			end = end.Add(6 * time.Second)
		}
		for newest = witnessed(last); newest == nil && time.Now().Before(end); newest = witnessed(last) {
			news := keyLog.news
			keyLog.Unlock()
			select {
			case <-news:
			case <-time.After(time.Until(end)):
			}
			keyLog.Lock()
		}
	}
	if first == nil {
		if first = newest; first == nil {
			return nil, grow, until
		}
	}
	heads = append(heads, first.json())
	if newest != nil && newest != first {
		heads = append(heads, newest.json())
		grow = append(grow, keytree.Encode(keyLog.tree.Consistency(first.Size, newest.Size))...)
	}
	for _, p := range all {
		switch {
		case p.Head < 0:
		case p.Index < first.Size:
			p.path = keyLog.tree.Inclusion(p.Index, first.Size)
		case newest != nil && p.Index < newest.Size:
			p.Head, p.path = 1, keyLog.tree.Inclusion(p.Index, newest.Size)
		default:
			p.Head = -1
		}
	}
	return heads, grow, until
}

func makeCrowd(ctx context.Context, ids []string) ([]byte, time.Time, error) {
	all, err := readPeople(ctx, ids)
	if err != nil {
		return nil, time.Time{}, err
	}
	heads, grow, until := provePeople(all)
	// length(2) JSON, how many hashes(1) and the hashes, the ML-KEM key
	plains, room := make([][]byte, len(all)), 0
	for i, p := range all {
		j, err := json.Marshal(p)
		if err != nil {
			return nil, until, err
		}
		b := append(binary.BigEndian.AppendUint16(nil, uint16(len(j))), j...)
		b = append(b, byte(len(p.path)))
		for _, h := range p.path {
			b = append(b, h[:]...)
		}
		if p.kem == nil {
			p.kem = make([]byte, crowdKemLen)
		}
		plains[i] = append(b, p.kem...)
		room = max(room, len(plains[i]))
	}
	room = (room + 63) / 64 * 64
	size := 8 + 12 + room + 16
	if heads == nil {
		heads = []headJSON{}
	}
	out, err := json.Marshal(map[string]any{"size": size, "n": len(all), "heads": heads, "grow": grow})
	if err != nil {
		return nil, until, err
	}
	out = append(out, '\n')
	order := mrand.Perm(len(all))
	for _, i := range order {
		id := all[i].id
		nonce := make([]byte, 12)
		rand.Read(nonce)
		out = append(append(out, personTag(id)...), nonce...)
		out = personLock(id).Seal(out, nonce, append(plains[i], make([]byte, room-len(plains[i]))...), []byte(crowdLabel))
	}
	return out, until, nil
}

func handlePeople(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p, err := hex.DecodeString(q.Get("p"))
	n, err2 := strconv.Atoi(q.Get("n"))
	if r.Method != http.MethodGet || !viaMix(r) || err != nil || err2 != nil || len(p) != 2 || n < 0 || n > crowdBits || binary.BigEndian.Uint16(p)<<n != 0 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// Nor may anybody ask for less than a crowd. 409: with one bit less, then.
	if n > crowdSize() {
		http.Error(w, "too few people", http.StatusConflict)
		return
	}
	many := 1 << (crowdBits - n)
	from := int(binary.BigEndian.Uint16(p))
	today := time.Now().Unix() / 86400

	people.Lock()
	if !people.on {
		people.Unlock()
		http.Error(w, "not yet", http.StatusServiceUnavailable)
		return
	}
	var turn uint64
	var ids []string
	for i := from; i < from+many; i++ {
		turn += uint64(people.turns[i])
		ids = append(ids, people.ids[i]...)
	}
	name := uint32(n)<<24 | uint32(from)
	c := people.made[name]
	if c == nil {
		c = &crowd{}
		people.made[name] = c
	}
	people.Unlock()

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.bytes == nil || c.turn < turn || c.day != today || time.Now().After(c.until) {
		b, until, err := makeCrowd(r.Context(), ids)
		if err != nil {
			http.Error(w, "db error", http.StatusInternalServerError)
			return
		}
		if len(b) > crowdMost {
			http.Error(w, "too many people", http.StatusConflict)
			return
		}
		people.Lock()
		if people.made[name] == c {
			people.size += len(b) - len(c.bytes)
			for k, x := range people.made {
				if people.size <= crowdKept {
					break
				}
				if x != c && x.mu.TryLock() {
					people.size -= len(x.bytes)
					x.bytes = nil
					delete(people.made, k)
					x.mu.Unlock()
				}
			}
		}
		people.Unlock()
		c.bytes, c.turn, c.until, c.day = b, turn, until, today
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Write(c.bytes)
}
