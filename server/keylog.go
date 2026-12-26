package main

// The public key log (see keytree/): which id has which identity key, in a
// form that can be checked and not be changed afterwards.
//
//	GET  /log/gates                 the signed list of gates (gatelist.go)
//	GET  /log/head?time=T           newest signed head (waits for one after T)
//	GET  /log/entries?from=A&to=B   the entries themselves, for witnesses
//	GET  /log/proof?id=X&since=N    that X is in the log, and that the log
//	                                still holds everything it held at N
//	GET  /log/grow?from=A&to=B      only the second
//	GET  /log/day?since=N           the head of the day: the same one for everybody
//	POST /log/cosign                a witness signs a head
//
// A phone believes a head only when a witness has signed it as well.

import (
	"context"
	crand "crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"offline/keytree"
)

const (
	headEvery  = 30 * time.Minute
	headsKept  = 64
	entriesMax = 5000
)

type signedHead struct {
	keytree.Head
	text string
	sig  []byte
	co   map[string][]byte // witness -> signature
}

var keyLog = struct {
	sync.Mutex
	tree  keytree.Tree
	where map[keytree.Hash]uint64
	heads []*signedHead // oldest first
	news  chan struct{} // closed when there is a new head or signature
	day   *signedHead   // the first of today that a witness has signed
	on    bool
}{where: map[keytree.Hash]uint64{}, news: make(chan struct{})}

var limLog = newLimiter(20, 200) // requests per IP

func filler() keytree.Entry {
	var e keytree.Entry
	crand.Read(e[:])
	return e
}

// initKeyLog reads the log, and enters every id that is not in it yet.
func initKeyLog(ctx context.Context) {
	if !mixOn() {
		return
	}
	if err := restoreKeyLog(ctx, filepath.Join(relayKeys.dir, "restore-log")); err != nil {
		log.Fatalf("the key log can't be restored: %v", err)
	}
	if err := loadKeyLog(ctx); err != nil {
		log.Fatalf("the key log can't be used: %v", err)
	}
	go func() {
		// The first one soon. The witnesses sign no head that is older than the last
		// they have signed, and ours has the time of the start: until they sign one,
		// whoever signed up right before that can't be looked up.
		for pause := 5 * time.Second; ; pause = time.Duration(float64(headEvery) * (0.5 + rand.Float64())) {
			time.Sleep(pause)
			// Entries nobody is behind, at any time of the day.
			if err := addEntries(ctx, nil, fillers(1+rand.IntN(3))); err != nil {
				log.Printf("key log: %v", err)
			}
		}
	}()
}

// restoreKeyLog is for the day the database comes back from a backup. The
// witness has seen a longer log than the backup holds and signs no shorter
// one, so its copy takes the place of ours. Ids that are missing in it are
// entered by loadKeyLog as always. Runs only if the file is there; it holds
// the witness's address.
func restoreKeyLog(ctx context.Context, file string) error {
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	from := strings.TrimSpace(string(b))
	web := &http.Client{Timeout: time.Minute}
	var all [][]any
	for {
		res, err := web.Get(from + "/witness/entries?from=" + strconv.Itoa(len(all)))
		if err != nil {
			return err
		}
		var page struct{ Entries []byte }
		err = json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&page)
		res.Body.Close()
		if err != nil || res.StatusCode != http.StatusOK || len(page.Entries)%keytree.EntryLen != 0 {
			return fmt.Errorf("the witness gives no entries: %s %v", res.Status, err)
		}
		if len(page.Entries) == 0 {
			break
		}
		for e := range slices.Chunk(page.Entries, keytree.EntryLen) {
			all = append(all, []any{int64(len(all)), e[:32], e[32:]})
		}
	}
	if len(all) == 0 {
		return errors.New("the witness's copy is empty")
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM keylog`); err != nil {
		return err
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"keylog"}, []string{"idx", "who", "key"}, pgx.CopyFromRows(all)); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	log.Printf("the key log is restored from the witness: %d entries", len(all))
	return os.Remove(file)
}

func fillers(n int) []keytree.Entry {
	out := make([]keytree.Entry, n)
	for i := range out {
		out[i] = filler()
	}
	return out
}

func loadKeyLog(ctx context.Context) error {
	keyLog.Lock()
	rows, err := db.Query(ctx, `SELECT idx, who, key FROM keylog ORDER BY idx`)
	if err != nil {
		keyLog.Unlock()
		return err
	}
	for rows.Next() {
		var i int64
		var who, key []byte
		if err = rows.Scan(&i, &who, &key); err != nil {
			break
		}
		if uint64(i) != keyLog.tree.Size() || len(who) != 32 || len(key) != 32 {
			err = errors.New("an entry is missing or damaged")
			break
		}
		remember(keytree.Entry(append(append([]byte{}, who...), key...)))
	}
	rows.Close()
	if err == nil {
		err = rows.Err()
	}
	first := keyLog.tree.Size() == 0
	keyLog.on = err == nil
	if err == nil {
		loadDay()
	}
	keyLog.Unlock()
	if err != nil {
		return err
	}
	users, err := db.Query(ctx, `SELECT id, identity_key FROM users`)
	if err != nil {
		return err
	}
	var add []keytree.Entry
	for users.Next() {
		var id string
		var key []byte
		if err := users.Scan(&id, &key); err != nil {
			users.Close()
			return err
		}
		if _, ok := keyLog.where[keytree.Who(id)]; !ok {
			add = append(add, keytree.NewEntry(id, key))
		}
	}
	users.Close()
	if first {
		add = append(add, fillers(1000+rand.IntN(4000))...)
	}
	rand.Shuffle(len(add), func(i, j int) { add[i], add[j] = add[j], add[i] })
	return addEntries(ctx, nil, add)
}

func remember(e keytree.Entry) {
	keyLog.where[keytree.Hash(e[:32])] = keyLog.tree.Size()
	keyLog.tree.Append(e.Leaf())
}

// addEntries writes entries and signs a new head. before, if any, runs in the
// same transaction: an id and its entry come to be together or not at all.
func addEntries(ctx context.Context, before func(pgx.Tx) error, es []keytree.Entry) error {
	keyLog.Lock()
	defer keyLog.Unlock()
	if !keyLog.on {
		return errors.New("the key log is not ready")
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if before != nil {
		if err := before(tx); err != nil {
			return err
		}
	}
	n := int64(keyLog.tree.Size())
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"keylog"}, []string{"idx", "who", "key"}, pgx.CopyFromSlice(len(es), func(i int) ([]any, error) {
		return []any{n + int64(i), es[i][:32], es[i][32:]}, nil
	})); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	for _, e := range es {
		remember(e)
	}
	signNewHead()
	return nil
}

func signNewHead() {
	n := keyLog.tree.Size()
	h := &signedHead{Head: keytree.Head{Size: n, Root: keyLog.tree.Root(n), Time: time.Now().Unix()}, co: map[string][]byte{}}
	if l := len(keyLog.heads); l > 0 && keyLog.heads[l-1].Time >= h.Time {
		h.Time = keyLog.heads[l-1].Time + 1
	}
	h.text = h.Text()
	h.sig = keytree.SignHead(relayKeys.sign, h.text)
	keyLog.heads = append(keyLog.heads, h)
	if len(keyLog.heads) > headsKept {
		keyLog.heads = keyLog.heads[1:]
	}
	tellLog()
}

func tellLog() {
	close(keyLog.news)
	keyLog.news = make(chan struct{})
}

// logNewUser stores a new id together with its entry.
func logNewUser(ctx context.Context, id string, key []byte, insert func(pgx.Tx) error) error {
	es := append(fillers(rand.IntN(4)), keytree.NewEntry(id, key))
	rand.Shuffle(len(es), func(i, j int) { es[i], es[j] = es[j], es[i] })
	return addEntries(ctx, insert, es)
}

func witnessPins() []string { return readPins(os.Getenv("WITNESS_PINS")) }

type headJSON struct {
	Head string            `json:"head"`
	Sig  []byte            `json:"sig"`
	Co   map[string][]byte `json:"co"`
}

func (h *signedHead) json() headJSON { // under the lock
	co := map[string][]byte{}
	for k, v := range h.co {
		co[k] = v
	}
	return headJSON{Head: h.text, Sig: h.sig, Co: co}
}

// enough: have as many witnesses signed it as the phones ask for (the list of
// gates says how many)? With no witnesses set up nobody has to.
func (h *signedHead) enough() bool {
	pins, n := witnessPins(), 0
	for _, p := range pins {
		if h.co[p] != nil {
			n++
		}
	}
	return n >= min(len(pins), witnessesNeeded())
}

func newestHead() *signedHead { return keyLog.heads[len(keyLog.heads)-1] }

// witnessed: the newest head that enough witnesses have signed and that holds entry i (or, with
// no witnesses set up, just the newest).
func witnessed(i uint64) *signedHead {
	for n := len(keyLog.heads) - 1; n >= 0; n-- {
		h := keyLog.heads[n]
		if h.Size <= i {
			return nil
		}
		if h.enough() {
			return h
		}
	}
	return nil
}

// ofToday: the head of the day. A phone says how far it has read the log when it
// asks for something. If each had another number, it could be known again by it.
// So all of them keep to the one head of the day. Under the lock.
func ofToday() *signedHead {
	today := time.Now().Unix() / 86400 * 86400
	// (Another one the same day only when more witnesses are asked for than signed it.)
	if keyLog.day != nil && keyLog.day.Time >= today && keyLog.day.enough() {
		return keyLog.day
	}
	for _, h := range keyLog.heads {
		if h.Time >= today && h.enough() {
			keyLog.day = h
			saveDay()
			return h
		}
	}
	if keyLog.day == nil { // it has only just begun
		for _, h := range keyLog.heads {
			if h.enough() {
				return h
			}
		}
	}
	return keyLog.day
}

func dayFile() string { return filepath.Join(relayKeys.dir, "log-day.json") }

// saveDay and loadDay: after a restart it is still the same.
func saveDay() {
	if relayKeys.dir == "" {
		return
	}
	if b, err := json.Marshal(keyLog.day.json()); err == nil {
		if err := os.WriteFile(dayFile(), b, 0o600); err != nil {
			log.Printf("keylog: %v", err)
		}
	}
}
func loadDay() {
	if relayKeys.dir == "" {
		return
	}
	b, err := os.ReadFile(dayFile())
	if err != nil {
		return
	}
	var j headJSON
	if json.Unmarshal(b, &j) != nil {
		return
	}
	h, err := keytree.ParseHead(j.Head)
	if err != nil || h.Size > keyLog.tree.Size() || h.Root != keyLog.tree.Root(h.Size) || !keytree.VerifyHead(relayPublic(), j.Head, j.Sig) {
		return
	}
	keyLog.day = &signedHead{Head: h, text: j.Head, sig: j.Sig, co: j.Co}
}

func logDay(w http.ResponseWriter, since uint64) {
	keyLog.Lock()
	defer keyLog.Unlock()
	h := ofToday()
	if h == nil {
		http.Error(w, "no witness yet", http.StatusServiceUnavailable)
		return
	}
	out := struct {
		headJSON
		Grow []string `json:"grow"`
	}{headJSON: h.json(), Grow: []string{}}
	if since > 0 && since < h.Size {
		out.Grow = keytree.Encode(keyLog.tree.Consistency(since, h.Size))
	}
	json.NewEncoder(w).Encode(out)
}

func handleLog(w http.ResponseWriter, r *http.Request) {
	setCORS(w)
	if !mixOn() {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if !ipAllows(limLog, r) {
		tooMany(w)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	q := r.URL.Query()
	num := func(name string) uint64 { n, _ := strconv.ParseUint(q.Get(name), 10, 53); return n }
	switch r.URL.Path {
	case "/log/gates":
		handleGateList(w, r)
	case "/log/gates/next":
		handleNextList(w, r)
	case "/log/key":
		json.NewEncoder(w).Encode(map[string]any{"relay": []byte(relayPublic()), "witnesses": witnessPins()})
	case "/log/head":
		after, end := int64(num("time")), time.Now().Add(25*time.Second)
		if viaMix(r) {
			end = time.Now()
		}
		keyLog.Lock()
		for newestHead().Time <= after && time.Now().Before(end) {
			news := keyLog.news
			keyLog.Unlock()
			select {
			case <-news:
			case <-time.After(time.Until(end)):
			case <-r.Context().Done():
				return
			}
			keyLog.Lock()
		}
		out := newestHead().json()
		keyLog.Unlock()
		json.NewEncoder(w).Encode(out)
	case "/log/entries":
		from, to := num("from"), num("to")
		if to > from+entriesMax {
			to = from + entriesMax
		}
		rows, err := db.Query(r.Context(), `SELECT who || key FROM keylog WHERE idx >= $1 AND idx < $2 ORDER BY idx`, int64(from), int64(to))
		if err != nil {
			http.Error(w, "db error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		var all []byte
		for rows.Next() {
			var b []byte
			if rows.Scan(&b) != nil || len(b) != keytree.EntryLen {
				http.Error(w, "db error", http.StatusInternalServerError)
				return
			}
			all = append(all, b...)
		}
		json.NewEncoder(w).Encode(map[string]any{"from": from, "entries": all})
	case "/log/proof":
		logProof(w, q.Get("id"), num("since"))
	case "/log/day":
		logDay(w, num("since"))
	case "/log/grow":
		from, to := num("from"), num("to")
		keyLog.Lock()
		defer keyLog.Unlock()
		if from == 0 || from >= to || to > keyLog.tree.Size() {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"grow": keytree.Encode(keyLog.tree.Consistency(from, to))})
	case "/log/cosign":
		cosignHead(w, r)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

func logProof(w http.ResponseWriter, id string, since uint64) {
	keyLog.Lock()
	defer keyLog.Unlock()
	i, ok := keyLog.where[keytree.Who(id)]
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	// A brand new id: the witness needs a moment.
	end := time.Now().Add(6 * time.Second)
	h := ofToday()
	if h == nil || h.Size <= i {
		h = witnessed(i)
	}
	for h == nil && time.Now().Before(end) {
		news := keyLog.news
		keyLog.Unlock()
		select {
		case <-news:
		case <-time.After(time.Until(end)):
		}
		keyLog.Lock()
		h = witnessed(i)
	}
	if h == nil {
		http.Error(w, "no witness yet", http.StatusServiceUnavailable)
		return
	}
	out := struct {
		headJSON
		Index uint64   `json:"index"`
		Path  []string `json:"path"`
		Grow  []string `json:"grow"`
	}{headJSON: h.json(), Index: i, Path: keytree.Encode(keyLog.tree.Inclusion(i, h.Size)), Grow: []string{}}
	if since > 0 && since < h.Size {
		out.Grow = keytree.Encode(keyLog.tree.Consistency(since, h.Size))
	}
	json.NewEncoder(w).Encode(out)
}

func cosignHead(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Head    string `json:"head"`
		Witness string `json:"witness"`
		Sig     []byte `json:"sig"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	known := false
	for _, p := range witnessPins() {
		known = known || p == req.Witness
	}
	pub, err := base64.StdEncoding.DecodeString(req.Witness)
	if !known || err != nil || !keytree.VerifyCosign(pub, req.Head, req.Sig) {
		http.Error(w, "not a witness of ours", http.StatusForbidden)
		return
	}
	keyLog.Lock()
	defer keyLog.Unlock()
	for _, h := range keyLog.heads {
		if h.text == req.Head {
			h.co[req.Witness] = req.Sig
			if keyLog.day != nil && keyLog.day.text == h.text {
				keyLog.day.co[req.Witness] = req.Sig
				saveDay()
			}
			tellLog()
			w.Write([]byte(`{"ok":true}`))
			return
		}
	}
	http.Error(w, "not a head of ours", http.StatusConflict)
}
