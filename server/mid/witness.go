package main

// The witness. It reads every entry of the key log, keeps its own copy, and
// signs the relay's newest head only if
//
//   - everything it has seen before is still there, unchanged, and
//   - no id stands in the log twice.
//
// If the relay ever shows a second key for somebody, or a different past, the
// witness stops signing, says why at /witness, and no phone believes the log
// any more. The phones check the witness's signature themselves.
//
// The one next to the middle server belongs to the same people as the relay.
// It protects against a break-in on the relay, not against the owner of both.
// Anyone can run another: offline-mid witness, with LOG_URL and LOG_KEY.

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"offline/keytree"
)

type witness struct {
	key  ed25519.PrivateKey
	file string // all entries, one after the other
	url  string
	web  *http.Client

	mu   sync.Mutex
	tree keytree.Tree
	who  map[keytree.Hash]struct{}
	bad  string // why we no longer sign
	head string
	sig  []byte
	last keytree.Head
}

func newWitness(dir string) (*witness, error) {
	w := &witness{file: filepath.Join(dir, "keylog"), url: env("LOG_URL", "https://offlineapp.org"), who: map[keytree.Hash]struct{}{}, web: &http.Client{Timeout: 60 * time.Second}}
	name := filepath.Join(dir, "witness.key")
	seed, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		seed = make([]byte, ed25519.SeedSize)
		rand.Read(seed)
		err = os.WriteFile(name, seed, 0o600)
	}
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("witness.key is damaged")
	}
	w.key = ed25519.NewKeyFromSeed(seed)
	b, err := os.ReadFile(filepath.Join(dir, "stopped"))
	if err == nil {
		w.bad = strings.TrimSpace(string(b))
	}
	f, err := os.Open(w.file)
	if errors.Is(err, os.ErrNotExist) {
		return w, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	for {
		var e keytree.Entry
		if _, err := io.ReadFull(r, e[:]); err != nil {
			break // the end, or an entry that was never written whole
		}
		w.who[keytree.Hash(e[:32])] = struct{}{}
		w.tree.Append(e.Leaf())
	}
	return w, os.Truncate(w.file, int64(w.tree.Size())*keytree.EntryLen)
}

func (w *witness) public() string {
	return base64.StdEncoding.EncodeToString(w.key.Public().(ed25519.PublicKey))
}

// The relay's public key: LOG_KEY, or a file LOG_KEY_FILE.
func logKey() ed25519.PublicKey {
	s := os.Getenv("LOG_KEY")
	if s == "" {
		b, _ := os.ReadFile(os.Getenv("LOG_KEY_FILE"))
		s = string(b)
	}
	k, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	return k
}

func (w *witness) get(path string, into any) error {
	res, err := w.web.Get(w.url + path)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("%s: %s", path, res.Status)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(into)
}

func (w *witness) run() {
	told := ""
	for {
		err := w.round()
		if err == nil {
			told = ""
			continue
		}
		if s := err.Error(); s != told {
			log.Printf("witness: %s", s)
			told = s
		}
		time.Sleep(5 * time.Second)
	}
}

var errStopped = errors.New("stopped signing")

func (w *witness) stop(why string) error {
	w.bad = why
	os.WriteFile(filepath.Join(filepath.Dir(w.file), "stopped"), []byte(why+"\n"), 0o600)
	log.Printf("WITNESS STOPPED: %s", why)
	return errStopped
}

// round waits for a new head, reads what is new, and signs.
func (w *witness) round() error {
	w.mu.Lock()
	bad, last, size := w.bad, w.last, w.tree.Size()
	w.mu.Unlock()
	if bad != "" {
		time.Sleep(time.Minute)
		return errors.New("stopped: " + bad)
	}
	var h struct {
		Head string `json:"head"`
		Sig  []byte `json:"sig"`
	}
	if err := w.get("/log/head?time="+strconv.FormatInt(last.Time, 10), &h); err != nil {
		return err
	}
	head, err := keytree.ParseHead(h.Head)
	if err != nil {
		return err
	}
	if !keytree.VerifyHead(logKey(), h.Head, h.Sig) {
		return errors.New("a head without the relay's signature")
	}
	if head.Time <= last.Time {
		return nil // nothing new within the wait
	}
	var add []keytree.Entry
	for at := size; at < head.Size; {
		var got struct {
			Entries []byte `json:"entries"`
		}
		if err := w.get(fmt.Sprintf("/log/entries?from=%d&to=%d", at, head.Size), &got); err != nil {
			return err
		}
		n := len(got.Entries) / keytree.EntryLen
		if n == 0 {
			return errors.New("the relay does not give out its entries")
		}
		for i := 0; i < n && at < head.Size; i++ {
			add = append(add, keytree.Entry(got.Entries[i*keytree.EntryLen:]))
			at++
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if head.Size < w.tree.Size() {
		return w.stop(fmt.Sprintf("the log has become shorter: it had %d entries, now %d", w.tree.Size(), head.Size))
	}
	// Check first, remember after: a wrong entry never gets into our copy.
	try := w.tree.Clone()
	seen := map[keytree.Hash]struct{}{}
	for _, e := range add {
		who := keytree.Hash(e[:32])
		_, old := w.who[who]
		_, twice := seen[who]
		if old || twice {
			return w.stop(fmt.Sprintf("a second key for an id that has one (entry %d)", try.Size()))
		}
		seen[who] = struct{}{}
		try.Append(e.Leaf())
	}
	if try.Root(head.Size) != head.Root {
		return w.stop(fmt.Sprintf("the log's past has changed (at %d entries)", head.Size))
	}
	if len(add) > 0 {
		f, err := os.OpenFile(w.file, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		var b []byte
		for _, e := range add {
			b = append(b, e[:]...)
		}
		_, err = f.Write(b)
		if err == nil {
			err = f.Sync()
		}
		if e := f.Close(); err == nil {
			err = e
		}
		if err != nil {
			return err
		}
	}
	w.tree = *try
	for who := range seen {
		w.who[who] = struct{}{}
	}
	w.last, w.head, w.sig = head, h.Head, keytree.Cosign(w.key, h.Head)
	body, _ := json.Marshal(map[string]any{"head": w.head, "witness": w.public(), "sig": w.sig})
	res, err := w.web.Post(w.url+"/log/cosign", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode != 200 && res.StatusCode != http.StatusConflict {
		return fmt.Errorf("the relay does not take our signature: %s", res.Status)
	}
	return nil
}

func (w *witness) stopped() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.bad != ""
}

func (w *witness) show(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	defer w.mu.Unlock()
	rw.Header().Set("Content-Type", "application/json")
	rw.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(rw).Encode(map[string]any{"ok": w.bad == "", "why": w.bad, "witness": w.public(), "relay": base64.StdEncoding.EncodeToString(logKey()), "head": w.head, "sig": w.sig})
}

// showEntries: our copy, for anyone who wants to compare (and for the relay's
// owner, should its database ever have to be restored).
func (w *witness) showEntries(rw http.ResponseWriter, r *http.Request) {
	from, err := strconv.ParseInt(r.URL.Query().Get("from"), 10, 48)
	if err != nil || from < 0 {
		from = 0
	}
	f, err := os.Open(w.file)
	if err != nil {
		http.Error(rw, "nothing yet", http.StatusNotFound)
		return
	}
	defer f.Close()
	b := make([]byte, 5000*keytree.EntryLen)
	n, _ := f.ReadAt(b, from*keytree.EntryLen)
	rw.Header().Set("Content-Type", "application/json")
	json.NewEncoder(rw).Encode(map[string]any{"from": from, "entries": b[:n-n%keytree.EntryLen]})
}
