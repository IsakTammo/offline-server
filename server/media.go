package main

import (
	"context"
	"encoding/base64"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ── Photos and videos (/media) ──────────────────────────────────────────────
//
// A big photo or a video is too large for a message. The phone encrypts it
// (AES-256-GCM, a new random key per file) and uploads it here in parts, once,
// also for a whole group. The key and the names of the parts travel inside the
// end-to-end encrypted message: what lies here can't be opened by the server.
//
//	POST   /media          store a part (raw bytes)
//	GET    /media?id=…     fetch a part. &wait=1: it is on its way, answer when it is here
//	DELETE /media?id=…,…   "I have these": the last recipient's removes them
//
// Uploading works like sending: with stamps or a ticket (nothing says who
// uploads or for whom), or in older apps with a recipient's delivery key or signed by the
// uploader. Knowing a part's random name is what gives
// access to it. Nothing is kept for more than 30 days.
//
// The parts are files in MEDIA_DIR; the table media_parts knows their size,
// how many people still have to fetch them and when they came.
const (
	mediaPartMax   = 2*1024*1024 + 64        // 2 MB + nonce and tag
	mediaOwnerCap  = 1024 * 1024 * 1024      // waiting for one id
	mediaSignedCap = 256 * 1024 * 1024       // uploaded by one signed-in id
	mediaTicketCap = 20 * 1024 * 1024 * 1024 // uploaded with tickets, all together
	mediaDiskFree  = 5 * 1024 * 1024 * 1024  // stop here; messages go on until 2 GB
	mediaKeep      = "30 days"
	mediaMaxCopies = 100
	mediaMaxDone   = 64 // parts in one DELETE
	mediaStamps    = 8  // for a whole part (stamps.go): one for each
	mediaPerStamp  = 256 * 1024
	mediaWait      = 20 * time.Second
	mediaMostWait  = 5000 // so many can wait
)

var (
	limMediaPut  = newLimiter(20, 300)          // parts stored per IP
	limMediaGet  = newLimiter(40, 600)          // parts fetched, and "I have it", per IP
	limMediaDown = newLimiter(40<<20, 1024<<20) // bytes fetched per second per IP
	limMediaFrom = newLimiter(4, 120)           // parts per signed-in uploader
	limMediaIn   = newLimiter(4<<20, 2400<<20)  // bytes stored per second per IP (full again in 10 minutes)
)

var (
	mediaDir  string      // "" = no place for files: the phones send small videos as messages
	mediaFull atomic.Bool // the disk is getting full (looked at every minute)
)

func initMedia() {
	dir := os.Getenv("MEDIA_DIR")
	if dir == "" {
		log.Printf("media: MEDIA_DIR is not set, photos and videos are not stored")
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Printf("media: the folder can't be used, photos and videos are not stored")
		return
	}
	mediaDir = dir
	checkMediaDisk()
}

func checkMediaDisk() {
	if mediaDir == "" {
		return
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(mediaDir, &st); err == nil {
		mediaFull.Store(st.Bavail*uint64(st.Bsize) < mediaDiskFree)
	}
}

// A part's name: 32 hex characters, random to everyone outside the chat.
func validMediaID(id string) bool {
	return len(id) == 32 && strings.Trim(id, "0123456789abcdef") == ""
}

func mediaPath(id string) string { return filepath.Join(mediaDir, id) }

func handleMedia(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodPost:
		putMedia(w, r)
		// Read what a refusal left unread, or nginx reports 502 instead of why.
		io.CopyN(io.Discard, r.Body, 2*mediaPartMax)
	case http.MethodGet:
		getMedia(w, r)
	case http.MethodDelete:
		doneMedia(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func putMedia(w http.ResponseWriter, r *http.Request) {
	id := r.Header.Get("X-Media-Id")
	copies, _ := strconv.Atoi(r.Header.Get("X-Media-Copies"))
	if !validMediaID(id) || copies < 1 || copies > mediaMaxCopies || r.ContentLength > mediaPartMax {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	ip := clientIP(r)
	if !ipAllows(limMediaPut, r) {
		tooMany(w)
		return
	}
	// owner: whose room this takes.
	owner, room := r.Header.Get("X-Media-To"), int64(mediaOwnerCap)
	if t := r.Header.Get("X-Media-Stamps"); t != "" {
		// Neither who uploads nor who it is for.
		b, err := base64.StdEncoding.DecodeString(t)
		n := len(b) / stampLen
		if err != nil || n < 1 || n > mediaStamps || len(b) != n*stampLen || r.ContentLength > int64(n*mediaPerStamp+64) {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		for ; len(b) > 0; b = b[stampLen:] {
			if !spendStamp(b[:stampLen]) {
				http.Error(w, "stamp", http.StatusForbidden)
				return
			}
		}
		owner, room = "ticket", mediaTicketCap
	} else if t := r.Header.Get("X-Media-Ticket"); t != "" {
		// Neither who uploads nor who it is for.
		if err := spendTicket(r.Context(), t); err != nil {
			refuseTicket(w, err)
			return
		}
		owner, room = "ticket", mediaTicketCap
	} else if owner != "" {
		if len(owner) > 64 || !accessOK(r.Context(), owner, r.Header.Get("X-Media-Access")) {
			http.Error(w, "delivery key required", http.StatusUnauthorized)
			return
		}
	} else {
		owner, room = r.Header.Get("X-Media-From"), mediaSignedCap
		ts, _ := strconv.ParseInt(r.Header.Get("X-Media-Ts"), 10, 64)
		if owner == "" || !fresh(ts) {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		msg := "offline-media-v1|" + owner + "|" + id + "|" + strconv.FormatInt(ts, 10)
		if !verifyUser(r.Context(), owner, msg, r.Header.Get("X-Media-Sig")) {
			http.Error(w, "bad signature", http.StatusForbidden)
			return
		}
		if !limMediaFrom.allow(owner) {
			tooMany(w)
			return
		}
	}
	if mediaDir == "" || mediaFull.Load() {
		http.Error(w, "full", http.StatusInsufficientStorage)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, mediaPartMax))
	if err != nil || len(data) < 29 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !viaMix(r) && (!limBytesIP.allowN(ip, float64(len(data))) || !limMediaIn.allowN(ip, float64(len(data)))) {
		tooMany(w)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tag, err := db.Exec(ctx,
		`INSERT INTO media_parts (id, owner, copies, size)
		 SELECT $1::text, $2::text, $3::int, $4::int
		 WHERE (SELECT coalesce(sum(size), 0) FROM media_parts WHERE owner = $2) + $4 <= $5::bigint
		 ON CONFLICT (id) DO NOTHING`,
		id, owner, copies, len(data), room)
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	if tag.RowsAffected() == 0 {
		// Here already (sent again because our answer got lost), or no room.
		var known bool
		if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM media_parts WHERE id = $1)`, id).Scan(&known); err != nil || !known {
			http.Error(w, "full", http.StatusInsufficientStorage)
			return
		}
	}
	if err := writePart(id, data); err != nil {
		db.Exec(ctx, `DELETE FROM media_parts WHERE id = $1`, id)
		os.Remove(mediaPath(id))
		log.Printf("media: write failed")
		http.Error(w, "write failed", http.StatusInternalServerError)
		return
	}
	mediaHere(id)
	w.Write([]byte(`{"ok":true}`))
}

// writePart puts the part in place whole or not at all, and never over one
// that is there.
func writePart(id string, data []byte) error {
	if _, err := os.Stat(mediaPath(id)); err == nil {
		return nil
	}
	f, err := os.CreateTemp(mediaDir, "new-*")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), mediaPath(id))
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

func getMedia(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if !validMediaID(id) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	ip := clientIP(r)
	if !viaMix(r) && (!limMediaGet.allow(ip) || !limMediaDown.allowN(ip, mediaPartMax)) {
		tooMany(w)
		return
	}
	if mediaDir == "" {
		http.Error(w, "not here", http.StatusNotFound)
		return
	}
	f, err := os.Open(mediaPath(id))
	if err != nil && r.URL.Query().Get("wait") == "1" && viaMix(r) {
		f, err = waitForPart(r.Context(), id)
	}
	if err != nil {
		http.Error(w, "not here", http.StatusNotFound)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		http.Error(w, "read failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	io.Copy(w, f)
}

// Parts that somebody asked for before they were here.
type mediaWaiting struct {
	here  chan struct{}
	count int
}

var mediaWaits = struct {
	sync.Mutex
	on   map[string]*mediaWaiting
	many int
}{on: map[string]*mediaWaiting{}}

func mediaHere(id string) {
	mediaWaits.Lock()
	defer mediaWaits.Unlock()
	if w := mediaWaits.on[id]; w != nil {
		close(w.here)
		delete(mediaWaits.on, id)
	}
}

func waitForPart(ctx context.Context, id string) (*os.File, error) {
	mediaWaits.Lock()
	if mediaWaits.many >= mediaMostWait {
		mediaWaits.Unlock()
		return nil, os.ErrNotExist
	}
	w := mediaWaits.on[id]
	if w == nil {
		w = &mediaWaiting{here: make(chan struct{})}
		mediaWaits.on[id] = w
	}
	w.count++
	mediaWaits.many++
	mediaWaits.Unlock()
	defer func() {
		mediaWaits.Lock()
		defer mediaWaits.Unlock()
		mediaWaits.many--
		if w.count--; w.count == 0 && mediaWaits.on[id] == w {
			delete(mediaWaits.on, id)
		}
	}()
	// It may have come in between.
	if f, err := os.Open(mediaPath(id)); err == nil {
		return f, nil
	}
	t := time.NewTimer(mediaWait)
	defer t.Stop()
	select {
	case <-w.here:
	case <-t.C:
	case <-ctx.Done():
	}
	return os.Open(mediaPath(id))
}

// doneMedia: somebody has these. by: a random word for each of them, another one
// for every file and phone. A phone that got no answer asks again with the same,
// and is not counted as one more: or a file would be gone before all of a group
// have it.
func doneMedia(w http.ResponseWriter, r *http.Request) {
	ids := strings.Split(r.URL.Query().Get("id"), ",")
	by := make([]string, len(ids))
	if b := r.URL.Query().Get("by"); b != "" {
		by = strings.Split(b, ",")
	}
	ok := len(ids) <= mediaMaxDone && len(by) == len(ids) && len(strings.Join(by, "")) <= 24*len(by)
	for _, id := range ids {
		ok = ok && validMediaID(id)
	}
	if !ok {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !ipAllows(limMediaGet, r) {
		tooMany(w)
		return
	}
	if _, err := db.Exec(r.Context(), `UPDATE media_parts m SET copies = copies - 1, done = CASE WHEN d.by = '' THEN done ELSE array_append(done, d.by) END
		FROM unnest($1::text[], $2::text[]) AS d(id, by) WHERE m.id = d.id AND NOT d.by = ANY(m.done)`, ids, by); err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	removeMedia(r.Context(), `DELETE FROM media_parts WHERE id = ANY($1) AND copies <= 0 RETURNING id`, ids)
	w.Write([]byte(`{"ok":true}`))
}

// removeMedia runs a DELETE … RETURNING id and removes those files.
func removeMedia(ctx context.Context, query string, args ...any) {
	rows, err := db.Query(ctx, query, args...)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil && mediaDir != "" && validMediaID(id) {
			os.Remove(mediaPath(id))
		}
	}
}

// pruneMedia (every hour) removes what nobody fetched in 30 days, and files
// that lost their row (a deleted account, a crash halfway).
func pruneMedia(ctx context.Context) {
	removeMedia(ctx, `DELETE FROM media_parts WHERE created_at < NOW() - INTERVAL '`+mediaKeep+`' RETURNING id`)
	if mediaDir == "" {
		return
	}
	files, err := os.ReadDir(mediaDir)
	if err != nil {
		return
	}
	for _, f := range files {
		info, err := f.Info()
		if err != nil || f.IsDir() || time.Since(info.ModTime()) < time.Hour {
			continue
		}
		known := false
		if validMediaID(f.Name()) {
			if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM media_parts WHERE id = $1)`, f.Name()).Scan(&known); err != nil {
				return
			}
		}
		if !known {
			os.Remove(filepath.Join(mediaDir, f.Name()))
		}
	}
}
