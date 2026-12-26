package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	db       *pgxpool.Pool
	upgrader = websocket.Upgrader{
		// The app's socket sends no Origin; a browser page may connect only
		// from our own site.
		CheckOrigin: func(r *http.Request) bool {
			o := r.Header.Get("Origin")
			return o == "" || o == "https://offlineapp.org"
		},
		ReadBufferSize:    0, // 0 = use net.http defaults, allows larger frames
		WriteBufferSize:   0,
		EnableCompression: true,
	}
	// MULTI-SOCKET: userID -> sessionID -> client. A phone legitimately runs
	// TWO sockets for one user at once — the WebView's JS socket and the native
	// lock-screen socket (session=native-...). The old one-socket-per-user map
	// made them fight: whichever connected last killed the other, which is
	// exactly why the native lock-screen answer could never be sent ("Socket is
	// not connected" the instant JS reconnected). Zombie-closing now happens
	// per SESSION, so a reconnect of the same session replaces itself and
	// never touches the sibling socket.
	clients   = make(map[string]map[string]*Client)
	clientsMu sync.RWMutex
	// FOREGROUND PRESENCE: userID -> last time the app reported itself visible.
	// The JS client sends {"type":"fg"} on foreground and every few seconds
	// while it stays visible. When a user is foregrounded we skip the VoIP
	// push for an incoming call: iOS REQUIRES every VoIP push to produce a
	// reportNewIncomingCall, so the push forced a CallKit screen to flash on
	// top of the in-app incoming popup. No push = no CallKit = in-app UI only.
	foregroundAt  = make(map[string]time.Time)
	foregroundMu  sync.RWMutex
	foregroundTTL = 12 * time.Second

	// Short-lived replay buffer for call signals, keyed by recipient user id.
	// Entries auto-expire (age-pruned); NOT consumed on delivery, so both the
	// JS socket and the native lock socket each receive a copy on connect.
	recentCall   = make(map[string][]timedPayload)
	recentCallMu sync.Mutex
)

type timedPayload struct {
	payload []byte
	at      time.Time
}

const recentCallTTL = 20 * time.Second

// bufferCallSignal stores a call-signal payload for brief replay and prunes
// anything older than the TTL for this recipient.
func bufferCallSignal(toID string, payload []byte) {
	recentCallMu.Lock()
	defer recentCallMu.Unlock()
	now := time.Now()
	list := recentCall[toID]
	kept := list[:0]
	for _, e := range list {
		if now.Sub(e.at) < recentCallTTL {
			kept = append(kept, e)
		}
	}
	cp := make([]byte, len(payload))
	copy(cp, payload)
	kept = append(kept, timedPayload{payload: cp, at: now})
	recentCall[toID] = kept
}

// flushRecentCall replays not-yet-expired call signals to a freshly connected
// client (e.g. the native lock socket that connected just after the caller's
// ICE was delivered live to the JS socket).
// validCallHint: "nonce.tag" in base64, short. Anything else is dropped.
func validCallHint(h string) bool {
	if h == "" || len(h) > 64 {
		return false
	}
	for _, r := range h {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '+' || r == '/' || r == '=' || r == '.') {
			return false
		}
	}
	return true
}

func flushRecentCall(c *Client) {
	recentCallMu.Lock()
	list := recentCall[c.ID]
	var send [][]byte
	now := time.Now()
	for _, e := range list {
		if now.Sub(e.at) < recentCallTTL {
			send = append(send, e.payload)
		}
	}
	recentCallMu.Unlock()
	for _, p := range send {
		select {
		case c.Send <- p:
		case <-time.After(2 * time.Second):
			return
		}
	}
}

type Client struct {
	ID      string
	Session string
	Conn    sock
	Send    chan []byte
}

type EncryptedMessage struct {
	ID string `json:"id"`
	// FromID is never filled in: who sent a message is only inside the sealed
	// envelope. (Kept so old fields in stored JSON still decode.)
	FromID     string `json:"from_id,omitempty"`
	ToID       string `json:"to_id"`
	Ciphertext string `json:"ciphertext"`
	Timestamp  int64  `json:"timestamp"`
	// Ephemeral payloads (typing indicators, reactions) are never queued or
	// pushed when the recipient is offline — they're stale by the time the
	// recipient reconnects. This is a plaintext routing hint only; it reveals
	// nothing about message content. Defaults to false (queued + pushed),
	// preserving behavior for normal messages.
	Ephemeral bool `json:"ephemeral"`
	// CallKind is a plaintext routing hint set only on the initial call offer:
	// "audio", "video", "group_audio", or "group_video". Lets the relay show
	// an accurate push alert ("Incoming video call") without decrypting
	// anything — the relay already knows a call is happening from routing
	// metadata regardless.
	CallKind string `json:"call_kind"`
	// Silent: queue for an offline recipient but send no push. Used for the
	// pieces of a video (one notification comes with the message itself).
	Silent bool `json:"silent,omitempty"`
	// CallSignal marks offer/answer/ice so the relay can briefly buffer them in
	// memory and REPLAY to every socket that connects in the next few seconds.
	// A lock-screen callee's native socket connects ~2s AFTER the caller has
	// already trickled ICE — and because the WebView (JS) socket was still
	// online, the relay delivered that ICE live to JS only. The native socket
	// then connected to nothing and the call could never pair. Plaintext hint,
	// reveals nothing about content.
	CallSignal bool `json:"call_signal"`
	// CallTerminal marks end/decline/missed. These are delivered live but never
	// buffered for replay — replaying a finished call's hang-up onto the socket of
	// a NEW call tore down its CallKit state (duplicate/missing call screens).
	CallTerminal bool `json:"call_terminal"`
	// Came without the recipient's delivery key: with a ticket, or over the
	// signed-in socket.
	// Only for the limits here (see limColdTo); never stored or sent on.
	cold bool
	// CallHint: a one-time tag only the callee's phone can match to a contact
	// (HMAC with its delivery key). Passed on in the wake-up push so the lock
	// screen shows the caller's name at once; never stored, never forwarded.
	CallHint string `json:"call_hint,omitempty"`
}

func main() {
	ctx := context.Background()
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		// No built-in default: the password must never live in the code.
		// Set DATABASE_URL in the service environment (see README.md).
		log.Fatalf("DATABASE_URL is not set")
	}
	var err error
	db, err = pgxpool.New(ctx, dbURL)
	if err != nil {
		log.Fatalf("DB connection failed: %v", err)
	}
	defer db.Close()
	if err := initSchema(ctx); err != nil {
		log.Fatalf("Schema init failed: %v", err)
	}

	initAPNs()
	initMedia()
	initRelayKeys()
	initKeyLog(ctx)
	initDrops()
	initMix()
	go saveOnStop()
	go pruneQueue(ctx)
	go janitor()

	// Apps from before the middle server come here directly.
	for path, h := range map[string]http.HandlerFunc{
		"/ws": handleWebSocket, "/register": handleRegister, "/push/register": handlePushRegister,
		"/push/register-voip": handleVoIPPushRegister, "/identity/": handleIdentity, "/keys2": handleKeys2,
		"/access": handleAccess, "/delete-account": handleDeleteAccount, "/report": handleReport, "/send": handleSend,
		"/media": handleMedia, "/prekey/": handlePrekey, "/turn-credentials": handleTurnCredentials,
	} {
		http.HandleFunc(path, oldApps(h))
	}
	http.HandleFunc("/log/", handleLog)
	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if db.Ping(ctx) != nil {
			http.Error(w, "no database", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok"))
	})

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	// Only nginx (on this machine) talks to the relay; it is not reachable
	// from outside, so client-IP headers can be trusted. LISTEN_ADDR=0.0.0.0
	// opens it up again if ever needed.
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = "127.0.0.1"
	}
	log.Printf("Offline relay v0.8 starting on %s:%s", addr, port)
	log.Fatal(http.ListenAndServe(addr+":"+port, nil))
}

// oldApps: with OLD_APPS=off nobody gets in without the middle server any
// more. Whoever comes directly shows us an address together with an id.
func oldApps(h http.HandlerFunc) http.HandlerFunc {
	if os.Getenv("OLD_APPS") != "off" {
		return h
	}
	return func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "This version of Offline is too old. Update the app.", http.StatusGone)
	}
}

// pruneQueue deletes queued envelopes nobody fetched within 30 days, so an
// undelivered message never sits on the server indefinitely. Old reports go too.
func pruneQueue(ctx context.Context) {
	for {
		db.Exec(ctx, `DELETE FROM message_queue WHERE created_at < NOW() - INTERVAL '30 days'`)
		pruneMedia(ctx)
		pruneTickets(ctx)
		db.Exec(ctx, `DELETE FROM reports WHERE last_at < NOW() - INTERVAL '`+reportKeep+`'`)
		time.Sleep(time.Hour)
	}
}

func initSchema(ctx context.Context) error {
	q := `
		CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, identity_key BYTEA NOT NULL, created_at TIMESTAMPTZ DEFAULT NOW());
		CREATE TABLE IF NOT EXISTS prekeys (id SERIAL PRIMARY KEY, user_id TEXT REFERENCES users(id) ON DELETE CASCADE, prekey_id INT NOT NULL, prekey BYTEA NOT NULL, used BOOLEAN DEFAULT FALSE);
		CREATE TABLE IF NOT EXISTS message_queue (id UUID PRIMARY KEY, to_id TEXT NOT NULL, ciphertext BYTEA NOT NULL, created_at TIMESTAMPTZ DEFAULT NOW());
		CREATE TABLE IF NOT EXISTS push_tokens (token TEXT PRIMARY KEY, user_id TEXT NOT NULL, updated_at TIMESTAMPTZ DEFAULT NOW());
		CREATE TABLE IF NOT EXISTS voip_push_tokens (token TEXT PRIMARY KEY, user_id TEXT NOT NULL, updated_at TIMESTAMPTZ DEFAULT NOW());
		CREATE TABLE IF NOT EXISTS reports (reported_id TEXT PRIMARY KEY, count INT NOT NULL DEFAULT 1, first_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), last_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
		CREATE TABLE IF NOT EXISTS media_parts (id TEXT PRIMARY KEY, owner TEXT NOT NULL, copies INT NOT NULL, size INT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
		CREATE INDEX IF NOT EXISTS idx_push_user ON push_tokens(user_id);
		CREATE INDEX IF NOT EXISTS idx_voip_push_user ON voip_push_tokens(user_id);
		CREATE INDEX IF NOT EXISTS idx_queue_to ON message_queue(to_id);
		CREATE INDEX IF NOT EXISTS idx_prekeys_user ON prekeys(user_id, used);`
	if _, err := db.Exec(ctx, q); err != nil {
		return err
	}
	// PQXDH v2: the signed prekey bundle. One-time prekeys live in prekeys and
	// are deleted when handed out. The v1 columns (kem_key, x_key) are unused.
	q2 := `
		ALTER TABLE users ADD COLUMN IF NOT EXISTS spk_id BIGINT;
		ALTER TABLE users ADD COLUMN IF NOT EXISTS spk BYTEA;
		ALTER TABLE users ADD COLUMN IF NOT EXISTS kem_id BIGINT;
		ALTER TABLE users ADD COLUMN IF NOT EXISTS kem2 BYTEA;
		ALTER TABLE users ADD COLUMN IF NOT EXISTS keys_ts BIGINT;
		ALTER TABLE users ADD COLUMN IF NOT EXISTS keys_sig BYTEA;
		ALTER TABLE users DROP COLUMN IF EXISTS kem_key;
		ALTER TABLE users DROP COLUMN IF EXISTS x_key;
		DELETE FROM prekeys WHERE used = TRUE;
		CREATE UNIQUE INDEX IF NOT EXISTS idx_prekeys_uid ON prekeys(user_id, prekey_id);
		ALTER TABLE users ADD COLUMN IF NOT EXISTS access_hash BYTEA;`
	// The deploy script runs this as the database owner first; if the
	// service's own user may not alter the table, that is not fatal here.
	if _, err := db.Exec(ctx, q2); err != nil {
		log.Printf("schema v2 migration skipped (run it as the database owner)")
	}
	db.Exec(ctx, `CREATE TABLE IF NOT EXISTS keylog (idx BIGINT PRIMARY KEY, who BYTEA NOT NULL, key BYTEA NOT NULL)`)
	db.Exec(ctx, `CREATE TABLE IF NOT EXISTS wakeboxes (user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, gate INT NOT NULL, wid BYTEA NOT NULL, key BYTEA NOT NULL, ts BIGINT NOT NULL, way BYTEA NOT NULL, n BIGINT NOT NULL DEFAULT 0)`)
	db.Exec(ctx, `CREATE TABLE IF NOT EXISTS spent_tickets (h BYTEA PRIMARY KEY, key_id BIGINT NOT NULL)`)
	// The same goes for these: where the deploy script made the table it can
	// belong to the database's main account, and only that one may change it.
	db.Exec(ctx, `CREATE INDEX IF NOT EXISTS idx_media_owner ON media_parts(owner)`)
	db.Exec(ctx, `ALTER TABLE media_parts ADD COLUMN IF NOT EXISTS done TEXT[] NOT NULL DEFAULT '{}'`)
	// So look whether all of it is there, whoever made it.
	for _, q := range []string{
		`SELECT identity_key, spk_id, spk, kem_id, kem2, keys_ts, keys_sig, access_hash FROM users LIMIT 0`,
		`SELECT owner, copies, size, done FROM media_parts LIMIT 0`,
		`SELECT idx, who, key FROM keylog LIMIT 0`,
		`SELECT user_id, gate, wid, key, ts, way, n FROM wakeboxes LIMIT 0`,
		`SELECT h, key_id FROM spent_tickets LIMIT 0`,
	} {
		if _, err := db.Exec(ctx, q); err != nil {
			return fmt.Errorf("the tables are not up to date (scripts/update_server.sh does that): %w", err)
		}
	}
	return nil
}

// Register - store public identity key, return user_id
func handleRegister(w http.ResponseWriter, r *http.Request) {
	setCORS(w)
	if r.Method == "OPTIONS" {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if !ipAllows(limRegister, r) {
		tooMany(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4*1024)
	var req struct {
		IdentityKey string `json:"identity_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	keyBytes, err := base64.StdEncoding.DecodeString(req.IdentityKey)
	if err != nil || len(keyBytes) > 200 {
		http.Error(w, "invalid key", http.StatusBadRequest)
		return
	}
	if pubAny, perr := x509.ParsePKIXPublicKey(keyBytes); perr != nil {
		http.Error(w, "invalid key", http.StatusBadRequest)
		return
	} else if p, ok := pubAny.(*ecdsa.PublicKey); !ok || p.Curve != elliptic.P256() {
		http.Error(w, "invalid key", http.StatusBadRequest)
		return
	}
	userID := uuid.New().String()
	if mixOn() {
		err = logNewUser(r.Context(), userID, keyBytes, func(tx pgx.Tx) error {
			_, err := tx.Exec(r.Context(), `INSERT INTO users (id, identity_key) VALUES ($1, $2)`, userID, keyBytes)
			return err
		})
	} else {
		_, err = db.Exec(r.Context(), `INSERT INTO users (id, identity_key) VALUES ($1, $2)`, userID, keyBytes)
	}
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	personNew(userID)
	json.NewEncoder(w).Encode(map[string]string{"user_id": userID})
}

// GET /identity/{user_id} - a user's identity key and signed prekey bundle.
// Clients check the bundle signature against the identity key themselves.
func handleIdentity(w http.ResponseWriter, r *http.Request) {
	setCORS(w)
	if r.Method == "OPTIONS" {
		return
	}
	if !ipAllows(limIdentity, r) {
		tooMany(w)
		return
	}
	userID := strings.TrimPrefix(r.URL.Path, "/identity/")
	if userID == "" || len(userID) > 64 {
		http.Error(w, "user_id required", http.StatusBadRequest)
		return
	}
	var keyBytes, spk, kem, sig []byte
	var spkID, kemID, keysTs *int64
	err := db.QueryRow(r.Context(),
		`SELECT identity_key, spk_id, spk, kem_id, kem2, keys_ts, keys_sig FROM users WHERE id = $1`,
		userID).Scan(&keyBytes, &spkID, &spk, &kemID, &kem, &keysTs, &sig)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	out := map[string]interface{}{
		"user_id":      userID,
		"identity_key": base64.StdEncoding.EncodeToString(keyBytes),
	}
	if spkID != nil && kemID != nil && keysTs != nil && len(spk) > 0 && len(kem) > 0 && len(sig) > 0 {
		out["spk_id"] = *spkID
		out["spk"] = base64.StdEncoding.EncodeToString(spk)
		out["kem_id"] = *kemID
		out["kem"] = base64.StdEncoding.EncodeToString(kem)
		out["keys_ts"] = *keysTs
		out["keys_sig"] = base64.StdEncoding.EncodeToString(sig)
	}
	// Which gate they keep to, so that whoever adds them can choose another one.
	if b := wakeboxOf(userID); b != nil && mixOn() {
		out["gate"] = b.gate
	}
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(out)
}

// POST /keys2 - publish a signed prekey bundle and one-time prekeys.
// keys_sig signs the bundle (offline-keys-v2|uid|spk_id|spk|kem_id|kem|keys_ts)
// so contacts can check it; sig signs this request
// (offline-opk-v1|uid|ts|reset|id:key,...) so only the owner can upload.
func handleKeys2(w http.ResponseWriter, r *http.Request) {
	setCORS(w)
	if r.Method == "OPTIONS" {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if !ipAllows(limKeys, r) {
		tooMany(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	type opk struct {
		ID  int64  `json:"id"`
		Key string `json:"key"`
	}
	var req struct {
		UserID   string `json:"user_id"`
		SpkID    int64  `json:"spk_id"`
		Spk      string `json:"spk"`
		KemID    int64  `json:"kem_id"`
		Kem      string `json:"kem"`
		KeysTs   int64  `json:"keys_ts"`
		KeysSig  string `json:"keys_sig"`
		Opks     []opk  `json:"opks"`
		OpkReset bool   `json:"opk_reset"`
		Ts       int64  `json:"ts"`
		Sig      string `json:"sig"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.UserID == "" || len(req.Opks) > 100 {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if !fresh(req.Ts) {
		http.Error(w, "stale", http.StatusBadRequest)
		return
	}
	spk, e1 := base64.StdEncoding.DecodeString(req.Spk)
	kem, e2 := base64.StdEncoding.DecodeString(req.Kem)
	ksig, e3 := base64.StdEncoding.DecodeString(req.KeysSig)
	if e1 != nil || e2 != nil || e3 != nil || len(spk) != 32 || len(kem) != 1184 || len(ksig) != 64 || req.SpkID <= 0 || req.KemID <= 0 {
		http.Error(w, "invalid key", http.StatusBadRequest)
		return
	}
	pub, err := identityKey(r.Context(), req.UserID)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	parts := make([]string, 0, len(req.Opks))
	keys := make([][]byte, 0, len(req.Opks))
	for _, o := range req.Opks {
		k, err := base64.StdEncoding.DecodeString(o.Key)
		if err != nil || len(k) != 32 || o.ID <= 0 {
			http.Error(w, "invalid prekey", http.StatusBadRequest)
			return
		}
		parts = append(parts, strconv.FormatInt(o.ID, 10)+":"+o.Key)
		keys = append(keys, k)
	}
	reset := "0"
	if req.OpkReset {
		reset = "1"
	}
	reqMsg := "offline-opk-v1|" + req.UserID + "|" + strconv.FormatInt(req.Ts, 10) + "|" + reset + "|" + strings.Join(parts, ",")
	bundleMsg := "offline-keys-v2|" + req.UserID + "|" + strconv.FormatInt(req.SpkID, 10) + "|" + req.Spk + "|" +
		strconv.FormatInt(req.KemID, 10) + "|" + req.Kem + "|" + strconv.FormatInt(req.KeysTs, 10)
	if !verifyWith(pub, reqMsg, req.Sig) || !verifyWith(pub, bundleMsg, req.KeysSig) {
		http.Error(w, "bad signature", http.StatusForbidden)
		return
	}
	ctx := r.Context()
	tx, err := db.Begin(ctx)
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `UPDATE users SET spk_id=$2, spk=$3, kem_id=$4, kem2=$5, keys_ts=$6, keys_sig=$7 WHERE id=$1`,
		req.UserID, req.SpkID, spk, req.KemID, kem, req.KeysTs, ksig); err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	if req.OpkReset {
		tx.Exec(ctx, `DELETE FROM prekeys WHERE user_id = $1`, req.UserID)
	}
	for i, o := range req.Opks {
		tx.Exec(ctx, `INSERT INTO prekeys (user_id, prekey_id, prekey) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, req.UserID, o.ID, keys[i])
	}
	// Never hold more than 500 per user (oldest go first).
	tx.Exec(ctx, `DELETE FROM prekeys WHERE user_id = $1 AND id NOT IN (SELECT id FROM prekeys WHERE user_id = $1 ORDER BY id DESC LIMIT 500)`, req.UserID)
	var n int
	tx.QueryRow(ctx, `SELECT count(*) FROM prekeys WHERE user_id = $1`, req.UserID).Scan(&n)
	if err := tx.Commit(ctx); err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	personChanged(req.UserID)
	json.NewEncoder(w).Encode(map[string]interface{}{"ok": true, "opk_count": n})
}

// sealedOK: the relay only carries SEALED2 envelopes, of bounded size.
func sealedOK(ct string) bool {
	return strings.HasPrefix(ct, "SEALED2\n") && len(ct) <= 6*1024*1024
}

// POST /send - SEALED SENDER. Deliver a message that is not tied to any
// connection or account: the request carries only the recipient and the
// sealed ciphertext, and the relay never learns who sent it. Calls use it
// too: the call hints below say only that a call is for this recipient (so the
// phone can ring), never who is calling.
func handleSend(w http.ResponseWriter, r *http.Request) {
	setCORS(w)
	if r.Method == "OPTIONS" {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 7*1024*1024)
	var req struct {
		ToID         string `json:"to_id"`
		Ciphertext   string `json:"ciphertext"`
		Ephemeral    bool   `json:"ephemeral"`
		Silent       bool   `json:"silent"`
		CallKind     string `json:"call_kind"`
		CallSignal   bool   `json:"call_signal"`
		CallTerminal bool   `json:"call_terminal"`
		CallHint     string `json:"call_hint"`
		Access       string `json:"access"`
		Ticket       string `json:"ticket"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ToID == "" || len(req.ToID) > 64 || !sealedOK(req.Ciphertext) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if ip := clientIP(r); !viaMix(r) && (!limSend.allow(ip) || !limBytesIP.allowN(ip, float64(len(req.Ciphertext)))) {
		tooMany(w)
		return
	}
	// Anonymous delivery needs the recipient's delivery key, which the app
	// shares only inside end-to-end encrypted messages (like Signal's
	// "unidentified access"). Strangers pay with a ticket (tickets.go): each
	// id gets a limited number, and a ticket does not tell whose it was. (Older
	// apps use the signed-in socket instead, where the relay knows who they are.)
	cold := req.Ticket != ""
	if !cold && !accessOK(r.Context(), req.ToID, req.Access) {
		http.Error(w, "delivery key required", http.StatusUnauthorized)
		return
	}
	// Only now: a request without the key must not count against the recipient.
	if (!cold && !limSendTo.allow(req.ToID)) || (cold && !limColdTo.allow(req.ToID)) {
		tooMany(w)
		return
	}
	if cold {
		t, _ := base64.StdEncoding.DecodeString(req.Ticket)
		again, err := spendTicketOn(r.Context(), t, []byte(req.ToID+"|"+req.Ciphertext))
		if err != nil {
			refuseTicket(w, err)
			return
		}
		if again { // it is on its way already
			w.Write([]byte(`{"ok":true}`))
			return
		}
	}
	switch req.CallKind {
	case "", "audio", "video", "group_audio", "group_video", "group_invite":
	default:
		req.CallKind = ""
	}
	routeMessage(EncryptedMessage{ToID: req.ToID, Ciphertext: req.Ciphertext, Ephemeral: req.Ephemeral, Silent: req.Silent,
		CallKind: req.CallKind, CallSignal: req.CallSignal, CallTerminal: req.CallTerminal, CallHint: req.CallHint, cold: cold})
	w.Write([]byte(`{"ok":true}`))
}

// GET /prekey/{user_id} - hand out ONE of the user's one-time prekeys and
// delete it in the same statement, so no prekey is ever given out twice.
func handlePrekey(w http.ResponseWriter, r *http.Request) {
	setCORS(w)
	if r.Method == "OPTIONS" {
		return
	}
	userID := strings.TrimPrefix(r.URL.Path, "/prekey/")
	if userID == "" || len(userID) > 64 {
		http.Error(w, "user_id required", http.StatusBadRequest)
		return
	}
	if !ipAllows(limPrekey, r) || !limPrekeyTo.allow(userID) {
		tooMany(w)
		return
	}
	var prekey []byte
	var prekeyID int64
	err := db.QueryRow(r.Context(),
		`DELETE FROM prekeys WHERE id = (
			SELECT id FROM prekeys WHERE user_id = $1 ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED
		) RETURNING prekey_id, prekey`, userID).Scan(&prekeyID, &prekey)
	if err != nil {
		http.Error(w, "no prekey available", http.StatusNotFound)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"prekey_id": prekeyID,
		"prekey":    base64.StdEncoding.EncodeToString(prekey),
	})
}

func setCORS(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "https://offlineapp.org")
	w.Header().Set("Vary", "Origin")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
}

// handleWebSocket opens a socket for a user only after the client proves it
// holds that user's identity key: the server sends a random challenge and the
// client signs offline-ws-v1|<user_id>|<nonce>. Nothing is delivered before.
func handleWebSocket(w http.ResponseWriter, r *http.Request) {
	userID := r.URL.Query().Get("user_id")
	if userID == "" || len(userID) > 64 {
		http.Error(w, "user_id required", http.StatusBadRequest)
		return
	}
	if !limWS.allow(clientIP(r)) {
		tooMany(w)
		return
	}
	pub, err := identityKey(r.Context(), userID)
	if err != nil {
		http.Error(w, "unknown user", http.StatusNotFound)
		return
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	nb := make([]byte, 32)
	if _, err := rand.Read(nb); err != nil {
		conn.Close()
		return
	}
	nonce := hex.EncodeToString(nb)
	conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := conn.WriteJSON(map[string]string{"type": "challenge", "nonce": nonce}); err != nil {
		conn.Close()
		return
	}
	conn.SetReadLimit(4096)
	conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	var auth struct {
		Type string `json:"type"`
		Sig  string `json:"sig"`
	}
	if err := conn.ReadJSON(&auth); err != nil || auth.Type != "auth" ||
		!verifyWith(pub, "offline-ws-v1|"+userID+"|"+nonce, auth.Sig) {
		conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(4001, "auth failed"))
		conn.Close()
		return
	}
	conn.SetReadDeadline(time.Time{})
	conn.SetWriteDeadline(time.Time{})
	if err := conn.WriteJSON(map[string]string{"type": "auth_ok"}); err != nil {
		conn.Close()
		return
	}
	serveClient(conn, userID, r.URL.Query().Get("session"))
}

// serveClient: signed in, over either kind of connection. Returns when it ends.
func serveClient(conn sock, userID, session string) {
	if session == "" || len(session) > 64 {
		session = "js"
	}
	client := &Client{ID: userID, Session: session, Conn: conn, Send: make(chan []byte, 256)}
	clientsMu.Lock()
	if clients[userID] == nil {
		clients[userID] = make(map[string]*Client)
	}
	// A reconnect of the same session replaces its own stale socket, never a
	// sibling session's. At most 8 sessions per user.
	if old, ok := clients[userID][session]; ok && old.Conn != nil {
		old.Conn.Close()
	}
	if len(clients[userID]) >= 8 {
		for _, other := range clients[userID] {
			other.Conn.Close()
			break
		}
	}
	clients[userID][session] = client
	clientsMu.Unlock()
	// Call setup first: a phone woken for a call must not wait behind every
	// message that queued up while it slept.
	go func() {
		if n := sawInbox(userID); n >= 0 {
			b, _ := json.Marshal(map[string]any{"type": "inbox", "n": n})
			client.Send <- b
		}
		flushRecentCall(client)
		deliverQueued(client)
		client.Send <- []byte(`{"type":"all"}`) // that was all that lay here
	}()
	go client.writePump()
	client.readPump()
}

func (c *Client) readPump() {
	defer func() {
		clientsMu.Lock()
		if clients[c.ID] != nil && clients[c.ID][c.Session] == c {
			delete(clients[c.ID], c.Session)
			if len(clients[c.ID]) == 0 {
				delete(clients, c.ID)
			}
		}
		clientsMu.Unlock()
		// Drop foreground presence — a socket that died can't be foreground,
		// and leaving it set would suppress the VoIP push for the next call.
		foregroundMu.Lock()
		delete(foregroundAt, c.ID)
		foregroundMu.Unlock()
		c.Conn.Close()
		go leftSomething(c.ID)
	}()
	c.Conn.SetReadLimit(7 * 1024 * 1024)
	c.Conn.EnableWriteCompression(true)
	for {
		_, data, err := c.Conn.ReadMessage()
		if err != nil {
			return
		}
		var raw map[string]interface{}
		if err := json.Unmarshal(data, &raw); err == nil {
			if t, ok := raw["type"].(string); ok && t == "ping" {
				pong := map[string]interface{}{"type": "pong", "t": raw["t"]}
				pongBytes, _ := json.Marshal(pong)
				select {
				case c.Send <- pongBytes:
				default:
				}
				continue
			}
			// FOREGROUND PRESENCE: the app tells us when it is visible so we can
			// skip the VoIP push (which would force a CallKit screen on top of
			// the in-app incoming popup). Only the JS/WebView socket sends this —
			// the native lock socket never does, so a backgrounded phone still
			// gets its push.
			if t, ok := raw["type"].(string); ok && t == "ack" {
				if id, ok := raw["id"].(string); ok {
					go ackMessage(c.ID, id)
				}
				continue
			}
			if t, ok := raw["type"].(string); ok && (t == "fg" || t == "bg") {
				foregroundMu.Lock()
				if t == "fg" {
					foregroundAt[c.ID] = time.Now()
				} else {
					delete(foregroundAt, c.ID)
				}
				foregroundMu.Unlock()
				continue
			}
		}
		// Group-call room control. Handled before the encrypted-message path so
		// the 1:1 call and message routing below is unchanged.
		var msg EncryptedMessage
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}
		if msg.ToID == "" || len(msg.ToID) > 64 || !sealedOK(msg.Ciphertext) {
			continue
		}
		// Sent over the signed-in socket: the relay knows the sender here, so
		// it limits each sender (also how many phones they can make ring), and
		// the sender's own limits come first: what is refused there must not
		// count against the recipient.
		if !limFromUser.allow(c.ID) || !limBytesFrom.allowN(c.ID, float64(len(msg.Ciphertext))) ||
			!limColdPair.allow(c.ID+"|"+msg.ToID) || !limColdTo.allow(msg.ToID) {
			continue
		}
		msg.cold = true
		if isRealCall(msg.CallKind) && !limCallFrom.allow(c.ID) {
			msg.CallKind = "" // still delivered, but no ring
		}
		// The recipient learns who sent it from the sealed envelope only; the
		// relay never attaches the socket's id.
		msg.FromID = ""
		routeMessage(msg)
	}
}

// routeMessage delivers one message to every live socket of the recipient,
// or queues it (to_id + ciphertext only) and sends a push.
func isRealCall(kind string) bool {
	return kind == "audio" || kind == "video" || kind == "group_audio" || kind == "group_video"
}

func recipientForeground(id string) bool {
	foregroundMu.RLock()
	fgAt, ok := foregroundAt[id]
	foregroundMu.RUnlock()
	return ok && time.Since(fgAt) < foregroundTTL
}

// routeMessage delivers one message to every live socket of the recipient.
//
// Normal messages (not ephemeral, not call signalling) are RELIABLE: they are
// written to the queue first and deleted only when the recipient's app sends
// {"type":"ack","id"} after handling them. A socket that looks alive but
// belongs to a suspended or locked phone can swallow bytes without them ever
// reaching the app; with the old "delete on send" rule those messages were
// lost. Now they are simply delivered again on the next connect (the app
// drops duplicates by envelope id).
//
// Pushes: calls ring through VoIP unless the app is in the foreground;
// normal messages get an alert push unless the app is in the foreground.
func routeMessage(msg EncryptedMessage) {
	hint := ""
	if isRealCall(msg.CallKind) && validCallHint(msg.CallHint) {
		hint = msg.CallHint
	}
	msg.CallHint = "" // only for the push, never sent on or stored
	msg.ID = uuid.New().String()
	msg.Timestamp = time.Now().Unix()
	reliable := !msg.Ephemeral && !msg.CallSignal && !isRealCall(msg.CallKind)
	keep := !msg.cold || msg.Ephemeral || (limColdQueue.allow(msg.ToID) && limColdBytes.allowN(msg.ToID, float64(len(msg.Ciphertext))))

	if b := wakeboxOf(msg.ToID); b != nil {
		routeToBox(msg, b, hint, keep)
		return
	}

	// From here on: older apps, that are signed in all the time.
	clientsMu.RLock()
	var recips []*Client
	for _, rc := range clients[msg.ToID] {
		recips = append(recips, rc)
	}
	clientsMu.RUnlock()
	if reliable && keep {
		queueMessage(msg)
	}
	payload, _ := json.Marshal(msg)
	if msg.CallSignal && !msg.CallTerminal && (!msg.cold || limColdReplay.allowN("", float64(len(payload)))) {
		bufferCallSignal(msg.ToID, payload)
	}

	delivered := false
	for _, rc := range recips {
		select {
		case rc.Send <- payload:
			delivered = true
		default:
		}
	}
	if !delivered && len(recips) > 0 {
		select {
		case recips[0].Send <- payload:
			delivered = true
		case <-time.After(2 * time.Second):
		}
	}

	fg := recipientForeground(msg.ToID)
	switch {
	case isRealCall(msg.CallKind):
		// A call offer: ring unless the app is visible (it shows its own UI).
		if !fg && (!msg.cold || limColdRing.allow(msg.ToID)) {
			go sendNotification(msg.ToID, msg.CallKind, hint)
		}
		if !delivered && !msg.Ephemeral && keep {
			queueMessage(msg)
		}
	case reliable:
		if !fg && !msg.Silent && keep {
			go sendNotification(msg.ToID, msg.CallKind, "")
		}
	case msg.CallSignal && !delivered && !msg.Ephemeral && keep:
		// Answer / ICE for a phone that is waking up: keep it briefly.
		queueMessage(msg)
	}
}

func (c *Client) writePump() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	// dropClient removes this client from the routing map (if it's still the
	// current one for its ID) and closes the underlying connection. This is
	// critical: without it, a connection that has gone dead (e.g. an iOS app
	// backgrounded and killed by the OS) stays in `clients` as a zombie —
	// readPump may stay blocked on ReadMessage() for a long time, so future
	// messages routed via clients[c.ID] succeed into c.Send's buffer (which
	// nobody reads anymore) and are silently lost forever instead of being
	// queued for later delivery.
	dropClient := func() {
		clientsMu.Lock()
		if clients[c.ID] != nil && clients[c.ID][c.Session] == c {
			delete(clients[c.ID], c.Session)
			if len(clients[c.ID]) == 0 {
				delete(clients, c.ID)
			}
		}
		clientsMu.Unlock()
		c.Conn.Close()
	}
	for {
		select {
		case msg, ok := <-c.Send:
			if !ok {
				c.Conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}
			c.Conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if err := c.Conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				// SEALED SENDER: don't log user IDs with errors

				// The connection is dead — requeue this specific message so
				// it isn't lost, then drop the zombie client from routing.
				var em EncryptedMessage
				if json.Unmarshal(msg, &em) == nil && em.ToID != "" {
					if !em.Ephemeral {
						queueMessage(em)
					}
				}
				dropClient()
				return
			}
		case <-ticker.C:
			c.Conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.Conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				dropClient()
				return
			}
		}
	}
}

// Per recipient: at most 5000 waiting messages and 200 MB, so nobody can
// fill the disk or push real messages out by flooding one person.
const queueCap = 5000
const queueBytesCap = 200 * 1024 * 1024

func queueMessage(msg EncryptedMessage) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// The queue stores only to_id + ciphertext, at most queueCap per
	// recipient (a flood can't fill the disk; real backlogs are far smaller),
	// and nothing at all for an id that does not exist or was deleted.
	if diskLow.Load() {
		return
	}
	_, err := db.Exec(ctx,
		`INSERT INTO message_queue (id, to_id, ciphertext)
		 SELECT $1, $2, $3 WHERE (
		   SELECT count(*) < $4 AND coalesce(sum(octet_length(ciphertext)), 0) + $5 <= $6
		   FROM message_queue WHERE to_id = $2)
		 AND EXISTS (SELECT 1 FROM users WHERE id = $2)
		 ON CONFLICT (id) DO NOTHING`,
		msg.ID, msg.ToID, []byte(msg.Ciphertext), queueCap, len(msg.Ciphertext), queueBytesCap)
	if err != nil {
		log.Printf("queue error")
	}
}

// deliverQueued sends everything waiting for this user. Nothing is deleted
// here: the app acknowledges each message once it has handled it.
func deliverQueued(c *Client) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rows, err := db.Query(ctx,
		`SELECT id, ciphertext FROM message_queue WHERE to_id = $1 ORDER BY created_at LIMIT 2000`,
		c.ID)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var ct []byte
		if err := rows.Scan(&id, &ct); err != nil {
			continue
		}
		payload, _ := json.Marshal(EncryptedMessage{ID: id, ToID: c.ID, Ciphertext: string(ct)})
		select {
		case c.Send <- payload:
		case <-time.After(5 * time.Second):
			return
		}
	}
}

// ackMessage deletes a message the app has handled (only the recipient's own).
func ackMessage(userID, id string) {
	if _, err := uuid.Parse(id); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	db.Exec(ctx, `DELETE FROM message_queue WHERE id = $1 AND to_id = $2`, id, userID)
}
