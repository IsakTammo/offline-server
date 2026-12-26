package main

// Push notifications via APNs (Apple Push Notification service).
//
// TWO PUSH CHANNELS:
//
//   1. Alert push  (APNs) — for messages. Shows a notification banner with
//      custom sound ("offline_notify.aiff") even when the app is backgrounded.
//      Token registered via POST /push/register.
//
//   2. VoIP push  (PushKit) — for call offers. Uses the SAME APNs Auth Key
//      (.p8) but a different apns-topic ("{bundleId}.voip") and push-type
//      "voip". PushKit guarantees delivery and launches the app even if it's
//      killed, so CallKit can show a native incoming-call screen. Token
//      registered via POST /push/register-voip.
//
//      When no VoIP token is registered for a recipient, calls fall back to a
//      regular alert push so the user still gets notified.
//
// Configuration (environment variables):
//   APNS_KEY_PATH  path to AuthKey_XXXX.p8 (same key for both alert + VoIP)
//   APNS_KEY_ID    10-char Key ID
//   APNS_TEAM_ID   Apple Team ID
//   APNS_TOPIC     bundle id, e.g. org.offlineapp.app

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"

	"offline/apns"
)

var apple *apns.Client // nil: not set up

// initAPNs loads the .p8 signing key. Call once from main().
func initAPNs() {
	var err error
	if apple, err = apns.FromEnv(); err != nil {
		log.Printf("APNs disabled: %v", err)
	} else if apple == nil {
		log.Printf("APNs disabled: set APNS_KEY_PATH, APNS_KEY_ID, APNS_TEAM_ID, APNS_TOPIC to enable push")
	} else {
		log.Printf("APNs enabled")
	}
}

// ── Alert push token storage ──────────────────────────────────────────────────

func savePushToken(userID, token string) {
	if userID == "" || token == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := db.Exec(ctx,
		`INSERT INTO push_tokens (user_id, token, updated_at) VALUES ($1, $2, NOW())
		 ON CONFLICT (token) DO UPDATE SET user_id = EXCLUDED.user_id, updated_at = NOW()`,
		userID, token)
	if err != nil {
		log.Printf("push token save error")
	}
	// At most 5 phones per user.
	db.Exec(ctx, `DELETE FROM push_tokens WHERE user_id = $1 AND token NOT IN
		(SELECT token FROM push_tokens WHERE user_id = $1 ORDER BY updated_at DESC LIMIT 5)`, userID)
}

func deletePushToken(token string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	db.Exec(ctx, `DELETE FROM push_tokens WHERE token = $1`, token)
}

func tokensForUser(userID string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := db.Query(ctx, `SELECT token FROM push_tokens WHERE user_id = $1`, userID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var t string
		if rows.Scan(&t) == nil {
			out = append(out, t)
		}
	}
	return out
}

// ── VoIP push token storage ───────────────────────────────────────────────────

func saveVoIPToken(userID, token string) {
	if userID == "" || token == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := db.Exec(ctx,
		`INSERT INTO voip_push_tokens (user_id, token, updated_at) VALUES ($1, $2, NOW())
		 ON CONFLICT (token) DO UPDATE SET user_id = EXCLUDED.user_id, updated_at = NOW()`,
		userID, token)
	if err != nil {
		log.Printf("voip token save error")
	}
	// At most 5 phones per user.
	db.Exec(ctx, `DELETE FROM voip_push_tokens WHERE user_id = $1 AND token NOT IN
		(SELECT token FROM voip_push_tokens WHERE user_id = $1 ORDER BY updated_at DESC LIMIT 5)`, userID)
}

func deleteVoIPToken(token string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	db.Exec(ctx, `DELETE FROM voip_push_tokens WHERE token = $1`, token)
}

func voipTokensForUser(userID string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := db.Query(ctx, `SELECT token FROM voip_push_tokens WHERE user_id = $1`, userID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var t string
		if rows.Scan(&t) == nil {
			out = append(out, t)
		}
	}
	return out
}

// ── HTTP handlers ─────────────────────────────────────────────────────────────

// pushRegister reads a signed token registration. The signature is the
// identity key's over offline-push-v1|<kind>|<user_id>|<token>|<ts>, so
// nobody can point someone else's pushes at their own phone.
func pushRegister(w http.ResponseWriter, r *http.Request, kind string, save func(uid, tok string)) {
	setCORS(w)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if !ipAllows(limPush, r) {
		tooMany(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4*1024)
	var body struct {
		UserID string `json:"user_id"`
		Token  string `json:"token"`
		Ts     int64  `json:"ts"`
		Sig    string `json:"sig"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.UserID == "" || !validToken(body.Token) {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if !fresh(body.Ts) {
		http.Error(w, "stale", http.StatusBadRequest)
		return
	}
	msg := "offline-push-v1|" + kind + "|" + body.UserID + "|" + body.Token + "|" + strconv.FormatInt(body.Ts, 10)
	if !verifyUser(r.Context(), body.UserID, msg, body.Sig) {
		http.Error(w, "bad signature", http.StatusForbidden)
		return
	}
	save(body.UserID, body.Token)
	w.WriteHeader(http.StatusNoContent)
}

// APNs device tokens are hex strings (64 chars today; allow up to 200).
func validToken(t string) bool {
	if len(t) < 32 || len(t) > 200 {
		return false
	}
	for _, c := range t {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// POST /push/register       {user_id, token, platform, ts, sig} — alert push (messages)
func handlePushRegister(w http.ResponseWriter, r *http.Request) {
	pushRegister(w, r, "alert", savePushToken)
}

// POST /push/register-voip  {user_id, token, ts, sig} — VoIP push (calls / CallKit)
func handleVoIPPushRegister(w http.ResponseWriter, r *http.Request) {
	pushRegister(w, r, "voip", saveVoIPToken)
}

// ── Sending ───────────────────────────────────────────────────────────────────

// sendNotification dispatches the right push type:
//   - call offers  → VoIP push (PushKit / CallKit) if token registered,
//     else fall back to alert push
//   - messages     → alert push only
//
// The push says only "a message" or "a call": never who it is from (the
// relay doesn't know) and never any of the encrypted content.
func sendNotification(userID, callKind, hint string) {
	if apple == nil || userID == "" {
		return
	}
	// CALLS → VoIP PUSH (CallKit), messages → alert push.
	// A VoIP push wakes the app so CallKit can ring; the sealed offer then
	// arrives over the socket. Fall back to an alert push only if the user
	// has no registered VoIP token.
	// Real CALLS (audio/video/group_audio/group_video) → VoIP push (CallKit).
	// Non-call kinds like "group_invite" must NEVER go out as a VoIP/CallKit push
	// (that made "added to group" ring like an incoming call). They take the
	// normal alert-push path so sendPush can show "Added to group".
	isRealCall := callKind == "audio" || callKind == "video" ||
		callKind == "group_audio" || callKind == "group_video"
	if isRealCall {
		voipTokens := voipTokensForUser(userID)
		if len(voipTokens) > 0 {
			sendVoIPPush(userID, callKind, hint, voipTokens)
			return
		}
	}
	sendPush(userID, callKind)
}

// sendPush sends an APNs alert push (shows a notification banner + sound).
func sendPush(userID string, callKind string) {
	if apple == nil || userID == "" {
		return
	}
	tokens := tokensForUser(userID)
	if len(tokens) == 0 {
		return
	}
	for _, tok := range tokens {
		go func() { told(apple.Alert(tok, callKind), tok, deletePushToken) }()
	}
}

func told(err error, token string, forget func(string)) {
	if err == apns.ErrGone {
		forget(token)
	} else if err != nil {
		log.Printf("apns: %v", err)
	}
}

// sendVoIPPush sends a PushKit VoIP push. iOS guarantees delivery and wakes
// the app even when killed so CallKit can present a native call screen.
// The same APNs Auth Key (.p8) works for VoIP; the topic is "{bundleId}.voip".
var lastVoIP = struct {
	sync.Mutex
	at map[string]time.Time
}{at: map[string]time.Time{}}

// oneVoIPPerCall drops a second VoIP push for the same callee within a few
// seconds. Two pushes for one call made iOS present TWO CallKit screens
// (banner + full screen) and, when the app skipped the duplicate, iOS killed
// the app for an unhandled VoIP push.
func oneVoIPPerCall(userID string) bool {
	lastVoIP.Lock()
	defer lastVoIP.Unlock()
	if t, ok := lastVoIP.at[userID]; ok && time.Since(t) < 6*time.Second {
		return false
	}
	lastVoIP.at[userID] = time.Now()
	return true
}

func sendVoIPPush(userID, callKind, hint string, tokens []string) {
	if !oneVoIPPerCall(userID) || !limVoIP.allow(userID) {
		return
	}
	for _, tok := range tokens {
		go func() { told(apple.Ring(tok, callKind, hint), tok, deleteVoIPToken) }()
	}
}
