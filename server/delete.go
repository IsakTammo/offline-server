package main

// Deleting an identity.

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

var limDelete = newLimiter(10.0/60, 10) // account deletions per IP

// POST /delete-account {user_id, scope, tokens, ts, sig}
//
//	scope "account": delete the id and everything stored with it.
//	scope "phone":   forget only the push tokens listed (this phone's); the
//	                 id lives on, on another phone.
//	scope "auto":    forget those tokens, and delete the account too unless
//	                 another phone is still registered for it (auto-wipe on an
//	                 old phone must not delete the account from the new one).
//
// Signed: offline-delete-v1|<user_id>|<scope>|<tokens, comma separated>|<ts>.
// The signature has no age limit: the phone erases its keys at once, so a
// request made without internet is stored signed and sent when it is back.
// Ids are never reused, so an old request can only repeat what its owner did.
func handleDeleteAccount(w http.ResponseWriter, r *http.Request) {
	setCORS(w)
	if r.Method == "OPTIONS" {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if !ipAllows(limDelete, r) {
		tooMany(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var req struct {
		UserID string   `json:"user_id"`
		Scope  string   `json:"scope"`
		Tokens []string `json:"tokens"`
		Ts     int64    `json:"ts"`
		Sig    string   `json:"sig"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.UserID == "" || len(req.Tokens) > 4 ||
		(req.Scope != "account" && req.Scope != "phone" && req.Scope != "auto") || req.Ts > time.Now().Unix()+600 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	var known bool
	if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)`, req.UserID).Scan(&known); err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	if !known {
		// JSON, so the app can tell "already gone" from a missing web route.
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":"unknown id"}`))
		return
	}
	msg := "offline-delete-v1|" + req.UserID + "|" + req.Scope + "|" + strings.Join(req.Tokens, ",") + "|" + strconv.FormatInt(req.Ts, 10)
	if !verifyUser(ctx, req.UserID, msg, req.Sig) {
		http.Error(w, "bad signature", http.StatusForbidden)
		return
	}
	deleted, err := deleteAccount(ctx, req.UserID, req.Scope, req.Tokens)
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	if deleted {
		forgetInMemory(req.UserID)
	}
	json.NewEncoder(w).Encode(map[string]bool{"ok": true, "deleted": deleted})
}

func deleteAccount(ctx context.Context, userID, scope string, tokens []string) (bool, error) {
	tx, err := db.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	if scope != "account" {
		for _, t := range tokens {
			for _, q := range []string{
				`DELETE FROM push_tokens WHERE user_id = $1 AND token = $2`,
				`DELETE FROM voip_push_tokens WHERE user_id = $1 AND token = $2`,
				`DELETE FROM wakeboxes WHERE user_id = $1 AND encode(wid, 'hex') = $2`,
			} {
				if _, err := tx.Exec(ctx, q, userID, t); err != nil {
					return false, err
				}
			}
		}
		keep := scope == "phone"
		if !keep {
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM push_tokens WHERE user_id = $1)
				OR EXISTS (SELECT 1 FROM voip_push_tokens WHERE user_id = $1)
				OR EXISTS (SELECT 1 FROM wakeboxes WHERE user_id = $1)`, userID).Scan(&keep); err != nil {
				return false, err
			}
		}
		if keep {
			forgetWakebox(userID)
			personChanged(userID)
			return false, tx.Commit(ctx)
		}
	}
	for _, q := range []string{
		`DELETE FROM message_queue WHERE to_id = $1`,
		`DELETE FROM push_tokens WHERE user_id = $1`,
		`DELETE FROM voip_push_tokens WHERE user_id = $1`,
		`DELETE FROM prekeys WHERE user_id = $1`,
		`DELETE FROM reports WHERE reported_id = $1`,
		`DELETE FROM users WHERE id = $1`,
	} {
		if _, err := tx.Exec(ctx, q, userID); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	removeMedia(ctx, `DELETE FROM media_parts WHERE owner = $1 RETURNING id`, userID)
	return true, nil
}

// forgetInMemory closes the id's sockets and drops what RAM holds about it.
func forgetInMemory(userID string) {
	clientsMu.Lock()
	for _, c := range clients[userID] {
		if c.Conn != nil {
			c.Conn.Close()
		}
	}
	delete(clients, userID)
	clientsMu.Unlock()
	foregroundMu.Lock()
	delete(foregroundAt, userID)
	foregroundMu.Unlock()
	forgetWakebox(userID)
	personGone(userID)
	recentCallMu.Lock()
	delete(recentCall, userID)
	recentCallMu.Unlock()
}

// kickRemoved closes the sockets of ids that are no longer in the database: an
// id removed by the operator (scripts/remove_user.sh) while it was online.
func kickRemoved() {
	clientsMu.RLock()
	online := make([]string, 0, len(clients))
	for id := range clients {
		online = append(online, id)
	}
	clientsMu.RUnlock()
	if len(online) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows, err := db.Query(ctx, `SELECT o.id FROM unnest($1::text[]) AS o(id)
		WHERE NOT EXISTS (SELECT 1 FROM users WHERE users.id = o.id)`, online)
	if err != nil {
		return
	}
	defer rows.Close()
	var gone []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			gone = append(gone, id)
		}
	}
	for _, id := range gone {
		forgetInMemory(id)
	}
}
