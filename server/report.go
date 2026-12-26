package main

// Reporting someone for spam or abuse.

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"time"
)

var limReport = newLimiter(10.0/60, 10) // reports per IP

const (
	reportOnce = 24 * time.Hour // one person counts once a day per reported id
	reportKeep = "90 days"      // after the last report
)

// reportSeen makes a person count once a day. Memory only: who reported whom
// is never written to disk.
var reportSeen = struct {
	sync.Mutex
	at map[string]time.Time
}{at: map[string]time.Time{}}

// POST /report {user_id, reported_id, ts, sig}
//
// The phone sends the id it wants to report and nothing from the chat: no
// messages, no reason, no names. The server keeps the reported id, how many
// times it was reported and the dates.
//
// Signed: offline-report-v1|<user_id>|<reported_id>|<ts>.
func handleReport(w http.ResponseWriter, r *http.Request) {
	setCORS(w)
	if r.Method == "OPTIONS" {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if !ipAllows(limReport, r) {
		tooMany(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	var req struct {
		UserID     string `json:"user_id"`
		ReportedID string `json:"reported_id"`
		Ts         int64  `json:"ts"`
		Sig        string `json:"sig"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.UserID == "" || req.ReportedID == "" ||
		len(req.ReportedID) > 64 || req.UserID == req.ReportedID || !fresh(req.Ts) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	msg := "offline-report-v1|" + req.UserID + "|" + req.ReportedID + "|" + strconv.FormatInt(req.Ts, 10)
	if !verifyUser(r.Context(), req.UserID, msg, req.Sig) {
		http.Error(w, "bad signature", http.StatusForbidden)
		return
	}
	pair := req.UserID + "|" + req.ReportedID
	if firstReport(pair) {
		if err := addReport(r.Context(), req.ReportedID); err != nil {
			forgetReport(pair)
			http.Error(w, "db error", http.StatusInternalServerError)
			return
		}
	}
	w.Write([]byte(`{"ok":true}`))
}

func firstReport(pair string) bool {
	reportSeen.Lock()
	defer reportSeen.Unlock()
	if at, ok := reportSeen.at[pair]; ok && time.Since(at) < reportOnce {
		return false
	}
	reportSeen.at[pair] = time.Now()
	return true
}

func forgetReport(pair string) {
	reportSeen.Lock()
	delete(reportSeen.at, pair)
	reportSeen.Unlock()
}

func sweepReports() {
	reportSeen.Lock()
	defer reportSeen.Unlock()
	for pair, at := range reportSeen.at {
		if time.Since(at) >= reportOnce {
			delete(reportSeen.at, pair)
		}
	}
}

// addReport counts a report for an id that exists; anything else is ignored.
func addReport(ctx context.Context, id string) error {
	_, err := db.Exec(ctx, `INSERT INTO reports (reported_id) SELECT id FROM users WHERE id = $1
		ON CONFLICT (reported_id) DO UPDATE SET count = reports.count + 1, last_at = NOW()`, id)
	return err
}
