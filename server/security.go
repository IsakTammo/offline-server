package main

// Request authentication and rate limits.
//
// Every write that is tied to an id (opening a socket, registering a push
// token, publishing keys) must be signed with that id's identity key, the
// P-256 key stored at /register. Signatures are ECDSA over SHA-256 of a
// context string, as 64 raw bytes (r||s), base64.

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var errBadSig = errors.New("bad signature")

// identityKey loads the P-256 identity key registered for userID.
func identityKey(ctx context.Context, userID string) (*ecdsa.PublicKey, error) {
	if userID == "" || len(userID) > 64 {
		return nil, errBadSig
	}
	var der []byte
	if err := db.QueryRow(ctx, `SELECT identity_key FROM users WHERE id = $1`, userID).Scan(&der); err != nil {
		return nil, err
	}
	pubAny, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	pub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok {
		return nil, errBadSig
	}
	return pub, nil
}

func verifyWith(pub *ecdsa.PublicKey, msg, sigB64 string) bool {
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != 64 || pub == nil {
		return false
	}
	h := sha256.Sum256([]byte(msg))
	return ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

// verifyUser checks that sig is userID's identity-key signature over msg.
func verifyUser(ctx context.Context, userID, msg, sigB64 string) bool {
	pub, err := identityKey(ctx, userID)
	if err != nil {
		return false
	}
	return verifyWith(pub, msg, sigB64)
}

// fresh reports whether a signed timestamp is within 10 minutes of now.
func fresh(ts int64) bool {
	d := time.Now().Unix() - ts
	return d < 600 && d > -600
}

// ── Rate limits ──────────────────────────────────────────────────────────────
// Token buckets keyed by client IP (or recipient id). Idle buckets are
// dropped by a janitor so the maps stay small.

type bucket struct {
	tokens float64
	last   time.Time
}

type limiter struct {
	mu    sync.Mutex
	rate  float64 // tokens per second
	burst float64
	m     map[string]*bucket

	purged time.Time
}

const limiterMax = 200000

func newLimiter(perSecond, burst float64) *limiter {
	l := &limiter{rate: perSecond, burst: burst, m: map[string]*bucket{}}
	allLimiters = append(allLimiters, l)
	return l
}

func (l *limiter) allow(key string) bool { return l.allowN(key, 1) }

// allowN takes n tokens (e.g. bytes) at once.
func (l *limiter) allowN(key string, n float64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	b := l.m[key]
	if b == nil {
		if len(l.m) >= limiterMax {
			// A flood of made-up keys must not shut out real ones: first drop
			// every bucket that is full again, since those limit nobody.
			if now.Sub(l.purged) < time.Second {
				return false
			}
			l.purged = now
			l.dropFull(now)
			if len(l.m) >= limiterMax {
				return false
			}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.m[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < n {
		return false
	}
	b.tokens -= n
	return true
}

func (l *limiter) sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dropFull(time.Now())
}

// dropFull forgets every bucket that has filled up again. One that has not is
// kept, however long ago it was used: a slow limit would otherwise start over.
func (l *limiter) dropFull(now time.Time) {
	for k, b := range l.m {
		if b.tokens+now.Sub(b.last).Seconds()*l.rate >= l.burst {
			delete(l.m, k)
		}
	}
}

var allLimiters []*limiter

var (
	limRegister  = newLimiter(5.0/60, 10)      // new identities per IP
	limIdentity  = newLimiter(20, 120)         // key lookups per IP
	limPrekey    = newLimiter(1, 30)           // one-time prekeys fetched per IP
	limPrekeyTo  = newLimiter(30.0/60, 60)     // one-time prekeys handed out per user
	limSend      = newLimiter(60, 600)         // sealed messages per IP (video = many pieces)
	limSendTo    = newLimiter(100, 1500)       // messages per recipient, from people who have the delivery key
	limWS        = newLimiter(1, 20)           // socket opens per IP
	limKeys      = newLimiter(10.0/60, 20)     // key uploads per IP
	limPush      = newLimiter(10.0/60, 20)     // push registrations per IP
	limVoIP      = newLimiter(10.0/60, 10)     // VoIP pushes per recipient
	limFromUser  = newLimiter(60, 600)         // messages per signed-in sender
	limCallFrom  = newLimiter(1, 60)           // rings started per signed-in sender (a group call rings everyone in it)
	limAccess    = newLimiter(10.0/60, 10)     // delivery-key updates per IP
	limBytesIP   = newLimiter(20<<20, 200<<20) // bytes per second per IP (anonymous)
	limBytesFrom = newLimiter(20<<20, 200<<20) // bytes per second per signed-in sender
)

// "Cold" = sent over the signed-in socket, without the recipient's delivery
// key: someone new, or anyone who has got hold of an id. All of them together
// have a share of their own, so they cannot use up what the recipient's
// friends need (room in the queue, wake-ups for calls).
var (
	limColdTo     = newLimiter(100, 1500)          // messages per recipient
	limColdPair   = newLimiter(30, 600)            // messages per sender and recipient
	limColdQueue  = newLimiter(200.0/3600, 1000)   // of those, kept for a phone that is off (queueCap is 5000)
	limColdBytes  = newLimiter(5<<20/3600, 40<<20) // the same in bytes (queueBytesCap is 200 MB)
	limColdRing   = newLimiter(6.0/60, 6)          // wake-ups for a call (all callers together: limVoIP)
	limColdReplay = newLimiter(4<<20, 64<<20)      // bytes of call signals kept in memory, whole server
)

func tooMany(w http.ResponseWriter) {
	http.Error(w, "slow down", http.StatusTooManyRequests)
}

// diskLow is set when the disk is nearly full: then nothing new is queued
// (live delivery still works), so a flood can't take the database down.
var diskLow atomic.Bool

func checkDisk() {
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil {
		diskLow.Store(st.Bavail*uint64(st.Bsize) < 2<<30)
	}
}

// janitor keeps the in-memory maps bounded: idle rate-limit buckets, stale
// foreground marks, expired call-signal replays and old VoIP dedupe entries.
func janitor() {
	for {
		time.Sleep(time.Minute)
		checkDisk()
		checkMediaDisk()
		for _, l := range allLimiters {
			l.sweep()
		}
		sweepReports()
		kickRemoved()
		foregroundMu.Lock()
		for id, at := range foregroundAt {
			if time.Since(at) > foregroundTTL {
				delete(foregroundAt, id)
			}
		}
		foregroundMu.Unlock()
		recentCallMu.Lock()
		for id, list := range recentCall {
			keep := list[:0]
			for _, e := range list {
				if time.Since(e.at) < recentCallTTL {
					keep = append(keep, e)
				}
			}
			if len(keep) == 0 {
				delete(recentCall, id)
			} else {
				recentCall[id] = keep
			}
		}
		recentCallMu.Unlock()
		lastVoIP.Lock()
		for id, at := range lastVoIP.at {
			if time.Since(at) > time.Minute {
				delete(lastVoIP.at, id)
			}
		}
		lastVoIP.Unlock()
	}
}

// ── Delivery keys (anonymous sending) ───────────────────────────────────────

// accessOK: the sender knows the recipient's delivery key.
func accessOK(ctx context.Context, toID, accessB64 string) bool {
	key, err := base64.StdEncoding.DecodeString(accessB64)
	if err != nil || len(key) != 16 {
		return false
	}
	var stored []byte
	if err := db.QueryRow(ctx, `SELECT access_hash FROM users WHERE id = $1`, toID).Scan(&stored); err != nil || len(stored) != 32 {
		return false
	}
	h := sha256.Sum256(key)
	return subtle.ConstantTimeCompare(h[:], stored) == 1
}

// POST /access {user_id, access_hash, ts, sig} - set the hash of our delivery
// key. Signed: offline-access-v1|<user_id>|<access_hash>|<ts>.
func handleAccess(w http.ResponseWriter, r *http.Request) {
	setCORS(w)
	if r.Method == "OPTIONS" {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if !ipAllows(limAccess, r) {
		tooMany(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	var req struct {
		UserID     string `json:"user_id"`
		AccessHash string `json:"access_hash"`
		Ts         int64  `json:"ts"`
		Sig        string `json:"sig"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.UserID == "" {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	hash, err := base64.StdEncoding.DecodeString(req.AccessHash)
	if err != nil || len(hash) != 32 || !fresh(req.Ts) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	msg := "offline-access-v1|" + req.UserID + "|" + req.AccessHash + "|" + strconv.FormatInt(req.Ts, 10)
	if !verifyUser(r.Context(), req.UserID, msg, req.Sig) {
		http.Error(w, "bad signature", http.StatusForbidden)
		return
	}
	if _, err := db.Exec(r.Context(), `UPDATE users SET access_hash = $2 WHERE id = $1`, req.UserID, hash); err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	w.Write([]byte(`{"ok":true}`))
}
