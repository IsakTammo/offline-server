// Package apns asks Apple to show a notification or to make a phone ring.
//
// It says only "a message" or "a call": never who it is from (nobody here
// knows) and never any of the encrypted content.
package apns

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	hostProd    = "https://api.push.apple.com"
	hostSandbox = "https://api.sandbox.push.apple.com"
)

type Client struct {
	key              *ecdsa.PrivateKey
	keyID, team, app string
	host             string // a stand-in for Apple, in tests
	http             *http.Client
	mu               sync.Mutex
	token            string
	at               time.Time
}

// FromEnv: APNS_KEY_PATH, APNS_KEY_ID, APNS_TEAM_ID, APNS_TOPIC. nil: not set up.
func FromEnv() (*Client, error) {
	c := &Client{keyID: os.Getenv("APNS_KEY_ID"), team: os.Getenv("APNS_TEAM_ID"), app: os.Getenv("APNS_TOPIC"), host: os.Getenv("APNS_HOST"), http: &http.Client{Timeout: 15 * time.Second}}
	path := os.Getenv("APNS_KEY_PATH")
	if path == "" || c.keyID == "" || c.team == "" || c.app == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("the key can't be read")
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("the key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("the key can't be read")
	}
	var ok bool
	if c.key, ok = k.(*ecdsa.PrivateKey); !ok {
		return nil, errors.New("the key is of another kind")
	}
	return c, nil
}

// jwt is good for an hour, and Apple wants it renewed at most every 20 minutes.
func (c *Client) jwt() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Since(c.at) < 45*time.Minute {
		return c.token, nil
	}
	enc := base64.RawURLEncoding
	now := time.Now()
	head := enc.EncodeToString([]byte(`{"alg":"ES256","kid":"` + c.keyID + `"}`))
	body := enc.EncodeToString([]byte(`{"iss":"` + c.team + `","iat":` + strconv.FormatInt(now.Unix(), 10) + `}`))
	sum := sha256.Sum256([]byte(head + "." + body))
	r, s, err := ecdsa.Sign(rand.Reader, c.key, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	c.token, c.at = head+"."+body+"."+enc.EncodeToString(sig), now
	return c.token, nil
}

// ErrGone: the app was removed from that phone.
var ErrGone = errors.New("no such phone")

// Alert shows a notification. kind: "" for a message, "group_invite", or a call
// to a phone that can't be made to ring.
func (c *Client) Alert(token, kind string) error {
	body, sound := "New message", "offline_notify.aiff"
	switch kind {
	case "audio":
		body, sound = "Incoming audio call", "offline_ring.aiff"
	case "video":
		body, sound = "Incoming video call", "offline_ring.aiff"
	case "group_audio":
		body, sound = "Incoming group call", "offline_ring.aiff"
	case "group_video":
		body, sound = "Incoming group video call", "offline_ring.aiff"
	case "group_invite":
		body = "Added to group"
	}
	p, _ := json.Marshal(map[string]any{"aps": map[string]any{"alert": map[string]string{"title": "Offline", "body": body}, "sound": sound, "badge": 1}})
	return c.send(token, p, "alert", false)
}

// Ring makes the phone show a call. No caller id or name: the app learns who it
// is from the sealed offer. hint is a one-time tag that only the phone can turn
// into a name.
func (c *Client) Ring(token, kind, hint string) error {
	m := map[string]string{"caller_id": "", "call_kind": kind, "caller_name": "Offline"}
	if hint != "" {
		m["caller_hint"] = hint
	}
	p, _ := json.Marshal(m)
	return c.send(token, p, "voip", false)
}

// Check asks Apple about a phone that does not exist: does it take our key, for
// this app, for notifications and for calls? Nobody gets anything.
func (c *Client) Check() error {
	nobody := strings.Repeat("0", 64)
	if err := c.Alert(nobody, ""); err != ErrGone {
		return err
	}
	if err := c.Ring(nobody, "audio", ""); err != ErrGone {
		return err
	}
	return nil
}

func (c *Client) send(token string, payload []byte, kind string, sandbox bool) error {
	jwt, err := c.jwt()
	if err != nil {
		return err
	}
	host, topic := hostProd, c.app
	if sandbox {
		host = hostSandbox
	}
	if c.host != "" {
		host = c.host
	}
	if kind == "voip" {
		topic += ".voip"
	}
	req, err := http.NewRequest(http.MethodPost, host+"/3/device/"+token, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	for k, v := range map[string]string{"authorization": "bearer " + jwt, "content-type": "application/json", "apns-priority": "10", "apns-topic": topic, "apns-push-type": kind} {
		req.Header.Set(k, v)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return errors.New("no answer from Apple")
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusOK {
		return nil
	}
	var why struct {
		Reason string `json:"reason"`
	}
	json.NewDecoder(res.Body).Decode(&why)
	switch {
	case res.StatusCode == http.StatusBadRequest && why.Reason == "BadDeviceToken" && !sandbox:
		return c.send(token, payload, kind, true)
	case why.Reason == "BadDeviceToken" || why.Reason == "Unregistered" || why.Reason == "DeviceTokenNotForTopic":
		return ErrGone
	}
	return errors.New("Apple says " + strconv.Itoa(res.StatusCode) + " " + why.Reason)
}
