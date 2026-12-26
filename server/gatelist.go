package main

// THE LIST OF GATES that the phones go by. An app is built with the gates there
// are on that day. When there are more, fewer or others, it need not be built
// again: it gets this list, by way of the gate it has.
//
//	{"body": "{\"v\": 3, \"relay\": …, \"needed\": 1, \"witnesses\": […],
//	           \"gates\": [{\"id\", \"host\", \"turn\", \"by\", \"key\", \"closing\"}, …]}",
//	 "sig": …}
//
// No server can make one. It is signed with a key that is on none of them (the
// owner's own computer does it, with scripts/sign.html in the app's repository), and whose public half is in
// the app. We only hand it on, to all gates, and those to all phones: the same
// one for everybody. A list with a lower number than the last is not taken by
// any phone, so nobody can take them back to an old one.
//
// scripts/gates.sh puts it in KEYS_DIR/gates.signed. We look now and then
// whether it is another. The weekly key list (mixkeys.go) says which number it
// has, so a gate that keeps it from its phones is found out.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	gateListLabel = "offline-gates-v1\n"
	gateListMost  = 256 << 10
	gateListLook  = 5 * time.Second
)

var gateList struct {
	sync.Mutex
	at     time.Time
	raw    []byte
	v      int
	needed int
}

// witnessesNeeded: how many witnesses have to sign the key log.
func witnessesNeeded() int {
	gateList.Lock()
	defer gateList.Unlock()
	return max(1, gateList.needed)
}

// listKey is the public half of the owner's key, if it is known here. The phones
// have their own copy: this one only keeps us from handing out nonsense.
func listKey() ed25519.PublicKey {
	b, _ := os.ReadFile(filepath.Join(relayKeys.dir, "list.pub"))
	k, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if len(k) != ed25519.PublicKeySize {
		return nil
	}
	return k
}

func checkGateList(raw []byte, key ed25519.PublicKey) (v, needed int, err error) {
	var s signedList
	var l struct {
		V      int    `json:"v"`
		Relay  string `json:"relay"`
		Needed int    `json:"needed"`
		Gates  []struct {
			ID int `json:"id"`
		} `json:"gates"`
	}
	if len(raw) > gateListMost || json.Unmarshal(raw, &s) != nil || json.Unmarshal([]byte(s.Body), &l) != nil {
		return 0, 0, errors.New("it can't be read")
	}
	if key == nil || !ed25519.Verify(key, []byte(gateListLabel+s.Body), s.Sig) {
		return 0, 0, errors.New("it is not signed with the owner's key")
	}
	if l.Relay != b64(relayPublic()) {
		return 0, 0, errors.New("it is for another relay")
	}
	if l.V < 1 || len(l.Gates) == 0 {
		return 0, 0, errors.New("it is empty")
	}
	return l.V, l.Needed, nil
}

// readGateList: true when there is a new one.
func readGateList() bool {
	name := filepath.Join(relayKeys.dir, "gates.signed")
	s, err := os.Stat(name)
	if err != nil {
		return false
	}
	gateList.Lock()
	defer gateList.Unlock()
	if s.ModTime().Equal(gateList.at) {
		return false
	}
	gateList.at = s.ModTime()
	b, err := os.ReadFile(name)
	if err != nil {
		return false
	}
	v, needed, err := checkGateList(b, listKey())
	if err != nil {
		log.Printf("the list of gates is not used: %v", err)
		return false
	}
	if v <= gateList.v {
		return false
	}
	gateList.raw, gateList.v, gateList.needed = b, v, needed
	log.Printf("list of gates %d", v)
	return true
}

func currentGateList() ([]byte, int) {
	gateList.Lock()
	defer gateList.Unlock()
	return gateList.raw, gateList.v
}

func initGateList() {
	if relayKeys.dir == "" {
		return
	}
	if readGateList() {
		turnWeek(time.Now())
	}
	go func() {
		about := string(aboutGates())
		for {
			time.Sleep(gateListLook)
			if now := string(aboutGates()); now != about {
				about = now
				closeUnknown()
				toGates('A', []byte(now))
			}
			if !readGateList() {
				continue
			}
			if err := turnWeek(time.Now()); err != nil {
				log.Printf("weekly keys: %v", err)
			}
			raw, _ := currentGateList()
			toGates('L', raw)
		}
	}()
}

func toGates(what byte, b []byte) {
	gateConns.Lock()
	defer gateConns.Unlock()
	for g := range gateConns.all {
		go g.write(websocket.TextMessage, append([]byte{what}, b...))
	}
}

// handleNextList: the list that waits for the owner to sign it. They look at it
// with scripts/sign.html on a computer of their own.
func handleNextList(w http.ResponseWriter, r *http.Request) {
	b, err := os.ReadFile(filepath.Join(relayKeys.dir, "gates.next"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Write(b)
}

// handleGateList: for whoever signs the next one or builds the app (scripts/pins.mjs).
func handleGateList(w http.ResponseWriter, r *http.Request) {
	raw, _ := currentGateList()
	if raw == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Write(raw)
}
