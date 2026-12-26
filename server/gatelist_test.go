package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"offline/wire"
)

func TestGateList(t *testing.T) {
	testKeys(t)
	pub, sec, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	relayKeys.dir = t.TempDir()
	defer func() { relayKeys.dir = "" }()
	put := func(name, s string) {
		if err := os.WriteFile(filepath.Join(relayKeys.dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		os.Chtimes(filepath.Join(relayKeys.dir, name), time.Now(), time.Now().Add(time.Duration(len(s))*time.Millisecond))
	}
	make := func(key ed25519.PrivateKey, relay string, v int) string {
		body, _ := json.Marshal(map[string]any{"v": v, "relay": relay, "gates": []map[string]any{{"id": 1}}})
		out, _ := json.Marshal(signedList{Body: string(body), Sig: ed25519.Sign(key, append([]byte(gateListLabel), body...))})
		return string(out)
	}
	ours := b64(relayPublic())
	put("gates.signed", make(sec, ours, 1))
	if readGateList() {
		t.Fatal("a list is taken without a key to check it with")
	}
	put("list.pub", b64(pub)+"\n")
	for what, s := range map[string]string{"another key": make(other, ours, 1), "another relay": make(sec, b64(pub), 1), "changed": strings.Replace(make(sec, ours, 1), `\"v\":1`, `\"v\":9`, 1), "rubbish": "{", "no number": make(sec, ours, 0)} {
		put("gates.signed", s)
		if readGateList() {
			t.Fatal("taken:", what)
		}
	}
	put("gates.signed", make(sec, ours, 12))
	if !readGateList() {
		t.Fatal("a good one is not taken")
	}
	if err := turnWeek(time.Now()); err != nil {
		t.Fatal(err)
	}
	var s signedList
	var l wire.KeyList
	json.Unmarshal(currentKeyList(), &s)
	if json.Unmarshal([]byte(s.Body), &l) != nil || l.List != 12 {
		t.Fatal("the weekly keys do not say which list there is:", l.List)
	}
	put("gates.signed", make(sec, ours, 3))
	if readGateList() {
		t.Fatal("back to an old one")
	}
	if _, v := currentGateList(); v != 12 {
		t.Fatal(v)
	}
}

func TestAboutGates(t *testing.T) {
	name := filepath.Join(t.TempDir(), "gates.json")
	t.Setenv("GATES", name)
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	kem, _ := mlkem.GenerateKey768()
	key, _ := json.Marshal(wire.KeyList{ID: 1, X25519: x.PublicKey().Bytes(), MLKEM768: kem.EncapsulationKey().Bytes()})
	card := func(id int, more string) string {
		return fmt.Sprintf(`{"id":%d,"pin":"p%d","key":%s%s}`, id, id, key, more)
	}
	put := func(s string, at time.Time) {
		os.WriteFile(name, []byte(s), 0o600)
		os.Chtimes(name, at, at)
	}
	now := time.Now()
	put("["+card(1, `,"ip":"10.0.0.1","host":"a.sim"`)+","+card(2, `,"ip":"10.0.0.2","host":"b.sim","gone":true`)+"]", now)
	if g := gates(); len(g) != 1 || g[0].ID != 1 || gateKey(2) != nil || gateByPin("p2") != 0 {
		t.Fatal("a gate that is gone still counts")
	}
	if s := string(aboutGates()); s != `{"peers":["10.0.0.1"],"names":["b.sim"]}` {
		t.Fatal(s)
	}
	put("rubbish", now.Add(time.Second))
	if len(gates()) != 1 {
		t.Fatal("a broken file, and the gates are gone")
	}
}
