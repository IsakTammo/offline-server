// offline-mid is the server between the phones and the relay. It runs on
// another machine than the relay.
//
// There are several, and every phone keeps to one: its GATE. People who write to
// each other keep to different ones, so no gate has both ends of a conversation
// (the app sees to that, src/services/gates.js).
//
// It sees which address a phone has, when it is connected and when packets of
// one size come and go. It can't see who the phone belongs to or who anything
// is for: that is locked to the relay's key (package wire). The relay sees that
// something is left and fetched, and never an address. Someone who controls
// several of these machines at the same time can put more together.
//
// On disk it has how Apple reaches its phones (here.go) and the marks that
// everybody gets (package marks). No address, no id, no name. It logs no
// address, time or packet.
//
//	offline-mid              the middle server, with a witness for the key log
//	offline-mid witness      only a witness: anyone can run one
//	offline-mid keys         prints the public keys the install script swaps
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme/autocert"
	"offline/apns"
)

// open: a page that is not ours may read it. There is nothing secret in it.
func open(w http.ResponseWriter) { w.Header().Set("Access-Control-Allow-Origin", "*") }

func env(name, or string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return or
}

func main() {
	log.SetFlags(0)                                // systemd has the time
	if len(os.Args) > 1 && os.Args[1] == "apple" { // for scripts/stage.sh: does Apple take our key?
		c, err := apns.FromEnv()
		if err == nil && c == nil {
			err = errors.New("no key")
		}
		if err == nil {
			err = c.Check()
		}
		if err != nil {
			log.Fatal(err)
		}
		return
	}
	dir := env("STATE_DIR", "/var/lib/offline-mid")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Fatal(err)
	}
	cert, err := ownCert(dir)
	if err != nil {
		log.Fatalf("own certificate: %v", err)
	}
	wit, err := newWitness(dir)
	if err != nil {
		log.Fatalf("witness: %v", err)
	}
	g, err := newGate(dir)
	if err != nil {
		log.Fatalf("gate: %v", err)
	}
	mode := ""
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	switch mode {
	case "keys":
		fmt.Printf("link %s\nwitness %s\ngate %s\n", certPin(cert), wit.public(), g.card(certPin(cert)))
		return
	case "witness":
		log.Printf("witness %s", wit.public())
		wit.run()
		return
	case "":
	default:
		log.Fatalf("unknown command %q", mode)
	}
	go wit.run()

	m := newMiddle(env("RELAY_LINK", ""), cert, g)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1", m.phone)
	mux.HandleFunc("/big", m.big)
	mux.HandleFunc("/keys", m.keys)
	mux.HandleFunc("/gates", m.gates)
	card := []byte(g.card(certPin(cert)))
	mux.HandleFunc("/gate", func(w http.ResponseWriter, r *http.Request) { open(w); w.Write(card) }) // for whoever signs the list (scripts/sign.html) or builds the app (scripts/pins.mjs)
	mux.HandleFunc("/witness", func(w http.ResponseWriter, r *http.Request) { open(w); wit.show(w, r) })
	mux.HandleFunc("/witness/entries", wit.showEntries)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if !m.relayUp() {
			http.Error(w, "no relay", http.StatusBadGateway)
			return
		}
		if wit.stopped() {
			http.Error(w, "the witness has stopped", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok"))
	})
	srv := &http.Server{
		Addr: env("LISTEN", ":443"), Handler: mux,
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
		ErrorLog: log.New(io.Discard, "", 0), // it would write down addresses
	}
	// The app's websocket runs on Apple's old streams, which end at TLS 1.2: with
	// 1.3 only, no iPhone gets in. So 1.2 as well, but nothing without a fresh
	// key for each connection and an authenticated cipher.
	strong := func(c *tls.Config) *tls.Config {
		c.MinVersion = tls.VersionTLS12
		c.CipherSuites = []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		}
		return c
	}
	if crt := os.Getenv("TLS_CERT"); crt != "" { // tests, or a certificate from elsewhere
		srv.TLSConfig = strong(&tls.Config{})
		log.Printf("middle server running")
		log.Fatal(srv.ListenAndServeTLS(crt, os.Getenv("TLS_KEY")))
	}
	host := env("HOST", "mix.offlineapp.org")
	_, ours, _ := strings.Cut(host, ".")
	allow := func(_ context.Context, name string) error {
		if name == host || (strings.HasSuffix(name, "."+ours) && g.oldName(name)) {
			return nil
		}
		return errors.New("not one of our names")
	}
	acme := &autocert.Manager{Prompt: autocert.AcceptTOS, HostPolicy: allow, Cache: autocert.DirCache(filepath.Join(dir, "acme"))}
	srv.TLSConfig = strong(acme.TLSConfig())
	// Why there is no certificate has to be seen somewhere, and says nothing
	// about who asked.
	get, told := srv.TLSConfig.GetCertificate, ""
	var mu sync.Mutex
	srv.TLSConfig.GetCertificate = func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		c, err := get(h)
		if h.ServerName == host {
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				told = ""
			} else if s := err.Error(); s != told {
				told = s
				log.Printf("no certificate for %s: %s", host, s)
			}
		}
		return c, err
	}
	log.Printf("middle server running as %s", host)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
