package main

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"strings"

	"offline/wire"
)

func ownCert(dir string) (tls.Certificate, error) { return wire.OwnCert(dir, "offline-mid") }

func certPin(c tls.Certificate) string {
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return ""
	}
	return wire.Pin(leaf)
}

func relayPins() []string { return []string{strings.TrimSpace(os.Getenv("RELAY_PIN"))} }
