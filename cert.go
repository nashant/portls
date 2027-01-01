package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"strings"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

const (
	bundleKey   = "ca.crt" // Traefik reads the client CAs from tls.ca or ca.crt
	deviceURN   = "urn:portls:device:"
	minPassword = 8
	maxPassword = 128
)

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._'-]{0,63}$`)

// userError is a problem the person can fix. The message is shown to them.
type userError string

func (e userError) Error() string { return string(e) }

func userErrorf(format string, a ...any) error { return userError(fmt.Sprintf(format, a...)) }

// issue makes a key and a self-signed client certificate for one device.
// A TLS server sends every trusted subject to any client before it has
// authenticated, so the subject is a random ID; the name and owner go in the
// subject alternative names, which only the certificate holder sends.
func issue(name, owner string, days int, now time.Time) (*ecdsa.PrivateKey, *x509.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	id := make([]byte, 4)
	if _, err := rand.Read(id); err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 158))
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          serial.Add(serial, big.NewInt(1)), // never zero
		Subject:               pkix.Name{CommonName: "device-" + hex.EncodeToString(id)},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(time.Duration(days) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		EmailAddresses:        []string{owner},
		URIs:                  []*url.URL{{Scheme: "urn", Opaque: strings.TrimPrefix(deviceURN, "urn:") + url.PathEscape(name)}},
		SignatureAlgorithm:    x509.ECDSAWithSHA384,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return key, cert, nil
}

// toPKCS12 packs the key and certificate for import on a device.
//
// The default is AES-256 with SHA-256. Legacy is triple DES with SHA-1, for
// importers that reject the newer encryption.
func toPKCS12(key *ecdsa.PrivateKey, cert *x509.Certificate, password string, legacy bool) ([]byte, error) {
	encoder := pkcs12.Modern2023.WithIterations(100_000)
	if legacy {
		encoder = pkcs12.LegacyDES
	}
	return encoder.Encode(key, cert, nil, password)
}

// checkPassword keeps file passwords to printable ASCII. PKCS#12 importers
// disagree on how to encode anything else, so such a file may not open.
func checkPassword(password string) error {
	if len(password) < minPassword || len(password) > maxPassword {
		return userErrorf("Use a file password of %d to %d characters.", minPassword, maxPassword)
	}
	for _, c := range []byte(password) {
		if c < 0x20 || c > 0x7e {
			return userError("Use only unaccented letters, digits, spaces and common symbols in the file password.")
		}
	}
	return nil
}

// entry is one certificate in the bundle.
type entry struct {
	cert        *x509.Certificate
	fingerprint string
	name        string // the device name; empty unless isDevice
	owner       string
	isDevice    bool // issued here
}

func newEntry(cert *x509.Certificate) entry {
	sum := sha256.Sum256(cert.Raw)
	e := entry{cert: cert, fingerprint: hex.EncodeToString(sum[:])}
	for _, uri := range cert.URIs {
		if escaped, ok := strings.CutPrefix(uri.String(), deviceURN); ok {
			if name, err := url.PathUnescape(escaped); err == nil {
				e.name, e.isDevice = name, true
			}
		}
	}
	if len(cert.EmailAddresses) > 0 {
		e.owner = cert.EmailAddresses[0]
	}
	return e
}

func (e entry) expired(now time.Time) bool { return e.cert.NotAfter.Before(now) }

// parseBundle reads the certificates in a PEM bundle. It fails on a
// certificate it cannot parse, because a bundle is written back whole and a
// skipped certificate would be dropped.
func parseBundle(data []byte) ([]entry, error) {
	var entries []entry
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificate %d in the bundle: %w", len(entries)+1, err)
		}
		entries = append(entries, newEntry(cert))
	}
	if len(entries) == 0 && len(bytes.TrimSpace(data)) > 0 {
		return nil, errors.New("the bundle has content but no certificate")
	}
	return entries, nil
}

func dumpBundle(entries []entry) []byte {
	var out bytes.Buffer
	for _, e := range entries {
		out.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.cert.Raw}))
	}
	return out.Bytes()
}

// addDevice validates the request and returns the bundle with a new
// certificate appended, and that certificate's key.
func addDevice(entries []entry, name, owner string, days, maxDevices int, now time.Time) ([]entry, *ecdsa.PrivateKey, entry, error) {
	name = strings.Join(strings.Fields(name), " ")
	if !nameRE.MatchString(name) {
		return nil, nil, entry{}, userError("Use 1 to 64 letters, digits, spaces or . _ ' - for the device name, starting with a letter or digit.")
	}
	devices := 0
	for _, e := range entries {
		if !e.isDevice {
			continue
		}
		devices++
		if strings.EqualFold(e.name, name) {
			return nil, nil, entry{}, userErrorf("A device named %s is already enrolled. Revoke it first, or pick another name.", name)
		}
	}
	if devices >= maxDevices {
		return nil, nil, entry{}, userErrorf("The limit of %d devices is reached. Revoke one first.", maxDevices)
	}
	key, cert, err := issue(name, owner, days, now)
	if err != nil {
		return nil, nil, entry{}, err
	}
	added := newEntry(cert)
	return append(entries[:len(entries):len(entries)], added), key, added, nil
}

// removeDevice returns the bundle without one certificate, and that
// certificate. Only certificates issued here can be removed.
func removeDevice(entries []entry, fingerprint string) ([]entry, entry, error) {
	var remaining []entry
	var target *entry
	for i, e := range entries {
		if e.fingerprint == fingerprint {
			target = &entries[i]
			continue
		}
		remaining = append(remaining, e)
	}
	switch {
	case target == nil:
		return nil, entry{}, userError("That certificate is not in the bundle. It may already be revoked.")
	case !target.isDevice:
		return nil, entry{}, userError("That certificate was not issued here, so it cannot be revoked here.")
	case len(remaining) == 0:
		// Traefik rejects a TLSOption whose bundle is empty, and that closes its hosts.
		return nil, entry{}, userError("The bundle must keep at least one certificate. The placeholder is missing: see the README.")
	}
	return remaining, *target, nil
}
