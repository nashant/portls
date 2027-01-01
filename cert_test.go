package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

func TestIssueFields(t *testing.T) {
	now := time.Now()
	key, cert, err := issue("Kitchen tablet", testUser, 730, now)
	if err != nil {
		t.Fatal(err)
	}
	if key.Curve != elliptic.P384() {
		t.Errorf("curve = %s, want P-384", key.Curve.Params().Name)
	}
	if cert.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		t.Errorf("signature = %s, want ECDSA-SHA384", cert.SignatureAlgorithm)
	}
	if cert.Subject.String() != cert.Issuer.String() {
		t.Errorf("issuer %q differs from subject %q", cert.Issuer, cert.Subject)
	}
	// The subject is sent to unauthenticated clients, so it must not name the device or owner.
	if subject := cert.Subject.String(); !regexp.MustCompile(`^CN=device-[0-9a-f]{8}$`).MatchString(subject) {
		t.Errorf("subject = %q, want only a random ID", subject)
	}
	if cert.IsCA || !cert.BasicConstraintsValid {
		t.Errorf("basic constraints: IsCA=%v valid=%v, want a non-CA certificate", cert.IsCA, cert.BasicConstraintsValid)
	}
	if cert.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("key usage = %v, want digital signature only", cert.KeyUsage)
	}
	if !slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
		t.Errorf("extended key usage = %v, want client auth only", cert.ExtKeyUsage)
	}
	if got, want := cert.NotAfter.Sub(cert.NotBefore), 730*24*time.Hour+5*time.Minute; got != want {
		t.Errorf("lifetime = %s, want %s", got, want)
	}
	if cert.SerialNumber.Sign() <= 0 {
		t.Errorf("serial = %s, want a positive number", cert.SerialNumber)
	}
	e := newEntry(cert)
	if e.name != "Kitchen tablet" || e.owner != testUser || !e.isDevice {
		t.Errorf("entry = %q by %q device=%v, want the name and owner back", e.name, e.owner, e.isDevice)
	}
	if e.expired(now) || !e.expired(now.Add(731*24*time.Hour)) {
		t.Error("expired() does not follow the certificate's lifetime")
	}
}

func TestIssueKeepsAwkwardNames(t *testing.T) {
	for _, name := range []string{"Dad's phone", "a.b_c-d", "100% mine", "Pixel 9 (work)"} {
		_, cert, err := issue(name, testUser, 1, time.Now())
		if err != nil {
			t.Fatalf("%q: %v", name, err)
		}
		if got := newEntry(cert).name; got != name {
			t.Errorf("name %q came back as %q", name, got)
		}
	}
}

func TestPKCS12RoundTrip(t *testing.T) {
	key, cert, err := issue("Phone", testUser, 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, legacy := range []bool{false, true} {
		data, err := toPKCS12(key, cert, testPassword, legacy)
		if err != nil {
			t.Fatalf("legacy=%v: %v", legacy, err)
		}
		gotKey, gotCert, err := pkcs12.Decode(data, testPassword)
		if err != nil {
			t.Fatalf("legacy=%v: decode: %v", legacy, err)
		}
		if !gotCert.Equal(cert) {
			t.Errorf("legacy=%v: the file holds another certificate", legacy)
		}
		if decoded, ok := gotKey.(*ecdsa.PrivateKey); !ok || !decoded.Equal(key) {
			t.Errorf("legacy=%v: the file holds another key", legacy)
		}
		if _, _, err := pkcs12.Decode(data, "wrong-password"); !errors.Is(err, pkcs12.ErrIncorrectPassword) {
			t.Errorf("legacy=%v: wrong password gave %v, want ErrIncorrectPassword", legacy, err)
		}
	}
}

func TestCheckPassword(t *testing.T) {
	for password, ok := range map[string]bool{
		testPassword:             true,
		"with space & symbols!~": true,
		"short":                  false,
		strings.Repeat("a", 129): false,
		"pässwörd-long":          false,
		"tab\tin-the-middle":     false,
	} {
		err := checkPassword(password)
		var problem userError
		if ok && err != nil {
			t.Errorf("%q refused: %v", password, err)
		}
		if !ok && !errors.As(err, &problem) {
			t.Errorf("%q gave %v, want a userError", password, err)
		}
	}
}

func TestBundleRoundTripKeepsForeignEntries(t *testing.T) {
	entries := mustParse(t, placeholderBundle(t))
	if len(entries) != 1 || entries[0].isDevice || !entries[0].expired(time.Now()) {
		t.Fatalf("placeholder parsed as %+v", entries)
	}
	entries, _, added, err := addDevice(entries, "Phone", testUser, 1, 50, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	again := mustParse(t, dumpBundle(entries))
	if !slices.Equal(fingerprints(again), fingerprints(entries)) {
		t.Errorf("round trip changed the bundle: %v != %v", fingerprints(again), fingerprints(entries))
	}
	if !again[1].cert.Equal(added.cert) {
		t.Error("the added certificate did not survive the round trip")
	}
	for _, empty := range []string{"", " \n"} {
		if got := mustParse(t, []byte(empty)); len(got) != 0 {
			t.Errorf("%q parsed as %d entries", empty, len(got))
		}
	}
}

func TestParseBundleRefusesWhatItCannotKeep(t *testing.T) {
	good := placeholderBundle(t)
	notACertificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not DER")})
	otherBlock := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: []byte("ignored")})
	for name, bundle := range map[string][]byte{
		"text only":          []byte("hello"),
		"body is not base64": []byte("-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n"),
		"body is not DER":    slices.Concat(good, notACertificate),
		"only other blocks":  otherBlock,
	} {
		if entries, err := parseBundle(bundle); err == nil {
			t.Errorf("%s: parsed as %d entries, want an error", name, len(entries))
		}
	}
	// Traefik skips blocks that are not certificates, so dropping them changes nothing.
	if got := mustParse(t, slices.Concat(otherBlock, good)); len(got) != 1 {
		t.Errorf("a bundle with another block parsed as %d entries, want 1", len(got))
	}
}

func TestAddDeviceRules(t *testing.T) {
	now := time.Now()
	entries := mustParse(t, placeholderBundle(t))
	entries, _, added, err := addDevice(entries, "  My   Phone ", testUser, 1, 2, now)
	if err != nil {
		t.Fatal(err)
	}
	if added.name != "My Phone" {
		t.Errorf("name = %q, want spaces collapsed", added.name)
	}
	var problem userError
	for _, bad := range []string{"", " ", "-phone", strings.Repeat("a", 65), "<script>", "tab\tname/x", "naïve"} {
		if _, _, _, err := addDevice(entries, bad, testUser, 1, 2, now); !errors.As(err, &problem) {
			t.Errorf("name %q gave %v, want a userError", bad, err)
		}
	}
	if _, _, _, err := addDevice(entries, "my phone", testUser, 1, 2, now); err == nil || !strings.Contains(err.Error(), "already enrolled") {
		t.Errorf("duplicate name gave %v", err)
	}
	before := len(entries)
	grown, _, _, err := addDevice(entries, "Laptop", testUser, 1, 2, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != before {
		t.Error("addDevice changed the slice it was given")
	}
	if _, _, _, err := addDevice(grown, "Watch", testUser, 1, 2, now); err == nil || !strings.Contains(err.Error(), "limit of 2") {
		t.Errorf("a third device gave %v, want the limit", err)
	}
}

func TestRemoveDeviceRules(t *testing.T) {
	entries := mustParse(t, placeholderBundle(t))
	entries, _, _, err := addDevice(entries, "Phone", testUser, 1, 50, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := removeDevice(entries, strings.Repeat("00", 32)); err == nil || !strings.Contains(err.Error(), "not in the bundle") {
		t.Errorf("unknown fingerprint gave %v", err)
	}
	if _, _, err := removeDevice(entries, entries[0].fingerprint); err == nil || !strings.Contains(err.Error(), "not issued here") {
		t.Errorf("removing the placeholder gave %v", err)
	}
	remaining, removed, err := removeDevice(entries, entries[1].fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if removed.name != "Phone" || !slices.Equal(fingerprints(remaining), []string{entries[0].fingerprint}) {
		t.Errorf("removed %q, left %v", removed.name, fingerprints(remaining))
	}
	// Without the placeholder, the last device cannot be removed: the bundle would be empty.
	if _, _, err := removeDevice(entries[1:], entries[1].fingerprint); err == nil || !strings.Contains(err.Error(), "at least one") {
		t.Errorf("emptying the bundle gave %v", err)
	}
}

// A bundle is written back whole, so parsing then dumping must lose nothing.
func FuzzParseBundle(f *testing.F) {
	f.Add(placeholderBundle(f))
	f.Add([]byte(""))
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		entries, err := parseBundle(data)
		if err != nil {
			return
		}
		again, err := parseBundle(dumpBundle(entries))
		if err != nil {
			t.Fatalf("a dumped bundle does not parse: %v", err)
		}
		if !slices.Equal(fingerprints(again), fingerprints(entries)) {
			t.Fatalf("round trip changed the bundle: %v != %v", fingerprints(again), fingerprints(entries))
		}
	})
}
