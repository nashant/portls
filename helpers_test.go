package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"sync"
	"testing"
	"time"
)

const (
	testOrigin   = "https://portls.example"
	testUser     = "person@example.com"
	testPassword = "correct-horse"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// placeholder is an expired certificate with no client usage, like the one a
// deployment seeds the bundle with.
func placeholder(t testing.TB) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	return selfSigned(t, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "placeholder"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(86400, 0),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
}

func selfSigned(t testing.TB, template *x509.Certificate) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

func placeholderBundle(t testing.TB) []byte {
	t.Helper()
	_, cert := placeholder(t)
	return dumpBundle([]entry{newEntry(cert)})
}

func mustParse(t testing.TB, bundle []byte) []entry {
	t.Helper()
	entries, err := parseBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func fingerprints(entries []entry) []string {
	var out []string
	for _, e := range entries {
		out = append(out, e.fingerprint)
	}
	return out
}

// fakeStore is a bundle in memory with the API's stale-write refusal.
type fakeStore struct {
	mu        sync.Mutex
	bundle    []byte
	version   int
	conflicts int // writes to refuse as if another writer got in first
	fail      bool
	writes    int
}

func (s *fakeStore) read(context.Context) ([]byte, any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return nil, nil, errors.New("down")
	}
	return s.bundle, s.version, nil
}

func (s *fakeStore) write(_ context.Context, bundle []byte, handle any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conflicts > 0 {
		s.conflicts--
		s.version++
		return errConflict
	}
	if handle != s.version {
		return errConflict
	}
	s.bundle = bundle
	s.version++
	s.writes++
	return nil
}

func (s *fakeStore) set(change func(*fakeStore)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(s)
}

func (s *fakeStore) snapshot() (bundle []byte, writes int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bundle, s.writes
}
