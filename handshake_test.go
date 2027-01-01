package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestTrustModel checks the design against crypto/tls, which Traefik uses: a
// bundle of pinned self-signed certificates as the client CAs. The server side
// builds its pool the way Traefik does, with AppendCertsFromPEM.
func TestTrustModel(t *testing.T) {
	now := time.Now()
	placeholderKey, placeholderCert := placeholder(t)
	entries := []entry{newEntry(placeholderCert)}
	entries, phoneKey, phone, err := addDevice(entries, "Phone", testUser, 30, 50, now)
	if err != nil {
		t.Fatal(err)
	}
	entries, laptopKey, laptop, err := addDevice(entries, "Laptop", testUser, 30, 50, now)
	if err != nil {
		t.Fatal(err)
	}
	oldKey, oldCert, err := issue("Old tablet", testUser, 1, now.Add(-48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	entries = append(entries, newEntry(oldCert))
	strangerKey, strangerCert, err := issue("Stranger", testUser, 30, now)
	if err != nil {
		t.Fatal(err)
	}
	withoutPhone, _, err := removeDevice(entries, phone.fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	all, phoneRevoked := dumpBundle(entries), dumpBundle(withoutPhone)

	cases := []struct {
		name   string
		bundle []byte
		client *tls.Certificate
		accept bool
	}{
		{"enrolled phone", all, identity(phoneKey, phone.cert), true},
		{"enrolled laptop", all, identity(laptopKey, laptop.cert), true},
		{"revoked phone", phoneRevoked, identity(phoneKey, phone.cert), false},
		{"laptop after the phone is revoked", phoneRevoked, identity(laptopKey, laptop.cert), true},
		{"certificate that never enrolled", all, identity(strangerKey, strangerCert), false},
		{"holder of the placeholder key", all, identity(placeholderKey, placeholderCert), false},
		{"expired device certificate", all, identity(oldKey, oldCert), false},
		{"no certificate", all, nil, false},
	}
	for _, version := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
		for _, c := range cases {
			t.Run(tls.VersionName(version)+"/"+c.name, func(t *testing.T) {
				accepted, offered, serverErr := handshake(t, c.bundle, c.client, version)
				if accepted != c.accept {
					t.Errorf("accepted = %v, want %v (server: %v)", accepted, c.accept, serverErr)
				}
				// Any client sees these names before it authenticates.
				for _, name := range offered {
					if !regexp.MustCompile(`^CN=(placeholder|device-[0-9a-f]{8})$`).MatchString(name) {
						t.Errorf("the server told an unauthenticated client %q", name)
					}
				}
				if want := len(mustParse(t, c.bundle)); len(offered) != want {
					t.Errorf("the server offered %d names, want %d", len(offered), want)
				}
			})
		}
	}
}

func identity(key *ecdsa.PrivateKey, cert *x509.Certificate) *tls.Certificate {
	return &tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key}
}

// handshake connects to a server that requires a client certificate from the
// bundle. It reports whether the server accepted the client, and the names
// the server said it trusts.
func handshake(t *testing.T, bundle []byte, client *tls.Certificate, version uint16) (bool, []string, error) {
	t.Helper()
	serverKey, serverCert := selfSigned(t, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "server"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	})
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(bundle) {
		t.Fatal("the bundle has no certificate")
	}
	tcp, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := tls.NewListener(tcp, &tls.Config{
		Certificates: []tls.Certificate{*identity(serverKey, serverCert)},
		ClientCAs:    clientCAs,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   version,
		MaxVersion:   version,
	})
	defer listener.Close()

	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if err := conn.(*tls.Conn).HandshakeContext(context.Background()); err != nil {
			serverErr <- err
			return
		}
		_, err = conn.Write([]byte("ok"))
		serverErr <- err
	}()

	var offered []string
	roots := x509.NewCertPool()
	roots.AddCert(serverCert)
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config: &tls.Config{
			RootCAs:    roots,
			MinVersion: version,
			MaxVersion: version,
			GetClientCertificate: func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
				for _, raw := range info.AcceptableCAs {
					var sequence pkix.RDNSequence
					if _, err := asn1.Unmarshal(raw, &sequence); err != nil {
						return nil, err
					}
					var name pkix.Name
					name.FillFromRDNSequence(&sequence)
					offered = append(offered, name.String())
				}
				if client == nil {
					return &tls.Certificate{}, nil
				}
				return client, nil
			},
		},
	}
	accepted := false
	// In TLS 1.3 the client finishes first, so a refusal shows up on the first read.
	if conn, err := dialer.DialContext(t.Context(), "tcp", tcp.Addr().String()); err == nil {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		reply, _ := io.ReadAll(io.LimitReader(conn, 2))
		accepted = string(reply) == "ok"
		_ = conn.Close()
	}
	err = <-serverErr
	if accepted && err != nil {
		t.Fatalf("the client was served but the server reported %v", err)
	}
	if !accepted && err == nil {
		t.Fatal("the server accepted the client but the client was not served")
	}
	if err != nil && strings.Contains(err.Error(), "use of closed") {
		t.Fatalf("the server never saw the client: %v", err)
	}
	return accepted, offered, err
}
