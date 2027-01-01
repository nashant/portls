package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const serviceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"

// errConflict means the Secret changed between the read and the write.
var errConflict = errors.New("the Secret changed during the update")

// A store holds the bundle. The handle from read makes a stale write fail.
type store interface {
	read(ctx context.Context) (bundle []byte, handle any, err error)
	write(ctx context.Context, bundle []byte, handle any) error
}

// secretStore reads and replaces one named Secret through the Kubernetes API.
type secretStore struct {
	url       string
	tokenPath string
	client    *http.Client
}

func newSecretStore(namespace, name, saDir, host, port string) (*secretStore, error) {
	ca, err := os.ReadFile(filepath.Join(saDir, "ca.crt"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("no certificate in the service account's ca.crt")
	}
	return &secretStore{
		url: "https://" + net.JoinHostPort(host, port) +
			"/api/v1/namespaces/" + url.PathEscape(namespace) + "/secrets/" + url.PathEscape(name),
		tokenPath: filepath.Join(saDir, "token"),
		client: &http.Client{
			Timeout:   10 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}},
		},
	}, nil
}

func (s *secretStore) request(ctx context.Context, method string, body []byte) (map[string]any, error) {
	// The token is rotated, so it is read each time. The path and the URL below come from
	// the deployment's settings, never from a request.
	token, err := os.ReadFile(s.tokenPath) //nolint:gosec // G703: a configured path
	if err != nil {
		return nil, err
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, s.url, reader) //nolint:gosec // G704: a configured URL
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := s.client.Do(request) //nolint:gosec // G704: a configured URL
	if err != nil {
		return nil, fmt.Errorf("the Kubernetes API is unreachable: %w", err)
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode == http.StatusConflict:
		return nil, errConflict
	case response.StatusCode < 200 || response.StatusCode > 299:
		return nil, fmt.Errorf("the Kubernetes API answered %d to %s", response.StatusCode, method)
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, 8<<20))
	decoder.UseNumber() // the Secret is sent back, so keep its numbers exact
	var secret map[string]any
	if err := decoder.Decode(&secret); err != nil {
		return nil, fmt.Errorf("the Kubernetes API sent a Secret that does not parse: %w", err)
	}
	return secret, nil
}

// read returns the bundle and the Secret it came from, as the handle.
func (s *secretStore) read(ctx context.Context) ([]byte, any, error) {
	secret, err := s.request(ctx, http.MethodGet, nil)
	if err != nil {
		return nil, nil, err
	}
	data, _ := secret["data"].(map[string]any)
	encoded, _ := data[bundleKey].(string)
	bundle, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, nil, fmt.Errorf("the Secret's %s is not base64: %w", bundleKey, err)
	}
	return bundle, secret, nil
}

// write replaces the bundle and keeps the rest of the Secret. The
// resourceVersion in the handle makes the API refuse a stale write.
func (s *secretStore) write(ctx context.Context, bundle []byte, handle any) error {
	read, ok := handle.(map[string]any)
	if !ok {
		return errors.New("write needs the handle from read")
	}
	secret := maps.Clone(read)
	data, _ := secret["data"].(map[string]any)
	data = maps.Clone(data)
	if data == nil {
		data = map[string]any{}
	}
	data[bundleKey] = base64.StdEncoding.EncodeToString(bundle)
	secret["data"] = data
	body, err := json.Marshal(secret)
	if err != nil {
		return err
	}
	_, err = s.request(ctx, http.MethodPut, body)
	return err
}
