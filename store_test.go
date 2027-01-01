package main

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeAPI is just enough of the Kubernetes Secret API: GET, and PUT checked
// against resourceVersion.
type fakeAPI struct {
	mu       sync.Mutex
	token    string
	secret   map[string]any // nil means the Secret does not exist
	raw      string         // if set, GET answers with this body
	requests []string
	server   *httptest.Server
	saDir    string
}

func newFakeAPI(t *testing.T) *fakeAPI {
	t.Helper()
	api := &fakeAPI{
		token: "first-token",
		secret: map[string]any{
			"apiVersion": "v1", "kind": "Secret",
			"metadata": map[string]any{
				"name": "bundle", "namespace": "edge", "resourceVersion": "7",
				"annotations": map[string]any{"kustomize.toolkit.fluxcd.io/ssa": "IfNotPresent"},
			},
			"data": map[string]any{
				bundleKey: base64.StdEncoding.EncodeToString(placeholderBundle(t)),
				"other":   "a2VlcA==",
			},
		},
	}
	api.server = httptest.NewTLSServer(api)
	t.Cleanup(api.server.Close)
	api.saDir = t.TempDir()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.server.Certificate().Raw})
	writeFile(t, filepath.Join(api.saDir, "ca.crt"), ca)
	writeFile(t, filepath.Join(api.saDir, "token"), []byte("first-token\n"))
	return api
}

func (api *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	api.mu.Lock()
	defer api.mu.Unlock()
	api.requests = append(api.requests, r.Method)
	answer := func(status int, payload any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(payload)
	}
	switch {
	case r.Header.Get("Authorization") != "Bearer "+api.token:
		answer(http.StatusUnauthorized, map[string]any{"kind": "Status", "code": 401})
	case r.URL.Path != "/api/v1/namespaces/edge/secrets/bundle" || api.secret == nil:
		answer(http.StatusNotFound, map[string]any{"kind": "Status", "code": 404})
	case r.Method == http.MethodGet && api.raw != "":
		_, _ = w.Write([]byte(api.raw))
	case r.Method == http.MethodGet:
		answer(http.StatusOK, api.secret)
	case r.Method == http.MethodPut:
		var sent map[string]any
		if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
			answer(http.StatusBadRequest, map[string]any{"kind": "Status", "code": 400})
			return
		}
		metadata := sent["metadata"].(map[string]any)
		if metadata["resourceVersion"] != api.secret["metadata"].(map[string]any)["resourceVersion"] {
			answer(http.StatusConflict, map[string]any{"kind": "Status", "code": 409})
			return
		}
		version, _ := strconv.Atoi(metadata["resourceVersion"].(string))
		metadata["resourceVersion"] = strconv.Itoa(version + 1)
		api.secret = sent
		answer(http.StatusOK, sent)
	default:
		answer(http.StatusMethodNotAllowed, map[string]any{"kind": "Status", "code": 405})
	}
}

func (api *fakeAPI) set(change func(*fakeAPI)) {
	api.mu.Lock()
	defer api.mu.Unlock()
	change(api)
}

func (api *fakeAPI) hostPort(t *testing.T) (string, string) {
	t.Helper()
	host, port, err := net.SplitHostPort(api.server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return host, port
}

func (api *fakeAPI) store(t *testing.T) *secretStore {
	t.Helper()
	host, port := api.hostPort(t)
	s, err := newSecretStore("edge", "bundle", api.saDir, host, port)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSecretStoreWriteKeepsTheRestOfTheSecret(t *testing.T) {
	api := newFakeAPI(t)
	s := api.store(t)
	bundle, handle, err := s.read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	entries, _, _, err := addDevice(mustParse(t, bundle), "Phone", testUser, 1, 50, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.write(t.Context(), dumpBundle(entries), handle); err != nil {
		t.Fatal(err)
	}
	api.set(func(api *fakeAPI) {
		metadata := api.secret["metadata"].(map[string]any)
		if metadata["resourceVersion"] != "8" {
			t.Errorf("resourceVersion = %v, want 8", metadata["resourceVersion"])
		}
		if got := metadata["annotations"].(map[string]any)["kustomize.toolkit.fluxcd.io/ssa"]; got != "IfNotPresent" {
			t.Errorf("the annotation came back as %v", got)
		}
		if got := api.secret["data"].(map[string]any)["other"]; got != "a2VlcA==" {
			t.Errorf("the other key came back as %v", got)
		}
	})
	again, _, err := s.read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := len(mustParse(t, again)); got != 2 {
		t.Errorf("the bundle holds %d certificates, want 2", got)
	}
	if want := []string{"GET", "PUT", "GET"}; !slices.Equal(api.requests, want) {
		t.Errorf("requests = %v, want %v", api.requests, want)
	}
	if _, ok := handle.(map[string]any)["data"].(map[string]any)["added"]; ok {
		t.Error("write changed the handle it was given")
	}
}

func TestSecretStoreStaleWriteIsAConflict(t *testing.T) {
	api := newFakeAPI(t)
	s := api.store(t)
	bundle, handle, err := s.read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	api.set(func(api *fakeAPI) { api.secret["metadata"].(map[string]any)["resourceVersion"] = "9" })
	if err := s.write(t.Context(), bundle, handle); !errors.Is(err, errConflict) {
		t.Errorf("a stale write gave %v, want errConflict", err)
	}
	if err := s.write(t.Context(), bundle, "not a handle"); err == nil {
		t.Error("write took a handle that did not come from read")
	}
}

func TestAppUpdatesThroughTheAPI(t *testing.T) {
	api := newFakeAPI(t)
	a := &app{store: api.store(t), origin: testOrigin, days: 1, maxDevices: 50, log: quiet, now: time.Now}
	_, added, err := a.enrol(t.Context(), "Phone", testUser, testPassword, false)
	if err != nil {
		t.Fatal(err)
	}
	removed, err := a.revoke(t.Context(), added.fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if removed.name != "Phone" {
		t.Errorf("revoked %q, want Phone", removed.name)
	}
	entries, err := a.entries(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("the bundle holds %d certificates, want only the placeholder", len(entries))
	}
}

func TestSecretStoreReadsTheTokenEachTime(t *testing.T) {
	api := newFakeAPI(t)
	s := api.store(t)
	if _, _, err := s.read(t.Context()); err != nil {
		t.Fatal(err)
	}
	api.set(func(api *fakeAPI) { api.token = "second-token" })
	if _, _, err := s.read(t.Context()); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("the old token gave %v, want a 401", err)
	}
	writeFile(t, filepath.Join(api.saDir, "token"), []byte("second-token"))
	if _, _, err := s.read(t.Context()); err != nil {
		t.Errorf("the rotated token was not picked up: %v", err)
	}
	if err := os.Remove(filepath.Join(api.saDir, "token")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.read(t.Context()); err == nil {
		t.Error("read worked without a token file")
	}
}

func TestSecretStoreFailures(t *testing.T) {
	api := newFakeAPI(t)
	s := api.store(t)
	api.set(func(api *fakeAPI) { api.raw = "not JSON" })
	if _, _, err := s.read(t.Context()); err == nil || !strings.Contains(err.Error(), "does not parse") {
		t.Errorf("a body that is not JSON gave %v", err)
	}
	api.set(func(api *fakeAPI) { api.raw = `{"data":{"ca.crt":"***"}}` })
	if _, _, err := s.read(t.Context()); err == nil || !strings.Contains(err.Error(), "not base64") {
		t.Errorf("a bundle that is not base64 gave %v", err)
	}
	api.set(func(api *fakeAPI) { api.raw, api.secret = "", nil })
	if _, _, err := s.read(t.Context()); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("a missing Secret gave %v, want a 404", err)
	}
	api.server.Close()
	if _, _, err := s.read(t.Context()); err == nil || !strings.Contains(err.Error(), "unreachable") {
		t.Errorf("a stopped API gave %v, want unreachable", err)
	}
}

func TestSecretStoreWriteFillsAnEmptySecret(t *testing.T) {
	api := newFakeAPI(t)
	api.set(func(api *fakeAPI) { delete(api.secret, "data") })
	s := api.store(t)
	bundle, handle, err := s.read(t.Context())
	if err != nil || len(bundle) != 0 {
		t.Fatalf("read of a Secret without data gave %q, %v", bundle, err)
	}
	if err := s.write(t.Context(), placeholderBundle(t), handle); err != nil {
		t.Fatal(err)
	}
	if again, _, err := s.read(t.Context()); err != nil || len(mustParse(t, again)) != 1 {
		t.Errorf("the written bundle reads back as %q, %v", again, err)
	}
}

func TestSecretStoreVerifiesTheServerCertificate(t *testing.T) {
	api := newFakeAPI(t)
	host, port := api.hostPort(t)
	other := t.TempDir()
	writeFile(t, filepath.Join(other, "token"), []byte("first-token"))
	writeFile(t, filepath.Join(other, "ca.crt"), placeholderBundle(t))
	s, err := newSecretStore("edge", "bundle", other, host, port)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.read(t.Context()); err == nil || !strings.Contains(err.Error(), "unreachable") {
		t.Errorf("an API with an untrusted certificate gave %v, want unreachable", err)
	}
}

func TestNewSecretStoreNeedsACA(t *testing.T) {
	if _, err := newSecretStore("edge", "bundle", t.TempDir(), "127.0.0.1", "443"); err == nil {
		t.Error("no ca.crt was accepted")
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "ca.crt"), []byte("not a certificate"))
	if _, err := newSecretStore("edge", "bundle", dir, "127.0.0.1", "443"); err == nil {
		t.Error("a ca.crt without a certificate was accepted")
	}
	writeFile(t, filepath.Join(dir, "ca.crt"), placeholderBundle(t))
	s, err := newSecretStore("a/b", "c d", dir, "fd00::1", "6443")
	if err != nil {
		t.Fatal(err)
	}
	if want := "https://[fd00::1]:6443/api/v1/namespaces/a%2Fb/secrets/c%20d"; s.url != want {
		t.Errorf("url = %s, want %s", s.url, want)
	}
}
