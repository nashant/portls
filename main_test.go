package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func env(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

func TestLoadConfig(t *testing.T) {
	base := map[string]string{
		"BUNDLE_NAMESPACE": "edge", "BUNDLE_SECRET": "bundle", "ORIGIN": testOrigin + "/", "KUBERNETES_SERVICE_HOST": "10.0.0.1",
	}
	with := func(name, value string) map[string]string {
		values := map[string]string{name: value}
		for k, v := range base {
			if _, set := values[k]; !set {
				values[k] = v
			}
		}
		return values
	}

	c, err := loadConfig(env(base))
	if err != nil {
		t.Fatal(err)
	}
	want := config{namespace: "edge", secret: "bundle", origin: testOrigin, days: 730, maxDevices: 50, listen: ":8080", apiHost: "10.0.0.1", apiPort: "443"}
	if c != want {
		t.Errorf("defaults = %+v, want %+v", c, want)
	}

	full := with("CERT_DAYS", "90")
	full["MAX_DEVICES"], full["LISTEN_ADDR"], full["KUBERNETES_SERVICE_PORT"] = "5", "127.0.0.1:9000", "6443"
	c, err = loadConfig(env(full))
	if err != nil {
		t.Fatal(err)
	}
	if c.days != 90 || c.maxDevices != 5 || c.listen != "127.0.0.1:9000" || c.apiPort != "6443" {
		t.Errorf("settings = %+v", c)
	}

	for name, values := range map[string]map[string]string{
		"no namespace":          with("BUNDLE_NAMESPACE", ""),
		"no secret":             with("BUNDLE_SECRET", ""),
		"no origin":             with("ORIGIN", ""),
		"no API host":           with("KUBERNETES_SERVICE_HOST", ""),
		"origin without scheme": with("ORIGIN", "portls.example"),
		"origin with a path":    with("ORIGIN", "https://portls.example/enrol"),
		"origin with a query":   with("ORIGIN", "https://portls.example?x=1"),
		"origin of a file":      with("ORIGIN", "file:///etc"),
		"days not a number":     with("CERT_DAYS", "two years"),
		"days zero":             with("CERT_DAYS", "0"),
		"devices negative":      with("MAX_DEVICES", "-1"),
	} {
		if c, err := loadConfig(env(values)); err == nil {
			t.Errorf("%s: accepted as %+v", name, c)
		}
	}
}

func TestRunServesUntilCancelled(t *testing.T) {
	api := newFakeAPI(t)
	host, port := api.hostPort(t)
	values := map[string]string{
		"BUNDLE_NAMESPACE": "edge", "BUNDLE_SECRET": "bundle", "ORIGIN": testOrigin, "LISTEN_ADDR": "127.0.0.1:0",
		"KUBERNETES_SERVICE_HOST": host, "KUBERNETES_SERVICE_PORT": port,
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() { done <- run(ctx, env(values), api.saDir, quiet, ready) }()

	var address net.Addr
	select {
	case address = <-ready:
	case err := <-done:
		t.Fatalf("run stopped before it listened: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("run did not listen")
	}
	fetch := func(path, user string) (int, string) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+address.String()+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if user != "" {
			req.Header.Set(userHeader, user)
		}
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(response.Body)
		return response.StatusCode, string(body)
	}
	if status, body := fetch("/healthz", ""); status != http.StatusOK || body != "ok\n" {
		t.Errorf("/healthz answered %d %q", status, body)
	}
	if status, body := fetch("/", testUser); status != http.StatusOK || !strings.Contains(body, "CN=placeholder") {
		t.Errorf("/ answered %d and does not list the placeholder from the API", status)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("run returned %v after a clean stop", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("run did not stop")
	}
}

func TestRunFailsFast(t *testing.T) {
	api := newFakeAPI(t)
	host, port := api.hostPort(t)
	good := map[string]string{
		"BUNDLE_NAMESPACE": "edge", "BUNDLE_SECRET": "bundle", "ORIGIN": testOrigin, "LISTEN_ADDR": "127.0.0.1:0",
		"KUBERNETES_SERVICE_HOST": host, "KUBERNETES_SERVICE_PORT": port,
	}
	if err := run(t.Context(), env(map[string]string{}), api.saDir, quiet, nil); err == nil {
		t.Error("run started without settings")
	}
	if err := run(t.Context(), env(good), t.TempDir(), quiet, nil); err == nil {
		t.Error("run started without a service account")
	}
	bad := map[string]string{"LISTEN_ADDR": "256.0.0.1:1"}
	for k, v := range good {
		if _, set := bad[k]; !set {
			bad[k] = v
		}
	}
	if err := run(t.Context(), env(bad), api.saDir, quiet, nil); err == nil {
		t.Error("run started on an address it cannot listen on")
	}
}
