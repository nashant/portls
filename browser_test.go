//go:build unix

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"sync"
	"syscall"
	"testing"
	"time"
)

// A form post as a real browser sends it. The unit tests set request headers
// by hand, so only this test shows what the page's own response headers make
// a browser send. It is skipped where no Chrome is installed.
func TestBrowserFormPostIsAccepted(t *testing.T) {
	chrome := ""
	for _, name := range []string{"google-chrome", "chromium", "chromium-browser"} {
		if path, err := exec.LookPath(name); err == nil {
			chrome = path
			break
		}
	}
	if chrome == "" {
		t.Skip("no Chrome or Chromium on PATH")
	}

	type post struct {
		origin, site string
		status       int
	}
	var mu sync.Mutex
	var posts []post
	portal := &app{store: &fakeStore{bundle: placeholderBundle(t), version: 1}, days: 1, maxDevices: 5, log: quiet, now: time.Now}

	// Stands in for the ingress: it adds the signed-in user, and notes what the browser sent.
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set(userHeader, testUser)
		if r.URL.Path == "/drive" {
			// A stand-in for the enrolment page, which cannot run script: same origin,
			// same Referrer-Policy, and a form that posts itself.
			probe := httptest.NewRecorder()
			portal.ServeHTTP(probe, httptest.NewRequestWithContext(r.Context(), http.MethodGet, "/", nil))
			w.Header().Set("Referrer-Policy", probe.Header().Get("Referrer-Policy"))
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><form method="post" action="/enrol">
<input name="name" value="Browser"><input name="password" value="` + testPassword + `">
<input name="format" value="modern"></form><script>document.forms[0].submit()</script>`))
			return
		}
		recorder := httptest.NewRecorder()
		portal.ServeHTTP(recorder, r)
		if r.Method == http.MethodPost {
			mu.Lock()
			posts = append(posts, post{r.Header.Get("Origin"), r.Header.Get("Sec-Fetch-Site"), recorder.Code})
			mu.Unlock()
		}
		for name, values := range recorder.Header() {
			w.Header()[name] = values
		}
		w.WriteHeader(recorder.Code)
		_, _ = w.Write(recorder.Body.Bytes())
	}))
	portal.origin = "http://" + server.Listener.Addr().String()
	server.Start()
	t.Cleanup(server.Close)

	// The test stops Chrome itself: a successful enrol is a download, which Chrome would sit on.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	profile := t.TempDir()
	// No sandbox: CI runners forbid the user namespaces it needs, and the only page is ours.
	command := exec.CommandContext(ctx, chrome, "--headless=new", "--no-sandbox", "--disable-gpu", //nolint:gosec // G204: a browser found on PATH, in a test
		"--user-data-dir="+profile, server.URL+"/drive")
	// Chrome runs helper processes that keep writing to the profile. Stop them all at once.
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Cancel = func() error { return syscall.Kill(-command.Process.Pid, syscall.SIGKILL) }
	if err := command.Start(); err != nil {
		t.Skipf("Chrome did not start: %v", err)
	}
	var waitErr error
	exited := make(chan struct{})
	go func() {
		waitErr = command.Wait()
		close(exited)
	}()
	defer func() { // Chrome must be gone before its profile directory is removed
		cancel()
		<-exited
	}()

	seen := func() []post {
		mu.Lock()
		defer mu.Unlock()
		return append([]post(nil), posts...)
	}
	deadline := time.After(45 * time.Second)
	for len(seen()) == 0 {
		select {
		case <-exited:
			if len(seen()) == 0 {
				t.Skipf("Chrome exited before it posted the form: %v", waitErr)
			}
		case <-deadline:
			t.Fatal("Chrome did not post the form within 45s")
		case <-time.After(100 * time.Millisecond):
		}
	}
	got := seen()[0]
	t.Logf("the browser sent Origin=%q Sec-Fetch-Site=%q", got.origin, got.site)
	if got.status != http.StatusOK {
		t.Errorf("the form post answered %d, want 200", got.status)
	}
}
