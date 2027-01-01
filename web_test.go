package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

type site struct {
	t      *testing.T
	store  *fakeStore
	server *httptest.Server
}

func newSite(t *testing.T) *site {
	t.Helper()
	s := &site{t: t, store: &fakeStore{bundle: placeholderBundle(t), version: 1}}
	s.server = httptest.NewServer(&app{store: s.store, origin: testOrigin, days: 30, maxDevices: 3, log: quiet, now: time.Now})
	t.Cleanup(s.server.Close)
	return s
}

// A request as the ingress would send it. Unset fields fall back to a
// signed-in, same-origin request.
type request struct {
	method, path string
	form         url.Values
	users        []string // X-Auth-Request-Email values; nil means the test user
	origin       *string  // nil means the site's own origin
	site         string   // Sec-Fetch-Site; empty means a browser that does not send it
}

// reply is what came back, with the body already read and closed.
type reply struct {
	StatusCode   int
	Header       http.Header
	method, path string
}

func (s *site) do(r request) (reply, string) {
	s.t.Helper()
	var body io.Reader
	if r.form != nil {
		body = strings.NewReader(r.form.Encode())
	}
	req, err := http.NewRequestWithContext(context.Background(), r.method, s.server.URL+r.path, body)
	if err != nil {
		s.t.Fatal(err)
	}
	if r.users == nil {
		r.users = []string{testUser}
	}
	for _, user := range r.users {
		req.Header.Add(userHeader, user)
	}
	if r.site != "" {
		req.Header.Set("Sec-Fetch-Site", r.site)
	}
	if r.form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if r.origin == nil {
			req.Header.Set("Origin", testOrigin)
		} else if *r.origin != "" {
			req.Header.Set("Origin", *r.origin)
		}
	}
	response, err := s.server.Client().Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		s.t.Fatal(err)
	}
	return reply{response.StatusCode, response.Header, r.method, r.path}, string(data)
}

func (s *site) get(path string) (reply, string) {
	s.t.Helper()
	return s.do(request{method: http.MethodGet, path: path})
}

func (s *site) enrol(name string) (reply, string) {
	s.t.Helper()
	return s.do(request{method: http.MethodPost, path: "/enrol", form: enrolForm(name)})
}

func enrolForm(name string) url.Values {
	return url.Values{"name": {name}, "password": {testPassword}, "format": {"modern"}}
}

func (s *site) bundle() []entry {
	s.t.Helper()
	bundle, _ := s.store.snapshot()
	return mustParse(s.t, bundle)
}

func (s *site) wantWrites(want int) {
	s.t.Helper()
	if _, writes := s.store.snapshot(); writes != want {
		s.t.Errorf("the bundle was written %d times, want %d", writes, want)
	}
}

func wantStatus(t *testing.T, response reply, want int) {
	t.Helper()
	if response.StatusCode != want {
		t.Errorf("%s %s answered %d, want %d", response.method, response.path, response.StatusCode, want)
	}
}

func TestHealthNeedsNoUser(t *testing.T) {
	s := newSite(t)
	response, body := s.do(request{method: http.MethodGet, path: "/healthz", users: []string{}})
	wantStatus(t, response, http.StatusOK)
	if body != "ok\n" {
		t.Errorf("body = %q", body)
	}
}

func TestEverythingElseNeedsAUser(t *testing.T) {
	s := newSite(t)
	for name, users := range map[string][]string{
		"no header":         {},
		"not an email":      {"not an email"},
		"two at signs":      {"a@b@example.com"},
		"markup":            {`"<x>"@example.com`},
		"not ASCII":         {"pérson@example.com"},
		"empty":             {""},
		"header sent twice": {testUser, testUser},
	} {
		response, _ := s.do(request{method: http.MethodGet, path: "/", users: users})
		if response.StatusCode != http.StatusForbidden {
			t.Errorf("GET / with %s answered %d, want 403", name, response.StatusCode)
		}
		response, _ = s.do(request{method: http.MethodPost, path: "/enrol", form: enrolForm("Phone"), users: users})
		if response.StatusCode != http.StatusForbidden {
			t.Errorf("POST /enrol with %s answered %d, want 403", name, response.StatusCode)
		}
	}
	s.wantWrites(0)
}

func TestPageListsTheBundle(t *testing.T) {
	s := newSite(t)
	response, body := s.get("/")
	wantStatus(t, response, http.StatusOK)
	if got := response.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	if got := response.Header.Get("Content-Security-Policy"); !strings.Contains(got, "default-src 'none'") {
		t.Errorf("Content-Security-Policy = %q", got)
	}
	for _, want := range []string{"Not issued here", "expired", "CN=placeholder", "Signed in as " + testUser} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	response, _ = s.get("/nope")
	wantStatus(t, response, http.StatusNotFound)
	response, body = s.do(request{method: http.MethodHead, path: "/"})
	wantStatus(t, response, http.StatusOK)
	if body != "" {
		t.Errorf("HEAD sent a body of %d bytes", len(body))
	}
}

func TestPageOfAnEmptyBundle(t *testing.T) {
	s := newSite(t)
	s.store.set(func(store *fakeStore) { store.bundle = nil })
	response, body := s.get("/")
	wantStatus(t, response, http.StatusOK)
	if !strings.Contains(body, "The bundle is empty.") {
		t.Error("the page does not say the bundle is empty")
	}
}

func TestPostNeedsTheSameOrigin(t *testing.T) {
	null, own := "null", testOrigin
	for name, c := range map[string]struct {
		origin *string
		site   string
		status int
	}{
		"no headers at all":                 {new(""), "", http.StatusForbidden},
		"another origin":                    {new("https://other.example"), "", http.StatusForbidden},
		"a longer host":                     {new(testOrigin + ".evil.example"), "", http.StatusForbidden},
		"null origin, old browser":          {&null, "", http.StatusForbidden},
		"own origin, old browser":           {&own, "", http.StatusOK},
		"browser says cross-site":           {&own, "cross-site", http.StatusForbidden},
		"browser says same-site":            {&own, "same-site", http.StatusForbidden},
		"browser says none":                 {&own, "none", http.StatusForbidden},
		"browser says same-origin":          {&own, "same-origin", http.StatusOK},
		"same-origin with a null origin":    {&null, "same-origin", http.StatusOK},
		"same-origin without origin header": {new(""), "same-origin", http.StatusOK},
	} {
		s := newSite(t)
		response, _ := s.do(request{method: http.MethodPost, path: "/enrol", form: enrolForm("Phone"), origin: c.origin, site: c.site})
		if response.StatusCode != c.status {
			t.Errorf("%s: answered %d, want %d", name, response.StatusCode, c.status)
		}
		if _, writes := s.store.snapshot(); (writes == 1) != (c.status == http.StatusOK) {
			t.Errorf("%s: the bundle was written %d times", name, writes)
		}
	}
}

// A form post's Origin is "null" when its page was served with no-referrer.
func TestPagesLetTheBrowserSendItsOrigin(t *testing.T) {
	s := newSite(t)
	for _, path := range []string{"/", "/healthz", "/nope"} {
		response, _ := s.get(path)
		if got := response.Header.Get("Referrer-Policy"); got != "same-origin" {
			t.Errorf("%s: Referrer-Policy = %q, want same-origin", path, got)
		}
	}
}

func TestEnrolDownloadsTheKeyAndStoresOnlyTheCertificate(t *testing.T) {
	s := newSite(t)
	response, body := s.enrol("Dad's phone")
	wantStatus(t, response, http.StatusOK)
	if got := response.Header.Get("Content-Type"); got != "application/x-pkcs12" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := response.Header.Get("Content-Disposition"); got != `attachment; filename="Dad-s-phone.p12"` {
		t.Errorf("Content-Disposition = %q", got)
	}
	if got := response.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	_, cert, err := pkcs12.Decode([]byte(body), testPassword)
	if err != nil {
		t.Fatal(err)
	}
	entries := s.bundle()
	if len(entries) != 2 || !entries[1].cert.Equal(cert) {
		t.Fatalf("the bundle does not hold the downloaded certificate: %v", fingerprints(entries))
	}
	if entries[1].name != "Dad's phone" || entries[1].owner != testUser {
		t.Errorf("stored as %q by %q", entries[1].name, entries[1].owner)
	}
	if stored, _ := s.store.snapshot(); strings.Contains(string(stored), "PRIVATE KEY") {
		t.Error("the bundle holds a private key")
	}
	_, page := s.get("/")
	for _, want := range []string{"Dad&#39;s phone", entries[1].fingerprint, "Enrolled by " + testUser} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
}

func TestEnrolWithLegacyEncryption(t *testing.T) {
	s := newSite(t)
	form := enrolForm("Old phone")
	form.Set("format", "legacy")
	response, body := s.do(request{method: http.MethodPost, path: "/enrol", form: form})
	wantStatus(t, response, http.StatusOK)
	if _, _, err := pkcs12.Decode([]byte(body), testPassword); err != nil {
		t.Errorf("the legacy file does not open: %v", err)
	}
}

func TestEnrolRejectsBadInputWithoutWriting(t *testing.T) {
	s := newSite(t)
	response, body := s.enrol("<b>x")
	wantStatus(t, response, http.StatusBadRequest)
	if !strings.Contains(body, "Not done.") || strings.Contains(body, "<b>x") {
		t.Error("the refusal page is missing the message or echoes markup")
	}
	if !strings.Contains(body, `value="`+testPassword+`"`) {
		t.Error("the refusal page lost the password the person typed")
	}
	for _, password := range []string{"short", "pässwörd-long"} {
		form := enrolForm("Phone")
		form.Set("password", password)
		response, _ = s.do(request{method: http.MethodPost, path: "/enrol", form: form})
		wantStatus(t, response, http.StatusBadRequest)
	}
	s.wantWrites(0)
	response, _ = s.enrol("Phone")
	wantStatus(t, response, http.StatusOK)
	response, _ = s.enrol("phone")
	wantStatus(t, response, http.StatusBadRequest)
	s.wantWrites(1)
}

func TestDeviceLimit(t *testing.T) {
	s := newSite(t)
	for _, name := range []string{"One", "Two", "Three"} {
		response, _ := s.enrol(name)
		wantStatus(t, response, http.StatusOK)
	}
	response, body := s.enrol("Four")
	wantStatus(t, response, http.StatusBadRequest)
	if !strings.Contains(body, "limit of 3") {
		t.Error("the refusal does not name the limit")
	}
}

func TestRevokeRemovesTheCertificate(t *testing.T) {
	s := newSite(t)
	s.enrol("Phone")
	s.enrol("Laptop")
	entries := s.bundle()
	revoke := func(fingerprint string) (reply, string) {
		return s.do(request{method: http.MethodPost, path: "/revoke", form: url.Values{"fingerprint": {fingerprint}}})
	}
	response, body := revoke(entries[1].fingerprint)
	wantStatus(t, response, http.StatusOK)
	if !strings.Contains(body, "Phone is revoked") {
		t.Error("the page does not confirm the revocation")
	}
	var names []string
	for _, e := range s.bundle() {
		names = append(names, e.name)
	}
	if want := []string{"", "Laptop"}; !slices.Equal(names, want) {
		t.Errorf("the bundle holds %q, want %q", names, want)
	}
	// The placeholder and unknown fingerprints are refused.
	response, _ = revoke(entries[0].fingerprint)
	wantStatus(t, response, http.StatusBadRequest)
	response, _ = revoke(strings.Repeat("ab", 32))
	wantStatus(t, response, http.StatusBadRequest)
	if got := len(s.bundle()); got != 2 {
		t.Errorf("the bundle holds %d certificates, want 2", got)
	}
}

func TestConflictIsRetried(t *testing.T) {
	s := newSite(t)
	s.store.set(func(store *fakeStore) { store.conflicts = 2 })
	response, _ := s.enrol("Phone")
	wantStatus(t, response, http.StatusOK)
	if got := len(s.bundle()); got != 2 {
		t.Errorf("the bundle holds %d certificates, want 2", got)
	}
	s.store.set(func(store *fakeStore) { store.conflicts = 3 })
	response, _ = s.enrol("Laptop")
	wantStatus(t, response, http.StatusServiceUnavailable)
	if got := len(s.bundle()); got != 2 {
		t.Errorf("after a failed update the bundle holds %d certificates, want 2", got)
	}
}

func TestStoreFailuresChangeNothing(t *testing.T) {
	s := newSite(t)
	s.store.set(func(store *fakeStore) { store.fail = true })
	response, _ := s.get("/")
	wantStatus(t, response, http.StatusServiceUnavailable)
	response, _ = s.enrol("Phone")
	wantStatus(t, response, http.StatusServiceUnavailable)
	s.store.set(func(store *fakeStore) {
		store.fail = false
		store.bundle = []byte("-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n")
	})
	response, _ = s.get("/")
	wantStatus(t, response, http.StatusServiceUnavailable)
	response, _ = s.enrol("Phone")
	wantStatus(t, response, http.StatusServiceUnavailable)
	s.wantWrites(0)
}

func TestRequestsTheServiceDoesNotTake(t *testing.T) {
	s := newSite(t)
	response, _ := s.enrol(strings.Repeat("x", 5000))
	wantStatus(t, response, http.StatusRequestEntityTooLarge)
	response, _ = s.do(request{method: http.MethodPost, path: "/nope", form: enrolForm("Phone")})
	wantStatus(t, response, http.StatusNotFound)
	response, _ = s.do(request{method: http.MethodDelete, path: "/"})
	wantStatus(t, response, http.StatusMethodNotAllowed)
	if got := response.Header.Get("Allow"); got != "GET, HEAD, POST" {
		t.Errorf("Allow = %q", got)
	}
	s.wantWrites(0)
}

func TestMalformedFormIsRefused(t *testing.T) {
	s := newSite(t)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.server.URL+"/enrol", strings.NewReader("name=%zz"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(userHeader, testUser)
	req.Header.Set("Origin", testOrigin)
	response, err := s.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Errorf("a form that does not parse answered %d, want 400", response.StatusCode)
	}
	s.wantWrites(0)
}

func TestSuggestedPasswordIsAccepted(t *testing.T) {
	seen := map[string]bool{}
	for range 20 {
		password, err := suggestPassword()
		if err != nil {
			t.Fatal(err)
		}
		if err := checkPassword(password); err != nil || len(password) != 19 {
			t.Errorf("suggested %q: %v", password, err)
		}
		seen[password] = true
	}
	if len(seen) != 20 {
		t.Errorf("20 suggestions gave %d distinct passwords", len(seen))
	}
}

type brokenStore struct{}

func (brokenStore) read(context.Context) ([]byte, any, error) { panic("a bug") }

func (brokenStore) write(context.Context, []byte, any) error { return nil }

func TestABugIsAnsweredNotDropped(t *testing.T) {
	server := httptest.NewServer(&app{store: brokenStore{}, origin: testOrigin, days: 1, maxDevices: 1, log: quiet, now: time.Now})
	t.Cleanup(server.Close)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(userHeader, testUser)
	response, err := server.Client().Do(req)
	if err != nil {
		t.Fatalf("the connection was dropped: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusInternalServerError {
		t.Errorf("a panic answered %d, want 500", response.StatusCode)
	}
}
