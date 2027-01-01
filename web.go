package main

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"errors"
	"html/template"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxBody       = 4096
	userHeader    = "X-Auth-Request-Email"
	noUser        = "No signed-in user. This page only works through the ingress."
	contentCSP    = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
	dateLayout    = "2006-01-02"
	passwordSet   = "abcdefghjkmnpqrstuvwxyz23456789" // no look-alike characters
	conflictTries = 3
)

var (
	//go:embed page.html
	pageSource string
	page       = template.Must(template.New("page").Parse(pageSource))

	emailRE    = regexp.MustCompile(`^[!-~]{1,64}@[!-~]{1,255}$`)
	filenameRE = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
)

// app serves the enrolment page and changes the bundle.
type app struct {
	store      store
	origin     string
	days       int
	maxDevices int
	log        *slog.Logger
	now        func() time.Time
	mu         sync.Mutex // one bundle update at a time
}

func (a *app) entries(ctx context.Context) ([]entry, error) {
	bundle, _, err := a.store.read(ctx)
	if err != nil {
		return nil, err
	}
	return parseBundle(bundle)
}

// update reads, changes and writes the bundle, again if another writer got in first.
func (a *app) update(ctx context.Context, change func([]entry) ([]entry, error)) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for try := 1; ; try++ {
		bundle, handle, err := a.store.read(ctx)
		if err != nil {
			return err
		}
		entries, err := parseBundle(bundle)
		if err != nil {
			return err
		}
		if entries, err = change(entries); err != nil {
			return err
		}
		err = a.store.write(ctx, dumpBundle(entries), handle)
		if !errors.Is(err, errConflict) || try == conflictTries {
			return err
		}
	}
}

// enrol adds a device and returns its PKCS#12 file. The file is built before
// the bundle is written, so a failure leaves no certificate without a key.
func (a *app) enrol(ctx context.Context, name, owner, password string, legacy bool) ([]byte, entry, error) {
	var file []byte
	var added entry
	err := a.update(ctx, func(entries []entry) ([]entry, error) {
		entries, key, device, err := addDevice(entries, name, owner, a.days, a.maxDevices, a.now())
		if err != nil {
			return nil, err
		}
		if file, err = toPKCS12(key, device.cert, password, legacy); err != nil {
			return nil, err
		}
		added = device
		return entries, nil
	})
	return file, added, err
}

func (a *app) revoke(ctx context.Context, fingerprint string) (entry, error) {
	var removed entry
	err := a.update(ctx, func(entries []entry) ([]entry, error) {
		var err error
		entries, removed, err = removeDevice(entries, fingerprint)
		return entries, err
	})
	return removed, err
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() { // answer, so a bug does not look like a dropped connection
		if p := recover(); p != nil {
			a.log.Error("panic", "path", r.URL.Path, "panic", p)
			text(w, http.StatusInternalServerError, "Internal error. See the pod log.")
		}
	}()
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		a.get(w, r)
	case http.MethodPost:
		a.post(w, r)
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		text(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (a *app) get(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		text(w, http.StatusOK, "ok")
		return
	}
	user, ok := signedInUser(r)
	if !ok {
		text(w, http.StatusForbidden, noUser)
		return
	}
	if r.URL.Path != "/" {
		text(w, http.StatusNotFound, "Not found")
		return
	}
	a.page(w, r, http.StatusOK, pageData{User: user})
}

func (a *app) post(w http.ResponseWriter, r *http.Request) {
	user, ok := signedInUser(r)
	if !ok {
		text(w, http.StatusForbidden, noUser)
		return
	}
	// A login cookie shared across sibling hosts would let another site there post here.
	if !sameOrigin(r, a.origin) {
		text(w, http.StatusForbidden, "Cross-site request refused.")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		text(w, http.StatusRequestEntityTooLarge, "Request too large")
		return
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		text(w, http.StatusBadRequest, "The form does not parse")
		return
	}
	data := pageData{User: user, Name: form.Get("name"), Password: form.Get("password"), Legacy: form.Get("format") == "legacy"}
	switch r.URL.Path {
	case "/enrol":
		err = a.postEnrol(w, r, data)
	case "/revoke":
		err = a.postRevoke(w, r, data, form.Get("fingerprint"))
	default:
		text(w, http.StatusNotFound, "Not found")
		return
	}
	var problem userError
	switch {
	case err == nil:
	case errors.As(err, &problem):
		data.Error = string(problem)
		a.page(w, r, http.StatusBadRequest, data)
	default:
		a.log.Error("update_failed", "user", user, "path", r.URL.Path, "error", err.Error())
		text(w, http.StatusServiceUnavailable, "The certificate bundle could not be updated. Reload the page to see what it holds.")
	}
}

func (a *app) postEnrol(w http.ResponseWriter, r *http.Request, data pageData) error {
	if err := checkPassword(data.Password); err != nil {
		return err
	}
	file, device, err := a.enrol(r.Context(), data.Name, data.User, data.Password, data.Legacy)
	if err != nil {
		return err
	}
	a.log.Info("enrolled", "user", data.User, "device", device.name, "subject", device.cert.Subject.String(),
		"fingerprint", device.fingerprint, "expires", device.cert.NotAfter.UTC().Format(time.RFC3339))
	filename := strings.Trim(filenameRE.ReplaceAllString(device.name, "-"), "-.")
	if filename == "" {
		filename = "device"
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`.p12"`)
	send(w, http.StatusOK, "application/x-pkcs12", file)
	return nil
}

func (a *app) postRevoke(w http.ResponseWriter, r *http.Request, data pageData, fingerprint string) error {
	removed, err := a.revoke(r.Context(), fingerprint)
	if err != nil {
		return err
	}
	a.log.Info("revoked", "user", data.User, "device", removed.name, "subject", removed.cert.Subject.String(),
		"fingerprint", removed.fingerprint)
	a.page(w, r, http.StatusOK, pageData{
		User:    data.User,
		Message: removed.name + " is revoked. Traefik refuses new connections from it once it has reloaded the bundle.",
	})
	return nil
}

// sameOrigin reports whether a browser made the request from this site's own
// pages. Sec-Fetch-Site is the browser's own verdict and page script cannot
// set it. Browsers without it are judged by Origin, which is "null" when the
// page's Referrer-Policy is no-referrer, so the pages send same-origin.
func sameOrigin(r *http.Request, origin string) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site == "same-origin"
	}
	return r.Header.Get("Origin") == origin
}

// signedInUser is the person the forward-auth proxy reported. The header must
// appear exactly once: a second value would mean the ingress let a client's through.
func signedInUser(r *http.Request) (string, bool) {
	values := r.Header.Values(userHeader)
	if len(values) != 1 {
		return "", false
	}
	email := strings.TrimSpace(values[0])
	if !emailRE.MatchString(email) || strings.Count(email, "@") != 1 || strings.ContainsAny(email, `<>"`) {
		return "", false
	}
	return email, true
}

type pageData struct {
	User, Message, Error string
	Name, Password       string
	Legacy               bool
	MinPassword          int
	MaxPassword          int
	Entries              []pageEntry
}

type pageEntry struct {
	Name, Owner, Created, Expires, Subject, Fingerprint string
	Device, Expired                                     bool
}

// page renders the bundle with the form. data carries what the person typed.
func (a *app) page(w http.ResponseWriter, r *http.Request, status int, data pageData) {
	entries, err := a.entries(r.Context())
	if err != nil {
		a.log.Error("bundle_unreadable", "error", err.Error())
		text(w, http.StatusServiceUnavailable, "The certificate bundle cannot be read. Nothing was changed.")
		return
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].isDevice != entries[j].isDevice {
			return entries[i].isDevice
		}
		return strings.ToLower(entries[i].name) < strings.ToLower(entries[j].name)
	})
	now := a.now()
	for _, e := range entries {
		data.Entries = append(data.Entries, pageEntry{
			Name: e.name, Owner: e.owner, Device: e.isDevice, Expired: e.expired(now),
			Created: e.cert.NotBefore.UTC().Format(dateLayout), Expires: e.cert.NotAfter.UTC().Format(dateLayout),
			Subject: e.cert.Subject.String(), Fingerprint: e.fingerprint,
		})
	}
	data.MinPassword, data.MaxPassword = minPassword, maxPassword
	if data.Password == "" {
		if data.Password, err = suggestPassword(); err != nil {
			panic(err)
		}
	}
	var out bytes.Buffer
	if err := page.Execute(&out, data); err != nil {
		panic(err)
	}
	send(w, status, "text/html; charset=utf-8", out.Bytes())
}

// suggestPassword makes four groups of four characters, about 79 bits.
func suggestPassword() (string, error) {
	var out strings.Builder
	size := big.NewInt(int64(len(passwordSet)))
	for i := range 16 {
		if i > 0 && i%4 == 0 {
			out.WriteByte('-')
		}
		n, err := rand.Int(rand.Reader, size)
		if err != nil {
			return "", err
		}
		out.WriteByte(passwordSet[n.Int64()])
	}
	return out.String(), nil
}

func send(w http.ResponseWriter, status int, contentType string, body []byte) {
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "same-origin") // no-referrer would turn a form post's Origin into "null"
	h.Set("Content-Security-Policy", contentCSP)
	w.WriteHeader(status)
	_, _ = w.Write(body) // the client has gone; nothing to do
}

func text(w http.ResponseWriter, status int, message string) {
	send(w, status, "text/plain; charset=utf-8", []byte(message+"\n"))
}
