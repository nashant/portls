// PorTLS is a portal where devices enrol for mutual TLS behind Traefik. It
// issues one self-signed client certificate per device and adds it to the
// bundle Traefik trusts. Removing a certificate from the bundle revokes that
// device. See README.md.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type config struct {
	namespace, secret string
	origin            string
	days, maxDevices  int
	listen            string
	apiHost, apiPort  string
}

func loadConfig(getenv func(string) string) (config, error) {
	c := config{
		namespace: getenv("BUNDLE_NAMESPACE"),
		secret:    getenv("BUNDLE_SECRET"),
		origin:    strings.TrimRight(getenv("ORIGIN"), "/"),
		listen:    getenv("LISTEN_ADDR"),
		apiHost:   getenv("KUBERNETES_SERVICE_HOST"),
		apiPort:   getenv("KUBERNETES_SERVICE_PORT"),
	}
	for name, value := range map[string]string{
		"BUNDLE_NAMESPACE": c.namespace, "BUNDLE_SECRET": c.secret, "ORIGIN": c.origin, "KUBERNETES_SERVICE_HOST": c.apiHost,
	} {
		if value == "" {
			return config{}, fmt.Errorf("%s is not set", name)
		}
	}
	origin, err := url.Parse(c.origin)
	if err != nil || (origin.Scheme != "https" && origin.Scheme != "http") || origin.Host == "" || origin.Path != "" || origin.RawQuery != "" {
		return config{}, fmt.Errorf("ORIGIN %q is not an origin such as https://portls.example.com", c.origin)
	}
	if c.days, err = positive(getenv, "CERT_DAYS", 730); err != nil {
		return config{}, err
	}
	if c.maxDevices, err = positive(getenv, "MAX_DEVICES", 50); err != nil {
		return config{}, err
	}
	if c.listen == "" {
		c.listen = ":8080"
	}
	if c.apiPort == "" {
		c.apiPort = "443"
	}
	return c, nil
}

func positive(getenv func(string) string, name string, fallback int) (int, error) {
	value := getenv(name)
	if value == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("%s %q is not a positive whole number", name, value)
	}
	return n, nil
}

// run serves until ctx ends. ready, if not nil, gets the address once it listens.
func run(ctx context.Context, getenv func(string) string, saDir string, log *slog.Logger, ready chan<- net.Addr) error {
	c, err := loadConfig(getenv)
	if err != nil {
		return err
	}
	bundle, err := newSecretStore(c.namespace, c.secret, saDir, c.apiHost, c.apiPort)
	if err != nil {
		return err
	}
	server := &http.Server{
		Handler:           &app{store: bundle, origin: c.origin, days: c.days, maxDevices: c.maxDevices, log: log, now: time.Now},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	listener, err := new(net.ListenConfig).Listen(ctx, "tcp", c.listen)
	if err != nil {
		return err
	}
	log.Info("listening", "address", listener.Addr().String(), "origin", c.origin)
	if ready != nil {
		ready <- listener.Addr()
	}
	stopped := make(chan error, 1)
	go func() {
		<-ctx.Done()
		grace, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		stopped <- server.Shutdown(grace)
	}()
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return <-stopped
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Getenv, serviceAccountDir, log, nil); err != nil {
		log.Error("stopped", "error", err.Error())
		stop()
		os.Exit(1)
	}
}
