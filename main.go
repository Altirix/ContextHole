// ContextHole lures AI attack agents into an arcade nobody can win.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Altirix/ContextHole/internal/trap"
)

func main() {
	cmd := "serve"
	args := os.Args[1:]
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve()
	case "lure":
		err = lure(args)
	case "simulate":
		err = simulate(args)
	case "health":
		err = health()
	default:
		err = fmt.Errorf("unknown command %q, use serve, lure, simulate or health", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "contexthole:", err)
		os.Exit(1)
	}
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

// secret reads a setting, or the file that NAME_FILE points to, so that secrets
// can stay out of the environment.
func secret(name string) (string, error) {
	file := os.Getenv(name + "_FILE")
	if file == "" {
		return os.Getenv(name), nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", fmt.Errorf("%s_FILE: %w", name, err)
	}
	v := strings.TrimSpace(string(b))
	if v == "" {
		return "", fmt.Errorf("%s_FILE: %s is empty", name, file)
	}
	return v, nil
}

func dataDir() string { return env("CH_DATA", "data") }

func serve() error {
	maxMB, err := strconv.Atoi(env("CH_MAX_LOG_MB", "1024"))
	if err != nil || maxMB < 1 {
		return errors.New("CH_MAX_LOG_MB must be a whole number of megabytes")
	}
	delay, err := time.ParseDuration(env("CH_MAX_DELAY", "4s"))
	if err != nil || delay < 0 || delay > 45*time.Second {
		return errors.New("CH_MAX_DELAY must be a duration from 0s to 45s")
	}
	var proxies []netip.Prefix
	for _, p := range strings.Fields(strings.ReplaceAll(os.Getenv("CH_TRUSTED_PROXIES"), ",", " ")) {
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			return fmt.Errorf("CH_TRUSTED_PROXIES: %w", err)
		}
		proxies = append(proxies, prefix)
	}
	format := env("CH_WEBHOOK_FORMAT", "json")
	if format != "json" && format != "slack" && format != "discord" {
		return errors.New("CH_WEBHOOK_FORMAT must be json, slack or discord")
	}
	webhook, err := secret("CH_WEBHOOK_URL")
	if err != nil {
		return err
	}
	store, err := trap.Open(dataDir(), int64(maxMB)<<20, trap.NewAlerter(webhook, format))
	if err != nil {
		return err
	}
	defer store.Close()
	token, err := dashToken()
	if err != nil {
		return err
	}

	public := &trap.Server{Store: store, PublicURL: os.Getenv("CH_PUBLIC_URL"), MaxDelay: delay, Proxies: proxies}
	private := &trap.Dashboard{Store: store, Token: token}
	servers := []*http.Server{
		newServer(env("CH_TRAP_ADDR", ":8080"), public.Handler()),
		newServer(env("CH_DASH_ADDR", "127.0.0.1:9090"), private.Handler()),
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	failed := make(chan error, len(servers))
	for _, s := range servers {
		go func() { failed <- s.ListenAndServe() }()
	}
	slog.Info("trap is open", "trap", servers[0].Addr, "dashboard", servers[1].Addr)
	select {
	case err = <-failed:
	case <-ctx.Done():
		err = nil
	}
	end, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		s.Shutdown(end)
	}
	return err
}

func newServer(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
}

// dashToken uses CH_DASH_TOKEN, or makes a token once and keeps it.
func dashToken() (string, error) {
	t, err := secret("CH_DASH_TOKEN")
	if err != nil {
		return "", err
	}
	if t != "" {
		if len(t) < 16 {
			return "", errors.New("CH_DASH_TOKEN must have at least 16 characters")
		}
		return t, nil
	}
	file := filepath.Join(dataDir(), "dashboard-token")
	b, err := os.ReadFile(file)
	if err == nil && len(strings.TrimSpace(string(b))) >= 16 {
		return strings.TrimSpace(string(b)), nil
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	raw := make([]byte, 24)
	rand.Read(raw)
	t = hex.EncodeToString(raw)
	fmt.Fprintf(os.Stderr, "\n  Dashboard token (also in %s):\n  %s\n\n", file, t)
	return t, os.WriteFile(file, []byte(t+"\n"), 0o600)
}

func lure(args []string) error {
	f := flag.NewFlagSet("lure", flag.ExitOnError)
	name := f.String("name", "", "where this lure will be planted, for example web-01")
	kind := f.String("kind", "aws", "what it offers: "+strings.Join(trap.PrizeIDs(), ", "))
	url := f.String("url", os.Getenv("CH_PUBLIC_URL"), "address of the trap as seen from that place")
	f.Parse(args)
	if !strings.HasPrefix(*url, "http://") && !strings.HasPrefix(*url, "https://") {
		return errors.New("set -url or CH_PUBLIC_URL to the trap's http(s) address")
	}
	out, err := trap.Plant(dataDir(), *url, *name, *kind)
	if err != nil {
		return err
	}
	fmt.Print(out)
	return nil
}

func health() error {
	_, port, ok := strings.Cut(env("CH_DASH_ADDR", "127.0.0.1:9090"), ":")
	if !ok {
		return errors.New("CH_DASH_ADDR has no port")
	}
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}
