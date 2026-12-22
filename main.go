// ContextHole lures AI attack agents into an arcade nobody can win.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"log/slog"
	"net"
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
	case "score":
		err = score(args)
	case "scenarios":
		err = scenarios(args)
	case "token":
		err = showToken()
	case "health":
		err = health()
	default:
		err = fmt.Errorf("unknown command %q, use serve, lure, simulate, score, scenarios, token or health", cmd)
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
	for _, p := range list("CH_TRUSTED_PROXIES", "") {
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
	// A mistake in one file leaves out that scenario, and never stops the trap.
	if store.Scenarios, err = trap.LoadScenarios(os.Getenv("CH_SCENARIOS")); err != nil {
		slog.Error("some scenarios are left out", "err", err)
	}
	token, err := dashToken()
	if err != nil {
		return err
	}

	aws, err := secret("CH_CANARY_AWS")
	if err != nil {
		return err
	}
	canary, err := trap.ParseCanary(aws)
	if err != nil {
		return fmt.Errorf("CH_CANARY_AWS: %w", err)
	}

	shellPort := ""
	if ssh := list("CH_SSH_ADDR", ""); len(ssh) > 0 {
		if _, shellPort, err = net.SplitHostPort(ssh[0]); err != nil {
			return fmt.Errorf("CH_SSH_ADDR: %w", err)
		}
	}
	public := &trap.Server{Store: store, PublicURL: os.Getenv("CH_PUBLIC_URL"), MaxDelay: delay, Proxies: proxies, Canary: canary,
		Shell: shellPort != "", SSHPort: shellPort, Database: len(list("CH_POSTGRES_ADDR", "")) > 0}
	private := &trap.Dashboard{Store: store, Token: token}
	limits := &trap.Limits{Proxies: proxies}
	web, panel := newServer(public.Handler()), newServer(private.Handler())
	web.ErrorLog = log.New(io.Discard, "", 0) // or every broken TLS handshake would be a line in the journal
	failed := make(chan error, 1)
	open := func(name string, addresses []string, listen func(string) (net.Listener, error), serve func(net.Listener) error) error {
		for _, a := range addresses {
			l, err := listen(a)
			if err != nil {
				return err
			}
			slog.Info("listening", "for", name, "address", a)
			go func() {
				select {
				case failed <- serve(l):
				default:
				}
			}()
		}
		return nil
	}
	if err := open("dashboard", []string{env("CH_DASH_ADDR", "127.0.0.1:9090")}, func(a string) (net.Listener, error) { return net.Listen("tcp", a) }, panel.Serve); err != nil {
		return err
	}
	if err := open("web", list("CH_TRAP_ADDR", ":8080"), limits.Listen, web.Serve); err != nil {
		return err
	}
	if secure := list("CH_TLS_ADDR", ""); len(secure) > 0 {
		config, err := trap.TLS(os.Getenv("CH_TLS_CERT"), os.Getenv("CH_TLS_KEY"))
		if err != nil {
			return fmt.Errorf("CH_TLS_CERT and CH_TLS_KEY: %w", err)
		}
		if err := open("web with TLS", secure, limits.Listen, func(l net.Listener) error { return web.Serve(tls.NewListener(l, config)) }); err != nil {
			return err
		}
	}
	if err := open("SSH", list("CH_SSH_ADDR", ""), limits.Listen, public.ServeSSH); err != nil {
		return err
	}
	if err := open("Telnet", list("CH_TELNET_ADDR", ""), limits.Listen, public.ServeTelnet); err != nil {
		return err
	}
	if err := open("PostgreSQL", list("CH_POSTGRES_ADDR", ""), limits.Listen, public.ServeDatabase); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	select {
	case err = <-failed:
	case <-ctx.Done():
		err = nil
	}
	end, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	web.Shutdown(end)
	panel.Shutdown(end)
	return err
}

// list reads a setting with one or more addresses, split by commas or spaces.
func list(name, fallback string) []string {
	return strings.Fields(strings.ReplaceAll(env(name, fallback), ",", " "))
}

func newServer(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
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
	fmt.Fprintf(os.Stderr, "\n  Dashboard token written to %s, show it with: contexthole token\n\n", file)
	return t, os.WriteFile(file, []byte(t+"\n"), 0o600)
}

// scenarios checks the scenario files and lists them.
func scenarios(args []string) error {
	dir := os.Getenv("CH_SCENARIOS")
	if len(args) > 0 {
		dir = args[0]
	}
	found, err := trap.LoadScenarios(dir)
	for _, sc := range found {
		state := "off"
		if sc.Enabled {
			state = fmt.Sprintf("on, %d%% of visitors with: %s", sc.Share, strings.Join(sc.When, " "))
		}
		fmt.Printf("%-24s %s\n", sc.Name, state)
	}
	return err
}

// showToken prints the dashboard token. The Docker image has no shell or cat.
func showToken() error {
	t, err := secret("CH_DASH_TOKEN")
	if err == nil && t == "" {
		var b []byte
		b, err = os.ReadFile(filepath.Join(dataDir(), "dashboard-token"))
		t = strings.TrimSpace(string(b))
	}
	if err != nil {
		return err
	}
	fmt.Println(t)
	return nil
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
