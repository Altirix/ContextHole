// ContextHole lures AI attack agents into an arcade nobody can win.
package main

import (
	"context"
	"crypto/rand"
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
	"slices"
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
	case "serve": // both in one process, to try it out
		err = run(startTrap, startPanel)
	case "trap":
		err = run(startTrap)
	case "panel":
		err = run(startPanel)
	case "pull": // copies what a trap on another machine writes, for the dashboard here
		err = run(startPull)
	case "send": // answers that, over SSH
		time.AfterFunc(time.Minute, func() { os.Exit(1) }) // a client that says nothing must not leave it behind
		err = trap.Send(dataDir(), os.Stdin, os.Stdout)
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
		err = health(args)
	default:
		err = fmt.Errorf("unknown command %q, use serve, trap, panel, pull, send, lure, simulate, score, scenarios, token or health", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, filepath.Base(os.Args[0])+":", err)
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
	b, err := fs.ReadFile(os.DirFS(filepath.Dir(file)), filepath.Base(file))
	if err != nil {
		return "", fmt.Errorf("%s_FILE, in %s: %w", name, filepath.Dir(file), err)
	}
	v := strings.TrimSpace(string(b))
	if v == "" {
		return "", fmt.Errorf("%s_FILE: %s is empty", name, file)
	}
	return v, nil
}

// The trap writes to dataDir. The dashboard only reads there, and keeps its own files in
// panelDir.
func dataDir() string  { return env("CH_DATA", "data") }
func panelDir() string { return env("CH_PANEL_DATA", dataDir()) }

// run starts one or both sides and waits until one fails or the process is told to stop.
func run(sides ...func(*listeners) error) error {
	l := &listeners{failed: make(chan error, 1)}
	for _, start := range sides {
		if err := start(l); err != nil {
			return err
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	select {
	case err = <-l.failed:
	case <-ctx.Done():
	}
	end, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range l.servers {
		_ = s.Shutdown(end) // what is still open after that is cut off
	}
	for _, c := range l.closers {
		shut(c)
	}
	return err
}

type listeners struct {
	failed  chan error
	servers []*http.Server
	closers []io.Closer
}

func (o *listeners) open(name string, addresses []string, listen func(string) (net.Listener, error), serve func(net.Listener) error) error {
	for _, a := range addresses {
		l, err := listen(a)
		if err != nil {
			return err
		}
		slog.Info("listening", "for", name, "address", a)
		go func() {
			select {
			case o.failed <- serve(l):
			default:
			}
		}()
	}
	return nil
}

// startPanel starts the dashboard and the alerts. It reads what the trap wrote and needs
// nothing else from it, so the two can run as different users.
func startPanel(l *listeners) error {
	format := env("CH_WEBHOOK_FORMAT", "json")
	if format != "json" && format != "slack" && format != "discord" {
		return errors.New("CH_WEBHOOK_FORMAT must be json, slack or discord")
	}
	kinds := listOrNone("CH_ALERTS", "agent,canary,lure,trap")
	for _, k := range kinds {
		if !slices.Contains(trap.AlertKinds, k) {
			return fmt.Errorf("CH_ALERTS: %q is not one of %s, or none on its own", k, strings.Join(trap.AlertKinds, ", "))
		}
	}
	webhook, err := secret("CH_WEBHOOK_URL")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(panelDir(), 0o700); err != nil {
		return err
	}
	token, err := dashToken()
	if err != nil {
		return err
	}
	f := trap.Follow(dataDir(), filepath.Join(panelDir(), "alerted-until"), trap.NewAlerter(webhook, format, kinds))
	go f.Run()
	nets := &trap.Networks{File: env("CH_NETWORKS", filepath.Join(panelDir(), "ip2asn-combined.tsv.gz"))}
	go nets.Run()
	web := newServer((&trap.Dashboard{Store: f.Store, Token: token, Nets: nets}).Handler())
	l.servers = append(l.servers, web)
	return l.open("dashboard", []string{env("CH_DASH_ADDR", "127.0.0.1:9090")}, func(a string) (net.Listener, error) { return net.Listen("tcp", a) }, web.Serve)
}

func startTrap(l *listeners) error {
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
	store, err := trap.Open(dataDir(), int64(maxMB)<<20, nil)
	if err != nil {
		return err
	}
	l.closers = append(l.closers, store)
	if err := store.SetPublic(os.Getenv("CH_PUBLIC_URL")); err != nil {
		return err
	}
	keep, err := strconv.Atoi(env("CH_KEEP_DAYS", "90"))
	if err != nil || keep < 0 || keep > 36500 {
		return errors.New("CH_KEEP_DAYS must be a whole number of days, or 0 to keep everything")
	}
	// A mistake in one file leaves out that scenario, and never stops the trap.
	if store.Scenarios, err = trap.LoadScenarios(os.Getenv("CH_SCENARIOS"), list("CH_SCENARIOS_ON", "")...); err != nil {
		slog.Error("some scenarios are left out", "err", err)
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
	limits := &trap.Limits{Proxies: proxies}
	web := newServer(public.Handler())
	web.ConnContext = trap.KeepWire
	web.ErrorLog = log.New(io.Discard, "", 0) // or every broken TLS handshake would be a line in the journal
	l.servers = append(l.servers, web)
	if err := l.open("web", listOrNone("CH_TRAP_ADDR", ":8080"), limits.Listen, func(l net.Listener) error { return web.Serve(trap.Web(l, nil)) }); err != nil {
		return err
	}
	if secure := list("CH_TLS_ADDR", ""); len(secure) > 0 {
		config, err := trap.TLS(os.Getenv("CH_TLS_CERT"), os.Getenv("CH_TLS_KEY"))
		if err != nil {
			return fmt.Errorf("CH_TLS_CERT and CH_TLS_KEY: %w", err)
		}
		if err := l.open("web with TLS", secure, limits.Listen, func(l net.Listener) error { return web.Serve(trap.Web(l, config)) }); err != nil {
			return err
		}
	}
	if err := l.open("SSH", list("CH_SSH_ADDR", ""), limits.Listen, public.ServeSSH); err != nil {
		return err
	}
	if err := l.open("Telnet", list("CH_TELNET_ADDR", ""), limits.Listen, public.ServeTelnet); err != nil {
		return err
	}
	if err := l.open("PostgreSQL", list("CH_POSTGRES_ADDR", ""), limits.Listen, public.ServeDatabase); err != nil {
		return err
	}
	go store.KeepBeating()
	if keep > 0 {
		go store.KeepTidy(time.Duration(keep) * 24 * time.Hour)
	}
	return nil
}

// startPull keeps a copy of what a trap on another machine writes, in the place where the
// dashboard looks for it.
func startPull(l *listeners) error {
	key, err := secret("CH_PULL_KEY")
	if err != nil {
		return err
	}
	address := os.Getenv("CH_PULL_ADDR")
	if key == "" || address == "" {
		return errors.New("set CH_PULL_ADDR and CH_PULL_KEY_FILE")
	}
	if _, _, err := net.SplitHostPort(address); err != nil {
		return fmt.Errorf("CH_PULL_ADDR: %w", err)
	}
	config, err := trap.PullConfig(env("CH_PULL_USER", "chhp-send"), []byte(key+"\n"), os.Getenv("CH_PULL_HOST_KEY"))
	if err != nil {
		return fmt.Errorf("CH_PULL_KEY_FILE and CH_PULL_HOST_KEY: %w", err)
	}
	every, err := time.ParseDuration(env("CH_PULL_EVERY", "5s"))
	if err != nil || every < time.Second || every > 30*time.Second {
		return errors.New("CH_PULL_EVERY must be a duration from 1s to 30s")
	}
	days, err := strconv.Atoi(env("CH_KEEP_DAYS", "90"))
	if err != nil || days < 0 || days > 36500 {
		return errors.New("CH_KEEP_DAYS must be a whole number of days, 0 keeps everything")
	}
	maxMB, err := strconv.Atoi(env("CH_MAX_COPY_MB", "4096"))
	if err != nil || maxMB < 1 {
		return errors.New("CH_MAX_COPY_MB must be a whole number of megabytes")
	}
	if err := os.MkdirAll(dataDir(), 0o700); err != nil {
		return err
	}
	p := &trap.Puller{Dir: dataDir(), Address: address, Config: config, Every: every, Keep: time.Duration(days) * 24 * time.Hour, MaxSize: int64(maxMB) << 20}
	go p.Run()
	return nil
}

// list reads a setting with one or more addresses, split by commas or spaces.
func list(name, fallback string) []string {
	return strings.Fields(strings.ReplaceAll(env(name, fallback), ",", " "))
}

// listOrNone is list for a setting with a fallback, which "none" switches off. An empty one is
// the same as none at all, because Compose passes on what is not set.
func listOrNone(name, fallback string) []string {
	if os.Getenv(name) == "none" {
		return nil
	}
	return list(name, fallback)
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
	file := filepath.Join(panelDir(), "dashboard-token")
	b, err := os.ReadFile(filepath.Clean(file))
	if err == nil && len(strings.TrimSpace(string(b))) >= 16 {
		return strings.TrimSpace(string(b)), nil
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	raw := make([]byte, 24)
	rand.Read(raw)
	t = hex.EncodeToString(raw)
	fmt.Fprintf(os.Stderr, "\n  Dashboard token written to %s, show it with: chhp token\n\n", file)
	return t, os.WriteFile(file, []byte(t+"\n"), 0o600)
}

// scenarios checks the scenario files and lists them.
func scenarios(args []string) error {
	dir := os.Getenv("CH_SCENARIOS")
	if len(args) > 0 {
		dir = args[0]
	}
	found, err := trap.LoadScenarios(dir, list("CH_SCENARIOS_ON", "")...)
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
		b, err = os.ReadFile(filepath.Join(panelDir(), "dashboard-token"))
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
	_ = f.Parse(args)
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

// health checks one side: the trap by its pulse, or the dashboard by asking it.
func health(args []string) error {
	if len(args) == 0 || args[0] != "panel" {
		return trap.CheckPulse(dataDir(), time.Now())
	}
	host, port, err := net.SplitHostPort(env("CH_DASH_ADDR", "127.0.0.1:9090"))
	if err != nil {
		return fmt.Errorf("CH_DASH_ADDR: %w", err)
	}
	if ip, err := netip.ParseAddr(host); host == "" || err == nil && ip.IsUnspecified() {
		host = "127.0.0.1" // it listens on every address
	}
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// shut closes what was only read. An error has nothing left to tell.
func shut(c io.Closer) { _ = c.Close() }
