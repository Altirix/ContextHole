package main

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

var scratch string

// A side has no way to stop, so it may still write to its folder when its test is over. These
// folders stay until all tests are done.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "contexthole")
	if err != nil {
		log.Fatal(err)
	}
	scratch = dir
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func folder(t *testing.T, name string) string {
	t.Helper()
	dir := filepath.Join(scratch, t.Name(), name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func write(t *testing.T, file, text string) string {
	t.Helper()
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

// settings starts from nothing, whatever the machine of the test has set.
func settings(t *testing.T, set map[string]string) {
	t.Helper()
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "CH_") {
			t.Setenv(name, "")
		}
	}
	for name, value := range set {
		t.Setenv(name, value)
	}
}

// started runs one side until the end of the test.
func started(t *testing.T, side func(*listeners) error) error {
	t.Helper()
	l := &listeners{failed: make(chan error, 9)}
	err := side(l)
	t.Cleanup(func() {
		for _, s := range l.servers {
			_ = s.Close()
		}
		for _, c := range l.closers {
			_ = c.Close()
		}
	})
	return err
}

func TestSecretsComeFromTheSettingOrAFile(t *testing.T) {
	dir := t.TempDir()
	settings(t, map[string]string{"CH_X": "plain"})
	if v, err := secret("CH_X"); v != "plain" || err != nil {
		t.Errorf("got %q, %v", v, err)
	}
	t.Setenv("CH_X_FILE", write(t, filepath.Join(dir, "x"), " from the file\n"))
	if v, err := secret("CH_X"); v != "from the file" || err != nil {
		t.Errorf("got %q, %v", v, err)
	}
	// Falling back to nothing would switch the setting off without a word.
	t.Setenv("CH_X_FILE", filepath.Join(dir, "missing"))
	if v, err := secret("CH_X"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a file that is missing gives %q, %v", v, err)
	}
	t.Setenv("CH_X_FILE", write(t, filepath.Join(dir, "empty"), "\n"))
	if v, err := secret("CH_X"); err == nil {
		t.Errorf("an empty file gives %q", v)
	}
}

func TestListsAreSplitByCommasAndSpaces(t *testing.T) {
	settings(t, map[string]string{"CH_X": ":80, :81  :82,"})
	if got := list("CH_X", ":1"); !slices.Equal(got, []string{":80", ":81", ":82"}) {
		t.Errorf("got %q", got)
	}
	for value, want := range map[string][]string{"": {"a", "b"}, "none": {}, "c": {"c"}} {
		t.Setenv("CH_X", value)
		if got := listOrNone("CH_X", "a,b"); !slices.Equal(got, want) {
			t.Errorf("%q gives %q, want %q", value, got, want)
		}
	}
}

func TestTheDashboardTokenIsMadeOnce(t *testing.T) {
	dir := t.TempDir()
	settings(t, map[string]string{"CH_PANEL_DATA": dir})
	made, err := dashToken()
	if err != nil || len(made) != 48 {
		t.Fatalf("got %q, %v", made, err)
	}
	if again, err := dashToken(); again != made || err != nil {
		t.Errorf("the second start has %q, %v and not %q", again, err, made)
	}
	info, err := os.Stat(filepath.Join(dir, "dashboard-token"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("others can read the token: %s", info.Mode())
	}
	t.Setenv("CH_DASH_TOKEN", "sixteen-letters!")
	if own, err := dashToken(); own != "sixteen-letters!" || err != nil {
		t.Errorf("got %q, %v", own, err)
	}
	t.Setenv("CH_DASH_TOKEN", "fifteen-letters")
	if short, err := dashToken(); err == nil {
		t.Errorf("a token that is too short is taken: %q", short)
	}
}

func TestBadSettingsStopTheStart(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	for _, c := range []struct {
		side        func(*listeners) error
		name, value string
	}{
		{startTrap, "CH_MAX_LOG_MB", "0"},
		{startTrap, "CH_MAX_LOG_MB", "1GB"},
		{startTrap, "CH_MAX_DELAY", "46s"},
		{startTrap, "CH_MAX_DELAY", "4"},
		{startTrap, "CH_KEEP_DAYS", "-1"},
		{startTrap, "CH_TRUSTED_PROXIES", "10.0.0.5"},
		{startTrap, "CH_CANARY_AWS", "no key"},
		{startTrap, "CH_CANARY_AWS_FILE", missing},
		{startTrap, "CH_SSH_ADDR", "2222"},
		{startPanel, "CH_ALERTS", "agent,none"},
		{startPanel, "CH_WEBHOOK_FORMAT", "teams"},
		{startPanel, "CH_WEBHOOK_URL_FILE", missing},
		{startPanel, "CH_DASH_TOKEN_FILE", missing},
		{startPull, "CH_PULL_ADDR", ""},
		{startPull, "CH_PULL_ADDR", "192.0.2.1"},
		{startPull, "CH_PULL_KEY", ""},
		{startPull, "CH_PULL_HOST_KEY", "no key"},
	} {
		t.Run(c.name+"="+filepath.Base(c.value), func(t *testing.T) {
			dir := t.TempDir()
			settings(t, map[string]string{"CH_DATA": dir, "CH_PANEL_DATA": dir, "CH_TRAP_ADDR": "none", "CH_DASH_ADDR": "127.0.0.1:0",
				"CH_PULL_ADDR": "192.0.2.1:22", "CH_PULL_KEY": "key"})
			t.Setenv(c.name, c.value)
			err := started(t, c.side)
			if err == nil {
				t.Fatal("it starts")
			}
			if !strings.Contains(err.Error(), strings.TrimSuffix(c.name, "_FILE")) {
				t.Errorf("the message does not name the setting: %v", err)
			}
		})
	}
}

// A trap may have only a shell, and must not open a port that nobody asked for.
func TestATrapWithoutAWebSide(t *testing.T) {
	settings(t, map[string]string{"CH_DATA": folder(t, "data"), "CH_TRAP_ADDR": "none", "CH_SSH_ADDR": "127.0.0.1:0"})
	busy, err := net.Listen("tcp", "127.0.0.1:8080") // the default, which would now fail
	if err == nil {
		defer func() { _ = busy.Close() }()
	}
	if err := started(t, startTrap); err != nil {
		t.Fatal(err)
	}
	for tries := 0; ; tries++ {
		if err = health(nil); err == nil {
			return
		}
		if tries == 50 {
			t.Fatal("no sign of life:", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestOnlyTheChosenAlertsArePosted(t *testing.T) {
	for _, c := range []struct {
		alerts string
		posted bool
	}{{"", true}, {"lure", true}, {"none", false}} {
		t.Run("CH_ALERTS="+c.alerts, func(t *testing.T) {
			got := make(chan struct{}, 9)
			hook := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { got <- struct{}{} }))
			defer hook.Close()
			dir, panel, now := folder(t, "data"), folder(t, "panel"), time.Now().UTC()
			write(t, filepath.Join(panel, "alerted-until"), now.Add(-time.Hour).Format(time.RFC3339Nano))
			write(t, filepath.Join(dir, "events.jsonl"), fmt.Sprintf(`{"t":%q,"type":"lure","visitor":"aa","ip":"192.0.2.1","placement":"web-01","prize":"db"}`+"\n",
				now.Add(-time.Minute).Format(time.RFC3339Nano)))
			settings(t, map[string]string{"CH_DATA": dir, "CH_PANEL_DATA": panel, "CH_ALERTS": c.alerts, "CH_WEBHOOK_URL": hook.URL, "CH_DASH_ADDR": "127.0.0.1:0"})
			if err := started(t, startPanel); err != nil {
				t.Fatal(err)
			}
			posted := false
			select {
			case <-got:
				posted = true
			case <-time.After(3 * time.Second):
			}
			if posted != c.posted {
				t.Errorf("posted: %t, want %t", posted, c.posted)
			}
		})
	}
}

func TestHealthAsksWhereTheDashboardListens(t *testing.T) {
	status := http.StatusOK
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			t.Errorf("asked for %s", r.URL.Path)
		}
		w.WriteHeader(status)
	}))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Listener.Close()
	s.Listener = l
	s.Start()
	defer s.Close()
	_, port, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	panel := []string{"panel"}
	for _, host := range []string{"", "0.0.0.0", "[::]", "127.0.0.1", "localhost"} {
		settings(t, map[string]string{"CH_DASH_ADDR": host + ":" + port})
		if err := health(panel); err != nil {
			t.Errorf("a dashboard on %q is reported as down: %v", host, err)
		}
	}
	for _, address := range []string{"127.0.0.1", "[::1]:x"} {
		t.Setenv("CH_DASH_ADDR", address)
		if health(panel) == nil {
			t.Errorf("%q is healthy", address)
		}
	}
	t.Setenv("CH_DASH_ADDR", "127.0.0.1:"+port)
	if status = http.StatusBadGateway; health(panel) == nil {
		t.Error("a dashboard that fails is healthy")
	}

	// Another address of this machine, where nothing answers on the usual one.
	other, err := net.Listen("tcp", "127.0.0.3:0")
	if err != nil {
		t.Skip("only Linux has more than one loopback address:", err)
	}
	own := &http.Server{Handler: http.NotFoundHandler(), ReadHeaderTimeout: time.Second}
	go func() { _ = own.Serve(other) }()
	defer func() { _ = own.Close() }()
	t.Setenv("CH_DASH_ADDR", other.Addr().String())
	if err := health(panel); err == nil || err.Error() != "status 404" {
		t.Errorf("another server was asked: %v", err)
	}
}

// Compose drops a setting in .env that it does not name, without a word.
func TestComposePassesTheSettingsOn(t *testing.T) {
	compose, err := os.ReadFile("docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	for name := range strings.FieldsSeq(`CH_PUBLIC_URL CH_TRAP_ADDR CH_TLS_ADDR CH_TLS_CERT CH_TLS_KEY CH_SSH_ADDR CH_TELNET_ADDR CH_POSTGRES_ADDR
		CH_MAX_DELAY CH_MAX_LOG_MB CH_KEEP_DAYS CH_CANARY_AWS CH_CANARY_AWS_FILE CH_SCENARIOS CH_SCENARIOS_ON CH_TRUSTED_PROXIES
		CH_DASH_TOKEN CH_DASH_TOKEN_FILE CH_WEBHOOK_URL CH_WEBHOOK_URL_FILE CH_WEBHOOK_FORMAT CH_ALERTS`) {
		if !strings.Contains(string(compose), "\n      "+name+": ${"+name+":") {
			t.Errorf("docker-compose.yml drops %s", name)
		}
	}
}

// Every page that a scenario points at must get past the web server in front.
func TestTheNginxRuleSendsTheCluesOver(t *testing.T) {
	guide, err := os.ReadFile("docs/LURES.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`location ~ (\S+) \{`).FindSubmatch(guide)
	if m == nil {
		t.Fatal("no rule in docs/LURES.md")
	}
	rule, pages := regexp.MustCompile(string(m[1])), 0
	scenarios := os.DirFS("internal/trap/scenarios")
	files, err := fs.Glob(scenarios, "*.scenario")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		text, err := fs.ReadFile(scenarios, f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(text), "\nenabled: yes") {
			continue
		}
		for _, p := range regexp.MustCompile(`(?m)^=== web (\S+)`).FindAllSubmatch(text, -1) {
			if pages++; !rule.Match(p[1]) {
				t.Errorf("%s: %s stays on the real web server", f, p[1])
			}
		}
	}
	if pages == 0 {
		t.Error("no pages found")
	}
}
