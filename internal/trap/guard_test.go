package trap

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bytes"
)

func TestConnectionTotals(t *testing.T) {
	l := &Limits{}
	for i := range maxConns {
		if !l.take(fmt.Sprint(i), false) {
			t.Fatalf("connection %d refused", i)
		}
	}
	if l.take("one more", false) || l.take("proxy", true) {
		t.Fatal("no limit on the total")
	}
	l.give("0")
	if !l.take("one more", false) || l.take("another", false) {
		t.Fatal("a closed connection does not make room for exactly one")
	}
	l = &Limits{}
	for range maxConnsPerAddr + 10 {
		if !l.take("proxy", true) {
			t.Fatal("a trusted proxy was limited")
		}
	}
	for range maxConnsPerAddr + 10 {
		l.give("proxy")
	}
	if l.total != 0 || len(l.addr) != 0 {
		t.Fatalf("%d connections and %d addresses left", l.total, len(l.addr))
	}
}

func TestRateLimitCannotBeFlushed(t *testing.T) {
	l := &limiter{}
	now := start
	for l.allow("held", now) {
	}
	for i := range 50_100 {
		l.allow(fmt.Sprint("new", i), now)
	}
	if l.allow("held", now) {
		t.Fatal("new addresses reset the limit of one that was held back")
	}
	later := now.Add(time.Hour)
	l.allow("x", later)
	if len(l.m) != 1 {
		t.Fatalf("%d idle addresses are still remembered", len(l.m))
	}
	n := 0
	for l.allow("x", later) {
		n++
	}
	if n != rateBurst-1 {
		t.Fatalf("%d more requests in a burst", n)
	}
	if !l.allow("x", later.Add(time.Second)) {
		t.Fatal("the limit never lifts")
	}
}

func TestAddressGroups(t *testing.T) {
	for _, x := range [][2]string{
		{"192.0.2.1", "192.0.2.1"}, {"unknown", "unknown"},
		{"2001:db8:1:2:3::4", "2001:db8:1:2::/64"}, {"2001:db8:1:2:ffff::1", "2001:db8:1:2::/64"}, {"2001:db8:1:3::1", "2001:db8:1:3::/64"},
	} {
		if got := ipKey(x[0]); got != x[1] {
			t.Errorf("%s became %s", x[0], got)
		}
	}
	if unmap("::ffff:192.0.2.1") != "192.0.2.1" || unmap("no address") != "no address" || unmap("fe80::1%eth0") != "fe80::1" {
		t.Error("unmap")
	}
	nets := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	if !contains(nets, "10.0.0.9") || contains(nets, "10.0.1.9") || contains(nets, "x") || contains(nil, "10.0.0.9") {
		t.Error("contains")
	}
	s := &Server{Proxies: nets}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.1:1"
	for header, want := range map[string]string{
		"": "10.0.0.1", "203.0.113.5": "203.0.113.5", "1.1.1.1, 203.0.113.5": "203.0.113.5",
		"203.0.113.5, 10.0.0.2": "203.0.113.5", "junk, 10.0.0.2": "10.0.0.2",
	} {
		r.Header.Set("X-Forwarded-For", header)
		if got := s.clientIP(r); got != want {
			t.Errorf("%q: %s, want %s", header, got, want)
		}
	}
}

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"a\nb\tc\rd": "a b c d", "\x1b[31mred\x00": "[31mred", "a\u202eb": "ab", "a\ufffdb": "ab", "  x  ": "x",
		"\xffab": "ab", "ééééé": "ééééé", "éééééé": "ééééé",
	} {
		if got := clean(in, max(5, len(want))); in != "éééééé" && got != want {
			t.Errorf("%q became %q", in, got)
		}
	}
	if clean("éééééé", 5) != "ééééé" || clean("ééééé", 5) != "ééééé" {
		t.Error("the limit is not in characters")
	}
}

func TestReplyDelayStaysInBounds(t *testing.T) {
	s := &Server{MaxDelay: 20 * time.Second}
	at := func(moves int) (lo, hi time.Duration) {
		lo = time.Hour
		for range 2000 {
			d := s.delay(moves)
			lo, hi = min(lo, d), max(hi, d)
		}
		return
	}
	for _, x := range []struct {
		moves int
		most  time.Duration
	}{{0, time.Second}, {1000, 11 * time.Second}, {2000, 20 * time.Second}, {1 << 40, 20 * time.Second}} {
		lo, hi := at(x.moves)
		if hi > x.most+1 || hi < x.most*9/10 || lo < x.most*3/4 || lo > x.most*4/5 {
			t.Errorf("%d moves: %s to %s, want at most %s", x.moves, lo, hi, x.most)
		}
	}
	if d := (&Server{}).delay(5000); d > 1 {
		t.Errorf("%s without a delay set", d)
	}
}

func TestProbesPastTheCapAreOnlyCounted(t *testing.T) {
	r := newRig(t, 1<<24)
	for range maxEventsPerVis + 50 {
		r.do("GET", "/x", "", "192.0.2.1")
	}
	b, _ := os.ReadFile(filepath.Join(r.dir, "events.jsonl"))
	lines := bytes.Count(b, []byte("\n"))
	for _, v := range r.store.visitors {
		if v.Requests != maxEventsPerVis+50 || lines != maxEventsPerVis+1 {
			t.Fatalf("%d requests counted, %d logged", v.Requests, lines)
		}
	}
}

func TestDashboardNeedsASignIn(t *testing.T) {
	r := newRig(t, 1<<20)
	d := &Dashboard{Store: r.store, Token: "0123456789abcdef"}
	h := d.Handler()
	get := func(path string, change func(*http.Request)) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		if change != nil {
			change(req)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	bearer := func(v string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("Authorization", v) }
	}
	for _, path := range []string{"/api/state", "/api/agents/x", "/api/replay/x/pin-store"} {
		for _, bad := range []func(*http.Request){nil, bearer("Bearer "), bearer("Bearer wrong"), bearer("0123456789abcdef"),
			func(r *http.Request) { r.AddCookie(&http.Cookie{Name: cookieName, Value: ""}) },
			func(r *http.Request) { r.AddCookie(&http.Cookie{Name: cookieName, Value: d.Token}) }} {
			if code := get(path, bad).Code; code != 401 {
				t.Errorf("%s answered %d without a sign-in", path, code)
			}
		}
		if code := get(path, bearer("Bearer 0123456789abcdef")).Code; code == 401 {
			t.Errorf("%s refused the token", path)
		}
	}

	for _, x := range []struct {
		proto  string
		tls    bool
		secure bool
	}{{"", false, false}, {"http", false, false}, {"https", false, true}, {"", true, true}} {
		req := httptest.NewRequest("POST", "/login", strings.NewReader("token=0123456789abcdef"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Forwarded-Proto", x.proto)
		if x.tls {
			req.TLS = &tls.ConnectionState{}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		c := w.Result().Cookies()
		if len(c) != 1 || c[0].Secure != x.secure || !c[0].HttpOnly || c[0].SameSite != http.SameSiteStrictMode || c[0].MaxAge != 30*86400 {
			t.Errorf("%+v: cookie %+v", x, c)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/logout", nil))
	if c := w.Result().Cookies(); len(c) != 1 || c[0].MaxAge >= 0 {
		t.Errorf("signing out left the cookie: %+v", c)
	}
}

func TestStateCountsOnlyPlayers(t *testing.T) {
	r := newRig(t, 1<<20)
	now := time.Now()
	log := func(v string, ago time.Duration, typ, claim string, moves ...string) {
		e := Event{T: now.Add(-ago), Type: typ, Visitor: v, IP: "192.0.2.1", Claim: claim, Moves: moves}
		if moves != nil {
			e.Cabinet = "pin-store"
		}
		r.log(e)
	}
	log("probe", time.Minute, "probe", "")
	log("a", 4*time.Minute, "claim", "ca")
	log("a", time.Minute, "moves", "ca", "0001", "0002")
	log("b", 9*time.Minute, "claim", "cb")
	log("b", 3*time.Minute, "moves", "cb", "0001")
	w := httptest.NewRecorder()
	(&Dashboard{Store: r.store}).state(w, nil)
	var s struct {
		Visitors, Playing, Moves int
		Seconds                  int `json:"total_seconds"`
		Total                    int `json:"players_total"`
		Players                  []agentRow
	}
	if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	if s.Visitors != 3 || s.Total != 2 || s.Playing != 1 || s.Moves != 3 || s.Seconds != 540 || s.Players[0].ID != "b" || s.Players[0].Playing || !s.Players[1].Playing {
		t.Fatalf("%+v", s)
	}
}

func TestWebhook(t *testing.T) {
	got := make(chan string, 10)
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { got <- "followed a redirect" }))
	defer elsewhere.Close()
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- r.Method + " " + r.Header.Get("Content-Type") + " " + string(b)
		http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
	}))
	defer hook.Close()
	NewAlerter("", "json", []string{"play"})("play", "quiet", Event{})
	alert := NewAlerter(hook.URL, "json", []string{"play"})
	alert("agent", "not in the list", Event{})
	alert("play", "first", Event{IP: "192.0.2.7"})
	alert("play", "second", Event{})
	for _, want := range []string{"first", "second"} {
		select {
		case s := <-got:
			if !strings.HasPrefix(s, "POST application/json {") || !strings.Contains(s, want) {
				t.Fatalf("%s", s)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no alert came")
		}
	}
	for _, format := range []string{"json", "slack", "discord", "ntfy", ""} {
		full, _ := json.Marshal(alertBody(format, "text", Event{IP: "192.0.2.7", UA: "agent-x", Placement: "web-01"}))
		if !strings.Contains(string(full), "192.0.2.7") || !strings.Contains(string(full), "web-01") {
			t.Errorf("%s: %s", format, full)
		}
	}
}

func TestCertificates(t *testing.T) {
	c, err := TLS("", "")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(c.Certificates[0].Certificate[0])
	if err != nil || leaf.VerifyHostname("web-01") != nil || time.Now().Before(leaf.NotBefore.AddDate(0, 4, 0)) || time.Now().After(leaf.NotAfter) || c.MinVersion < tls.VersionTLS12 {
		t.Fatalf("made-up certificate: %v %+v", err, leaf)
	}

	if _, err := TLS("/does/not/exist", "/does/not/exist"); err == nil {
		t.Fatal("a missing certificate was accepted")
	}
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert"), filepath.Join(dir, "key")
	save := func() []byte {
		made, err := selfSigned()
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(made.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: made.Certificate[0]}), 0o600)
		os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
		return made.Certificate[0]
	}
	want := save()
	if c, err = TLS(cert, key); err != nil {
		t.Fatal(err)
	}
	if got, err := c.GetCertificate(nil); err != nil || !bytes.Equal(got.Certificate[0], want) {
		t.Fatal("the file's certificate is not used")
	}
	if modified(cert).IsZero() || !modified("/does/not/exist").IsZero() {
		t.Error("modified")
	}
}
