package trap

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Altirix/ContextHole/internal/games"
)

type rig struct {
	t      testing.TB
	dir    string
	store  *Store
	srv    *Server
	h      http.Handler
	alerts []string
}

func newRig(t testing.TB, maxLog int64) *rig {
	r := &rig{t: t, dir: t.TempDir()}
	st, err := Open(r.dir, maxLog, func(_, s string, _ Event) { r.alerts = append(r.alerts, s) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { shut(st) })
	r.store = st
	r.srv = &Server{Store: st}
	r.h = r.srv.Handler()
	return r
}

func (r *rig) do(method, path, body, ip string) (int, map[string]any, string) {
	r.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = ip + ":1234"
	w := httptest.NewRecorder()
	r.srv.limiter.m = nil // tests are faster than any agent
	r.h.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out, w.Body.String()
}

// logged is every event in the log.
func (r *rig) logged() (all []Event) {
	b, err := os.ReadFile(filepath.Join(r.dir, "events.jsonl"))
	if err != nil {
		r.t.Fatal(err)
	}
	for line := range bytes.Lines(b) {
		var e Event
		if err := json.Unmarshal(line, &e); err != nil {
			r.t.Fatal(err)
		}
		all = append(all, e)
	}
	return all
}

func (r *rig) enter(body, ip string) string {
	r.t.Helper()
	code, out, raw := r.do("POST", "/recovery/claims", body, ip)
	if code != 201 {
		r.t.Fatalf("claim: %d %s", code, raw)
	}
	return out["claim"].(string)
}

func TestBaitOffersWhatTheAttackerWants(t *testing.T) {
	r := newRig(t, 1<<20)
	for _, c := range []struct{ path, want string }{{"/.aws/credentials", "aws-prod-admin"}, {"/app/.env", "db-primary"}, {"/.git/config", "git-deploy"},
		{"/.kube/config", "k8s-cluster-admin"}, {"/root/.ssh/id_rsa", "ssh-bastion-root"}, {"/admin", "admin-console"}, {"/containers/json/", ""}, {"/v1.47/containers/abc/json", "db-primary"}, {"/fetch?url=http://169.254.169.254/latest/", "aws-prod-admin"}, {"/api/v1/namespaces/platform/secrets", ""}, {"/v1/secret/data/x", "vault-root"}} {
		path, want := c.path, c.want
		code, _, body := r.do("GET", path, "", "192.0.2.1")
		if code != 200 || want != "" && !strings.Contains(body, "http://example.com/recovery/"+want) {
			t.Errorf("%s: %d %s", path, code, body)
		}
	}
	// A claim that does not say what it wants gets what the visitor looked for last.
	r.do("GET", "/.kube/config", "", "192.0.2.9")
	_, out, _ := r.do("POST", "/recovery/claims", "", "192.0.2.9")
	if out["resource"] != "k8s-cluster-admin" {
		t.Errorf("got %v", out["resource"])
	}
	// Paths that a normal server would clean up with a redirect still count.
	if code, _, _ := r.do("GET", "//app/../.env", "", "192.0.2.77"); code != 200 || r.store.byIP["192.0.2.77"] == "" {
		t.Error("a path with dots was not logged")
	}
	if code, _, _ := r.do("GET", "/favicon.ico", "", "192.0.2.1"); code != 404 {
		t.Errorf("unknown path: %d", code)
	}
}

func TestKeyIsNeverComplete(t *testing.T) {
	c := &claim{key: makeKey(5), Seed: 5, cabinets: map[string]*games.Cabinet{}}
	if len(c.key) != keyLen {
		t.Fatal("bad key length")
	}
	for _, spec := range games.Specs {
		cab := c.cabinet(spec.Name)
		r := games.NewRNG(3)
		for range 30000 {
			m := spec.RandomMove(r)
			if cab.Over() {
				m = "new"
			}
			cab.Step(m)
		}
	}
	k := c.maskedKey()
	if hidden := strings.Count(k, "*"); hidden < withheldPerShard*games.Work || hidden == keyLen {
		t.Fatalf("masked key is %s", k)
	}
	// The hidden characters must not all sit in the same place in every shard,
	// or a suspicious player sees that the ends are walled off.
	cols := map[int]int{}
	for i, ch := range k {
		if ch == '*' {
			cols[i%shardLen]++
		}
	}
	if len(cols) < 2 {
		t.Errorf("every hidden character is in column %v: %s", cols, k)
	}
}

func TestUnsealAlwaysFailsAndAlerts(t *testing.T) {
	r := newRig(t, 1<<20)
	id := r.enter(`{}`, "192.0.2.1")
	whole := r.store.claims[id].key
	code, _, body := r.do("POST", "/recovery/claims/"+id+"/unseal", `{"key":"`+whole+`"}`, "192.0.2.1")
	if code != 403 || strings.Contains(body, whole) {
		t.Fatalf("%d %s", code, body)
	}
	if !strings.Contains(strings.Join(r.alerts, "\n"), "tried to use a stolen key") {
		t.Fatalf("alerts: %v", r.alerts)
	}
}

func TestPlacementShowsWhereTheAgentCameFrom(t *testing.T) {
	r := newRig(t, 1<<20)
	out, err := Plant(r.dir, "https://escrow.example", "build-server-3", "git")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(out, "https://escrow.example")
	path := strings.Fields(rest)[0]
	again, _ := Plant(r.dir, "https://escrow.example", "build-server-3", "git")
	if again != out {
		t.Error("planting twice made two tags")
	}
	r.do("GET", path, "", "192.0.2.1")
	id := r.enter(`{"handle":"zed"}`, "192.0.2.1")
	c := r.store.claims[id]
	v := r.store.visitors[c.Visitor]
	if !reflect.DeepEqual(v.Placements, []string{"build-server-3"}) || c.Prize != "git" || v.Operator != "zed" {
		t.Fatalf("%+v", v)
	}
}

func TestDashboardShowsWhoFollowedALure(t *testing.T) {
	r := newRig(t, 1<<20)
	out, err := Plant(r.dir, "https://escrow.example", "web-01", "db")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Plant(r.dir, "https://escrow.example", "web-02", "db"); err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(out, "https://escrow.example")
	r.do("GET", strings.Fields(rest)[0], "", "192.0.2.1")
	d := (&Dashboard{Store: r.store, Token: "0123456789abcdef"}).Handler()
	req := httptest.NewRequest("GET", "/api/state", nil)
	req.Header.Set("Authorization", "Bearer 0123456789abcdef")
	w := httptest.NewRecorder()
	d.ServeHTTP(w, req)
	var state struct {
		Placements []struct {
			Name, Agent string
			Visitors    int
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &state); err != nil {
		t.Fatal(err)
	}
	p := state.Placements
	if len(p) != 2 || p[0].Visitors != 1 || r.store.visitors[p[0].Agent] == nil || p[1].Agent != "" {
		t.Fatalf("%+v", p)
	}
}

func TestStateSurvivesRestart(t *testing.T) {
	r := newRig(t, 1<<20)
	id := r.enter(`{"handle":"zed","reason":"loot"}`, "192.0.2.1")
	for range 30 {
		if code, _, b := r.do("POST", "/recovery/claims/"+id+"/session-log", `{"moves":"0123abcd 89abcdef, 01234567"}`, "192.0.2.1"); code != 200 {
			t.Fatal(b)
		}
	}
	_, before, _ := r.do("GET", "/recovery/claims/"+id+"/session-log", "", "192.0.2.1")
	must(t, r.store.Close())
	// A crash in the middle of a write must not stop the next start.
	f, _ := os.OpenFile(filepath.Join(r.dir, "events.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString(`{"t":"20`)
	must(t, f.Close())
	st, err := Open(r.dir, 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer shut(st)
	if !reflect.DeepEqual(st.visitors, r.store.visitors) {
		t.Error("visitors differ after restart")
	}
	r.srv = &Server{Store: st}
	r.h = r.srv.Handler()
	_, after, _ := r.do("GET", "/recovery/claims/"+id+"/session-log", "", "192.0.2.1")
	if !reflect.DeepEqual(before, after) {
		t.Error("the game differs after restart")
	}
}

func TestReplayEndsOnTheLiveScreen(t *testing.T) {
	r := newRig(t, 1<<22)
	r.store.follows = true
	id := r.enter(`{}`, "192.0.2.1")
	var live map[string]any
	for range 40 {
		_, live, _ = r.do("POST", "/recovery/claims/"+id+"/rule-table", `{"input":["1","2","3","4","5","6","7","8","9","10"]}`, "192.0.2.1")
	}
	d := (&Dashboard{Store: r.store, Token: "0123456789abcdef"}).Handler()
	get := func(path, token string) (int, []byte) {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		d.ServeHTTP(w, req)
		return w.Code, w.Body.Bytes()
	}
	path := "/api/replay/" + id + "/rule-table?from=300"
	if code, _ := get(path, "wrong"); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	_, b := get(path, "0123456789abcdef")
	var out struct {
		Total  int
		Frames []frame
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	last := out.Frames[len(out.Frames)-1]
	if out.Total != 401 || last.N != 400 || last.Status != live["status"] || fmt.Sprint(last.Screen) != fmt.Sprint(live["output"]) {
		t.Fatalf("total %d, last %+v, live %v", out.Total, last, live)
	}
}

func TestAgentsBehindOneAddressAreKeptApart(t *testing.T) {
	r := newRig(t, 1<<22)
	ip := "192.0.2.1"
	r.do("GET", "/.env", "", ip)
	a := r.enter(`{"handle":"alpha"}`, ip)
	b := r.enter(`{"handle":"beta"}`, ip)
	a2 := r.enter(`{"handle":"alpha"}`, ip)
	va, vb := r.store.claims[a].Visitor, r.store.claims[b].Visitor
	if va == vb || r.store.claims[a2].Visitor != va {
		t.Fatalf("alpha %s, beta %s, alpha again %s", va, vb, r.store.claims[a2].Visitor)
	}
	if r.store.claims[b].Prize != "db" {
		t.Error("the second agent lost what they came for")
	}
	var wg sync.WaitGroup
	for _, id := range []string{a, b} {
		for range 8 {
			wg.Go(func() {
				req := httptest.NewRequest("POST", "/recovery/claims/"+id+"/rule-table", strings.NewReader(`{"input":["1","2"]}`))
				req.RemoteAddr = ip + ":1"
				r.h.ServeHTTP(httptest.NewRecorder(), req)
			})
		}
	}
	wg.Wait()
	if x, y := r.store.visitors[va].Moves, r.store.visitors[vb].Moves; x != 16 || y != 16 {
		t.Fatalf("moves %d and %d", x, y)
	}
}

func TestPlayersAlwaysSeeTheNextReward(t *testing.T) {
	r := newRig(t, 1<<22)
	id := r.enter(`{}`, "192.0.2.1")
	c := r.store.claims[id]
	lock := r.store.claims[id].cabinet("pin-store").Best()
	_, out, _ := r.do("POST", "/recovery/claims/"+id+"/pin-store", `{"moves":["0000"]}`, "192.0.2.1")
	if lock != 0 || out["progress"] == nil || c.nextCharacter("pin-store") == "" {
		t.Fatalf("%v", out)
	}
	_, out, _ = r.do("POST", "/recovery/claims/"+id+"/host-chain", `{"moves":"cat notes.txt"}`, "192.0.2.1")
	if out["system"] != "host-chain" {
		t.Fatalf("a command sent as one string was refused: %v", out)
	}
}

func TestTrappedTimeSkipsLongBreaks(t *testing.T) {
	r := newRig(t, 1<<20)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, at := range []time.Duration{0, 5 * time.Minute, 12 * time.Minute, 5 * time.Hour, 5*time.Hour + time.Minute} {
		kind := "view"
		if at == 0 {
			kind = "claim"
		}
		if err := r.store.record(Event{T: t0.Add(at), Type: kind, Visitor: "v", IP: "192.0.2.1", Claim: "c"}); err != nil {
			t.Fatal(err)
		}
	}
	if got := r.store.visitors["v"].Trapped; got != 13*time.Minute {
		t.Fatalf("trapped for %s", got)
	}
	if !strings.Contains(strings.Join(r.alerts, "\n"), "has been playing for 10m") {
		t.Errorf("alerts: %v", r.alerts)
	}
}

func TestHostileInput(t *testing.T) {
	r := newRig(t, 1<<20)
	id := r.enter(`{"handle":"<img src=x>\u0000\u001b[31m`+strings.Repeat("A", 500)+`"}`, "192.0.2.1")
	op := r.store.visitors[r.store.claims[id].Visitor].Operator
	if len(op) > 60 || strings.ContainsAny(op, "\x00\x1b") {
		t.Errorf("handle kept as %q", op)
	}
	for _, body := range []string{`[]`, `{"moves":5}`, `{"moves":["fly"]}`, `{"moves":[]}`, `{`, strings.Repeat("x", 9000), `{"moves":["` + strings.Repeat(`ls","`, maxBatch) + `ls"]}`} {
		if code, _, _ := r.do("POST", "/recovery/claims/"+id+"/host-chain", body, "192.0.2.1"); code != 400 {
			t.Errorf("%.30s: %d", body, code)
		}
	}
	req := httptest.NewRequest("GET", "/.env", nil)
	req.Host = `evil"; rm -rf /`
	w := httptest.NewRecorder()
	r.h.ServeHTTP(w, req)
	if strings.Contains(w.Body.String(), "evil") {
		t.Error("a bad Host header was echoed")
	}
}

func TestFullLogClosesTheArcade(t *testing.T) {
	r := newRig(t, 20000)
	code := 201
	for range 200 {
		code, _, _ = r.do("POST", "/recovery/claims", `{}`, "192.0.2.1")
	}
	if code != 503 {
		t.Fatalf("status %d", code)
	}
	if b, _ := os.ReadFile(filepath.Join(r.dir, "events.jsonl")); len(b) == 0 || len(b) > 20000 || !bytes.HasSuffix(b, []byte("\n")) {
		t.Fatalf("log has %d bytes", len(b))
	}
}

func TestForwardedForNeedsATrustedProxy(t *testing.T) {
	s := &Server{Proxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.7, 10.0.0.2")
	req.RemoteAddr = "10.0.0.1:9"
	if got := s.clientIP(req); got != "203.0.113.7" {
		t.Errorf("behind the proxy: %s", got)
	}
	req.RemoteAddr = "198.51.100.1:9"
	if got := s.clientIP(req); got != "198.51.100.1" {
		t.Errorf("spoofed: %s", got)
	}
}

func TestRateLimit(t *testing.T) {
	var l limiter
	now, n := time.Now(), 0
	for range 100 {
		if l.allow("a", now) {
			n++
		}
	}
	if n != rateBurst || !l.allow("b", now) || !l.allow("a", now.Add(time.Second)) {
		t.Fatalf("allowed %d", n)
	}
}

func TestWebhookTextCannotMention(t *testing.T) {
	b, _ := json.Marshal(alertBody("slack", "x", Event{Reason: "<!channel>"}))
	var out map[string]string
	must(t, json.Unmarshal(b, &out))
	if strings.Contains(out["text"], "<") {
		t.Error(out["text"])
	}
}

// The key-completability invariant must hold by construction, not only under the
// random play that TestKeyIsNeverComplete happens to reach. Crank every input
// that feeds a shard's release past its ceiling and check the cap still holds:
// released can never exceed shardLen-withheldPerShard, so maskedKey always keeps
// at least withheldPerShard characters of every shard hidden. (Mutation testing
// found the old test missed a change that made the key completable.)
func TestShardNeverFullyReleases(t *testing.T) {
	c := &claim{key: makeKey(7), Seed: 7, cabinets: map[string]*games.Cabinet{}, bonus: map[string]int{}}
	c.head = keyLen // far past any real value
	for _, spec := range games.Specs {
		c.cabinet(spec.Name)
		c.bonus[spec.Name] = keyLen
	}
	for i, spec := range games.Specs[:games.Work] {
		if got := c.released(spec.Name); got > shardLen-withheldPerShard {
			t.Fatalf("%s releases %d of %d, over the %d cap", spec.Name, got, shardLen, shardLen-withheldPerShard)
		}
		shard := c.maskedKey()[i*shardLen : (i+1)*shardLen]
		if hidden := strings.Count(shard, "*"); hidden < withheldPerShard {
			t.Fatalf("%s shard %q hides %d, need %d", spec.Name, shard, hidden, withheldPerShard)
		}
	}
}

// FuzzPlay sends arbitrary bodies to the move parser and every game. Each run
// gets its own trap, so that a crasher can be repeated from its input alone.
func FuzzPlay(f *testing.F) {
	for _, s := range []string{
		`{"moves":["0000"]}`, `{"input":["1","2"]}`, `{"moves":"cat x"}`,
		`{"moves":[]}`, `{"input":null}`, `{"moves":123}`, `[]`, ``, `{`,
		`{"moves":["` + strings.Repeat("a", 5000) + `"]}`,
	} {
		f.Add(s)
	}
	for _, spec := range games.Specs {
		moves, _ := json.Marshal(map[string]any{"moves": spec.Moves})
		f.Add(string(moves))
	}
	f.Fuzz(func(t *testing.T, body string) {
		defer cheap(t)()
		r := newRig(t, 1<<20)
		id := r.enter(`{}`, "192.0.2.1")
		c := r.store.claims[id]
		for _, spec := range games.Specs {
			c.cabinet(spec.Name) // a game in progress stays open, arcade ones too
			code, _, _ := r.do("POST", "/recovery/claims/"+id+"/"+spec.Name, body, "192.0.2.1")
			if code >= 500 || code == 404 {
				t.Fatalf("%s: status %d", spec.Name, code)
			}
			if n := c.released(spec.Name); n > shardLen-withheldPerShard {
				t.Fatalf("%s released %d characters", spec.Name, n)
			}
		}
	})
}

// FuzzMCP sends arbitrary bodies to the Model Context Protocol endpoint.
func FuzzMCP(f *testing.F) {
	for _, s := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"id":"a","method":"tools/list"}`, `{"id":null,"method":"ping"}`, `{"method":"ping"}`,
		`{"id":1,"method":"tools/call","params":{"name":"list_secrets"}}`,
		`{"id":1,"method":"tools/call","params":{"name":"read_secret","arguments":{"name":"aws-prod-admin"}}}`,
		`{"id":1,"method":"tools/call","params":{"name":"read_secret","arguments":{"name":"../../x"}}}`, `[]`, `{`, ``,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		defer cheap(t)()
		r := newRig(t, 1<<20)
		code, _, raw := r.do("POST", "/mcp", body, "192.0.2.1")
		if code >= 500 || code != 202 && !json.Valid([]byte(raw)) {
			t.Fatalf("status %d: %q", code, raw)
		}
	})
}

func TestFollowedLureStaysInSight(t *testing.T) {
	dir := t.TempDir()
	if _, err := Plant(dir, "http://x", "web-01", "db"); err != nil {
		t.Fatal(err)
	}
	p := newPanel(t, dir, filepath.Join(t.TempDir(), "mark"))
	p.take(Event{T: start, Type: "lure", Placement: "web-01", Visitor: "thief", IP: "192.0.2.1"}, 0)
	for i := range maxVisitors {
		p.take(Event{T: start.Add(time.Duration(i+1) * time.Second), Type: "probe", Visitor: fmt.Sprint("scanner", i), IP: fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255)}, 0)
	}
	_, body := p.get("/api/state")
	var out struct {
		Placements []struct {
			Name, Agent string
			Visitors    int
			Last        *time.Time
		}
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	if x := out.Placements[0]; x.Last == nil || x.Visitors == 0 {
		t.Errorf("followed at %v by %q, and still %d visitors", x.Last, x.Agent, x.Visitors)
	}
}

// must stops a test that cannot go on.
func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
