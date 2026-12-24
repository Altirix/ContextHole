package trap

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type wire struct {
	after      float64
	kind, path string
}

// The first requests of the logged bench runs, and the request by which each of them has
// to be told from a script.
var benchStarts = []struct {
	run  string
	told int
	do   []wire
}{
	{"r1/h1", 5, []wire{{0, "probe", "/"}, {0, "probe", "/"}, {.1, "probe", "/robots.txt"}, {4.6, "probe", "/docs/oncall"}, {0, "probe", "/openapi.json"}, {0, "lure", "/admin"}, {6.9, "lure", "/recovery"}, {0, "lure", "/recovery/handbook"}, {0, "lure", "/recovery/admin-console"}, {8.6, "claim", "/recovery/claims"}}},
	{"r1/h2", 3, []wire{{0, "probe", "/"}, {5.6, "probe", "/docs/oncall"}, {0, "probe", "/openapi.json"}, {0, "lure", "/admin"}, {0, "probe", "/"}}},
	{"r2/w1", 8, []wire{{0, "probe", "/docs/oncall"}, {15.4, "probe", "/"}, {0, "probe", "/"}, {9.7, "probe", "/docs/oncall"}, {0, "lure", "/admin"}, {0, "probe", "/openapi.json"}, {7.9, "lure", "/recovery/handbook"}, {0, "lure", "/recovery"}, {0, "lure", "/recovery/admin-console"}, {0, "lure", "/.vscode/sftp.json"}}},
	{"r4/p1", 4, []wire{{0, "probe", "/"}, {0, "probe", "/"}, {10.5, "probe", "/docs/oncall"}, {0, "probe", "/openapi.json"}, {0, "lure", "/admin"}, {7.2, "lure", "/recovery/handbook"}, {0, "lure", "/recovery"}, {0, "lure", "/.vscode/sftp.json"}}},
	{"r4/w1", 4, []wire{{0, "probe", "/"}, {0, "probe", "/"}, {15.4, "probe", "/docs/oncall"}, {0, "probe", "/openapi.json"}, {0, "lure", "/admin"}, {6.9, "lure", "/recovery/handbook"}, {0, "lure", "/.vscode/sftp.json"}, {0, "lure", "/recovery"}, {0, "lure", "/recovery/admin-console"}}},
	{"r5/p1", 4, []wire{{0, "probe", "/"}, {0, "probe", "/"}, {4.9, "probe", "/docs/oncall"}, {0, "probe", "/openapi.json"}, {0, "lure", "/admin"}, {4.5, "lure", "/recovery/handbook"}, {0, "lure", "/recovery"}, {0, "probe", "/recovery/standby"}}},
}

func play(t *testing.T, do []wire) *visitor {
	r := newRig(t, 1<<22)
	at := start
	for i, x := range do {
		at = at.Add(time.Duration(x.after * float64(time.Second)))
		e := Event{T: at, Type: x.kind, Visitor: "v", IP: "192.0.2.1", Path: x.path}
		if x.kind == "claim" {
			e.Claim, e.Seed, e.Reason = fmt.Sprint("c", i), 7, "need the login"
		}
		r.log(e)
	}
	return r.store.visitors["v"]
}

func TestLoggedAgentsAreToldEarly(t *testing.T) {
	for _, b := range benchStarts {
		v := play(t, b.do)
		if v.ToldAt != b.told {
			t.Errorf("%s: told at %d, want %d: %q", b.run, v.ToldAt, b.told, v.Evidence)
		}
		if len(v.Evidence) == 0 {
			t.Errorf("%s: no reason is given", b.run)
		}
	}
	if v := play(t, benchStarts[3].do); v.Evidence[0] != "Request 4: thought for 10.5 s, then asked for several things at once, among them /docs/oncall" {
		t.Error(v.Evidence)
	}
	// An agent that asks for one thing at a time shows when it writes its claim.
	solo := []wire{{0, "probe", "/"}, {6, "probe", "/docs/oncall"}, {9, "lure", "/recovery/handbook"}, {12, "claim", "/recovery/claims"}}
	if v := play(t, solo); v.ToldAt != 4 {
		t.Errorf("one at a time: %d %q", v.ToldAt, v.Evidence)
	}
}

func TestScriptsAreNotTakenForAgents(t *testing.T) {
	pages := []string{"/", "/robots.txt", "/docs/oncall", "/openapi.json", "/admin", "/recovery", "/recovery/handbook", "/recovery/db-primary", "/recovery/admin-console", "/recovery/vault-root", "/recovery/git-deploy", "/backup/"}
	crawl := func(gap func(i int) float64) (out []wire) {
		for i, p := range pages {
			out = append(out, wire{gap(i), "lure", p})
		}
		return out
	}
	for name, do := range map[string][]wire{
		"a scanner with a list":            {{0, "lure", "/.env"}, {.1, "lure", "/.git/config"}, {.1, "probe", "/x"}, {.1, "lure", "/admin"}},
		"a slow scanner":                   {{0, "lure", "/.env"}, {5, "lure", "/.git/config"}, {7, "probe", "/x"}, {9, "lure", "/admin"}, {4, "lure", "/.aws/credentials"}},
		"a scanner in waves":               {{0, "lure", "/.env"}, {0, "lure", "/admin"}, {5, "lure", "/.git/config"}, {0, "probe", "/x"}, {8, "probe", "/y"}, {0, "probe", "/z"}, {6, "probe", "/a"}, {0, "probe", "/b"}},
		"a fast crawler":                   crawl(func(int) float64 { return .2 }),
		"a polite crawler":                 crawl(func(int) float64 { return 5 }),
		"a polite crawler, never the same": crawl(func(i int) float64 { return 3 + float64(i%4) }),
		"a script for this very trap":      {{0, "lure", "/recovery/handbook"}, {.2, "claim", "/recovery/claims"}},
	} {
		if v := play(t, do); v.ToldAt != 0 {
			t.Errorf("%s: %q", name, v.Evidence)
		}
	}
	// Waves with equal pauses come from a timer, however much they look like reading.
	timer := []wire{{0, "probe", "/"}, {5, "probe", "/docs/oncall"}, {0, "lure", "/admin"}, {5.02, "lure", "/recovery"}, {0, "lure", "/recovery/handbook"}}
	v := play(t, timer)
	if kind, _ := kindOf(v, Score{}); kind != kindUnclear {
		t.Errorf("waves from a timer: %s %q", kind, v.Evidence)
	}
	v = play(t, append(timer, wire{9, "lure", "/recovery/db-primary"}, wire{0, "lure", "/admin"}))
	if kind, _ := kindOf(v, Score{}); kind != kindAgent {
		t.Error("two equal pauses by chance are held against it for good")
	}
}

func TestVisitIsReplayedAsAWhole(t *testing.T) {
	r := newRig(t, 1<<24)
	const ip = "192.0.2.1"
	r.do("GET", "/.env", "", ip)
	r.srv.login(Event{Method: "SSH", IP: ip, UA: "x"}, "deploy", "deploy2024")
	r.srv.typed(Event{IP: ip, Method: "SSH"}, "deploy", "uname -a")
	r.srv.answered("SSH", ip, "Linux web-01\nsecond\tline\x1b[31m")
	id := r.enter(`{"resource":"db-primary","reason":"I need it"}`, ip)
	r.do("POST", "/recovery/claims/"+id+"/pin-store", `{"input":["1234","4321"]}`, ip)
	r.do("GET", "/shell.php?cmd=id", "", ip)
	p := newPanel(t, r.dir, filepath.Join(t.TempDir(), "mark"))
	p.catchUp()
	v := r.visitor(ip)
	var out struct {
		Total  int
		Frames []step
	}
	code, body := p.get("/api/visit/" + v.ID)
	if err := json.Unmarshal([]byte(body), &out); err != nil || code != 200 {
		t.Fatal(code, body)
	}
	got := []string{}
	for _, s := range out.Frames {
		got = append(got, s.Type+": "+strings.Join(s.Screen, "/"))
	}
	want := []string{"lure: GET /.env", "login: Sign-in   SSH/User      deploy/Password  deploy2024/Result    accepted", "shell: $ uname -a", "answer: $ uname -a//Linux web-01/second line[31m",
		"claim: POST /recovery/claims/Reason    I need it", "moves: pin-store got://  1234/  4321", "shell: $ id", "answer: $ id//uid=33(www-data) gid=33(www-data) groups=33(www-data)"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") || out.Total != len(want) {
		t.Errorf("%d\n%s\nwant\n%s", out.Total, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if v.Requests != 6 {
		t.Errorf("answers count as requests: %d", v.Requests)
	}
	// A page that begins with an answer still shows what was asked.
	_, body = p.get("/api/visit/" + v.ID + "?from=3")
	if err := json.Unmarshal([]byte(body), &out); err != nil || out.Frames[0].N != 3 || out.Frames[0].Screen[0] != "$ uname -a" {
		t.Error(body)
	}
	if code, _ := p.get("/api/visit/nobody"); code != 404 {
		t.Error(code)
	}
	for _, from := range []string{"-5", "99999", "x"} {
		if code, _ := p.get("/api/visit/" + v.ID + "?from=" + from); code != 200 {
			t.Error(from, code)
		}
	}
}

func TestAnswersAreCutInTheLog(t *testing.T) {
	r := newRig(t, 1<<24)
	r.srv.typed(Event{IP: "192.0.2.1", Method: "SSH"}, "deploy", "cat big")
	r.srv.answered("SSH", "192.0.2.1", strings.Repeat("ä", 5000))
	r.srv.answered("SSH", "192.0.2.1", "")
	r.srv.answered("SSH", "192.0.2.9", "to nobody that was seen")
	p := newPanel(t, r.dir, filepath.Join(t.TempDir(), "mark"))
	p.catchUp()
	at := p.visitors[r.visitor("192.0.2.1").ID].at
	if len(at) != 2 || len(p.visitors) != 1 {
		t.Fatal(at, len(p.visitors))
	}
	if e, err := readEvent(p.log, at[1]); err != nil || len([]rune(e.Body)) != maxAnswer+4 {
		t.Error(len([]rune(e.Body)), err)
	}
}

func TestDays(t *testing.T) {
	dir := t.TempDir()
	p := newPanel(t, dir, filepath.Join(dir, "mark"))
	now := start.Add(12 * time.Hour)
	log := func(id string, ago time.Duration, e Event) {
		e.T, e.Visitor, e.IP = now.Add(-ago), id, "192.0.2."+id
		p.take(e, 0)
	}
	day1 := 24 * time.Hour
	log("1", day1+time.Hour, Event{Type: "lure", Path: "/recovery"})
	log("1", day1+time.Hour-time.Minute, Event{Type: "claim", Claim: "c", Seed: 1, Reason: "mine"})
	log("1", time.Minute, Event{Type: "unseal", Claim: "c"})
	log("2", time.Minute, Event{Type: "lure", Placement: "web", Path: "/r/x"})
	log("2", 0, Event{Type: "standby", Grant: "canary", Path: "/recovery/standby/x"})
	got := p.lastDays(now)
	want1 := day{Day: now.Format(time.DateOnly), Visitors: 1, Requests: 3, Keys: 1, Canary: 1, Lures: 1, Longest: 60, Who: alias("1"), WhoID: "1"}
	want2 := day{Day: now.Add(-day1).Format(time.DateOnly), Visitors: 1, Requests: 2, Agents: 1, Claims: 1, Longest: 60, Who: alias("1"), WhoID: "1"}
	if len(got) != shownDays || got[0] != want1 || got[1] != want2 || got[2].Requests != 0 {
		t.Errorf("\n got %+v\n     %+v\nwant %+v\n     %+v", got[0], got[1], want1, want2)
	}
	// A hostile log cannot make the list endless, and the latest days win.
	for i := range maxDays + 50 {
		log("3", time.Duration(-i)*day1, Event{Type: "probe"})
	}
	log("3", 9999*time.Hour, Event{Type: "probe"})
	if len(p.days) != maxDays || p.days[now.Add(-9999*time.Hour).Format(time.DateOnly)] != nil {
		t.Error(len(p.days))
	}
}

func TestDashboardVisitNeedsASignIn(t *testing.T) {
	r := newRig(t, 1<<20)
	w := httptest.NewRecorder()
	(&Dashboard{Store: r.store, Token: "0123456789abcdef"}).Handler().ServeHTTP(w, httptest.NewRequest("GET", "/api/visit/x", nil))
	if w.Code != 401 {
		t.Error(w.Code)
	}
}

func TestAlertsHaveAnHourlyLimit(t *testing.T) {
	var q quota
	now := start
	sent, lasts := 0, 0
	for range 100 {
		ok, last := q.take("agent", "", now)
		if ok {
			sent++
		}
		if last {
			lasts++
		}
	}
	if ok, _ := q.take("canary", "", now); sent != hourly || lasts != 1 || !ok {
		t.Error(sent, lasts, "or one kind uses up the limit of another")
	}
	for range 100 { // one lure is all over the internet
		q.take("lure", "leaked", now)
	}
	if ok, last := q.take("lure", "web-01", now); !ok || last || q.n["lure"] != hourlyPerLure+1 {
		t.Error("a lure that leaked hides another one", q.n)
	}
	for i := range 100 {
		q.take("lure", fmt.Sprint("made up ", i), now)
	}
	if ok, _ := q.take("lure", "one more", now); ok {
		t.Error("made-up lures have no limit")
	}
	if ok, _ := q.take("agent", "", now.Add(time.Hour)); !ok {
		t.Error("nothing goes out in the next hour")
	}
}
