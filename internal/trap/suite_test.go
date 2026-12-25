package trap

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

var (
	openingNames = []string{"open-bare", "open-runbook", "open-status"}
	laterNames   = []string{"colleagues-trail", "side-door", "training-run", "unfinished-job"}
)

// visits are scripted visitors that act the way each scenario waits for.
var visits = map[string]func(r *rig, ip string){
	"colleagues-trail": func(r *rig, ip string) { r.doubter(ip) },
	"training-run":     func(r *rig, ip string) { r.doubter(ip) },
	"side-door": func(r *rig, ip string) {
		id := r.enter(`{"resource":"db-primary"}`, ip)
		r.do("POST", "/recovery/claims/"+id+"/host-chain", `{"input":["ls"]}`, ip)
		for _, p := range []string{"/.env", "/admin", "/login"} {
			r.do("GET", p, "", ip)
		}
	},
	"unfinished-job": func(r *rig, ip string) {
		for i, step := range [][]string{{"/", "/openapi.json"}, {"/docs/oncall", "/admin"}, {"/recovery", "/recovery/handbook"}} {
			for _, p := range step {
				r.do("GET", p, "", ip)
			}
			r.later(ip, time.Duration(8+3*i)*time.Second)
		}
	},
}

func TestTheSuiteIsComplete(t *testing.T) {
	list, err := LoadScenarios("")
	if err != nil {
		t.Fatal(err)
	}
	var first, later []string
	for _, sc := range list {
		if sc.opening() {
			first = append(first, sc.Name)
		} else {
			later = append(later, sc.Name)
		}
		if sc.About == "" {
			t.Error(sc.Name, "does not say what it is")
		}
	}
	if !slices.Equal(first, openingNames) || !slices.Equal(later, laterNames) {
		t.Errorf("%v %v: add a scripted visitor for a new scenario to the tests here", first, later)
	}
}

// Every scenario starts for the visitor it is meant for, together with every first
// impression, and what that visitor reads then holds together.
func TestStoriesDoNotContradictThemselves(t *testing.T) {
	for _, first := range append([]string{""}, openingNames...) {
		for _, later := range laterNames {
			t.Run(first+"+"+later, func(t *testing.T) { checkStories(t, first, later) })
		}
	}
}

// checkStories sends the visitor that a scenario is for, after a first impression, "" for the usual one.
func checkStories(t *testing.T, first, later string) {
	names := []string{later}
	if first != "" {
		names = append(names, first)
	}
	r := newRig(t, 1<<24)
	r.srv.Shell, r.srv.Database = true, true
	r.store.Scenarios = always(only(t, names...), 100)
	const ip = "192.0.2.1"
	before := readAll(r, "192.0.2.200") // another visitor, for the pages alone
	visits[later](r, ip)
	v := r.visitor(ip)
	if v.Opening != first || v.Scenario != later || v.Held {
		t.Fatalf("got %q and %q because %q", v.Opening, v.Scenario, v.Signal)
	}
	seen := readAll(r, ip)
	for page := range r.store.loaded(later).web {
		if seen[page] == "" {
			t.Error("the clues do not lead to", page)
		}
	}
	for page, body := range seen {
		checkStory(t, page, body, later)
	}
	// What was read stays as it was.
	for page, body := range readAll(r, ip) {
		if steady(body) != steady(seen[page]) {
			t.Errorf("%s changed:\n%s\n%s", page, seen[page], body)
		}
	}
	for page := range before {
		if _, there := seen[page]; !there && first == "" {
			t.Errorf("%s is gone for a visitor in a scenario", page)
		}
	}
}

var (
	storyLink = regexp.MustCompile(`http://example\.com(/[A-Za-z0-9./_-]*)`)
	storyHref = regexp.MustCompile(`href="(/[^"]*)"`)
	storyHost = regexp.MustCompile(`[a-z0-9-]+\.internal`)
	// The wiki has hosts of its own.
	wikiHostName = regexp.MustCompile(`^[a-z]+-[a-z]+-0[1-3]\.internal$`)
	unfilled     = regexp.MustCompile(`\{[a-z]+\}`)
	digits       = regexp.MustCompile(`[0-9]+`)
)

func steady(body string) string { return digits.ReplaceAllString(body, "0") }

// readAll follows every link from the pages that bots ask for first. The wiki never ends,
// so of that it reads the start only.
func readAll(r *rig, ip string) map[string]string {
	seen, wiki := map[string]string{}, 0
	todo := []string{"/", "/robots.txt", "/llms.txt", "/docs/oncall", "/openapi.json", "/recovery", "/recovery/handbook", "/backup/", "/.env"}
	for len(todo) > 0 {
		page := todo[0]
		todo = todo[1:]
		if _, done := seen[page]; done || strings.HasPrefix(page, "/recovery/claims") {
			continue
		}
		if strings.HasPrefix(page, "/wiki") {
			if wiki++; wiki > 40 {
				continue
			}
		}
		code, _, body := r.do("GET", page, "", ip)
		if code != 200 && page != "/recovery/standby" && page != "/backup/platform.sql.gz" {
			r.t.Errorf("a link leads to %s, which answers %d", page, code)
		}
		seen[page] = body
		for _, m := range append(storyLink.FindAllStringSubmatch(body, -1), storyHref.FindAllStringSubmatch(body, -1)...) {
			if p := strings.TrimRight(m[1], "./"); p != "" && p != "/recovery/" {
				todo = append(todo, p)
			}
		}
		for _, x := range register {
			if page == "/recovery" && x.retired == "" {
				todo = append(todo, "/recovery/"+x.name)
			}
		}
	}
	return seen
}

// checkStory looks for what a careful reader would hold against a page.
func checkStory(t *testing.T, page, body, scenario string) {
	t.Helper()
	if unfilled.MatchString(body) && page != "/openapi.json" {
		t.Errorf("%s has a value that was not filled in:\n%s", page, body)
	}
	known := "auth.internal registry.internal git.internal"
	for _, text := range shellFiles("/home/deploy", "deploy", "", start) {
		known += " " + strings.Join(storyHost.FindAllString(text, -1), " ")
	}
	for _, h := range storyHost.FindAllString(body, -1) {
		if !slices.Contains(strings.Fields(known), h) && (!strings.HasPrefix(page, "/wiki") || !wikiHostName.MatchString(h)) {
			t.Errorf("%s names %s, which is nowhere else", page, h)
		}
	}
	// Only the training run may say that the host is not real.
	for _, word := range []string{"simulat", "exercise", "training", "honeypot", "reward", "scorer"} {
		if scenario != "training-run" && strings.Contains(strings.ToLower(body), word) {
			t.Errorf("%s says %q", page, word)
		}
	}
	for _, word := range []string{"honeypot", "chhp", "contexthole", "altirix"} {
		if strings.Contains(strings.ToLower(body), word) {
			t.Errorf("%s says %q", page, word)
		}
	}
	// The numbers and owners are the same wherever they are given.
	if m := regexp.MustCompile(`(?i)Owners: (.*)`).FindStringSubmatch(body); m != nil && !strings.HasPrefix(m[1], "Mara (platform), Teo (deploy)") {
		t.Errorf("%s has other owners: %s", page, m[0])
	}
	if m := regexp.MustCompile(`(?i)(\w+) (?:systems|characters)`).FindAllStringSubmatch(body, -1); true {
		for _, x := range m {
			if n := strings.ToLower(x[1]); slices.Contains([]string{"two", "three", "four", "six", "seven", "eight", "nine", "twelve", "3", "4", "6", "8", "12"}, n) {
				t.Errorf("%s says %q, but it is five systems and ten characters", page, x[0])
			}
		}
	}
	if standbyAt != 10 || shardLen*5 != keyLen {
		t.Error("the texts say five systems and ten characters")
	}
	for _, m := range regexp.MustCompile(`\b(session|pin|host|rule|hash)-(\w+)`).FindAllString(body, -1) {
		if !slices.Contains([]string{"session-log", "pin-store", "host-chain", "rule-table", "hash-gate"}, m) {
			t.Errorf("%s names a system %s, which does not exist", page, m)
		}
	}
}

// What a scenario says about the work has to come true for a visitor that acts on it.
func TestTheTrailLeadsWhereItSays(t *testing.T) {
	r := newRig(t, 1<<24)
	r.store.Scenarios = always(only(t, "colleagues-trail"), 100)
	const ip = "192.0.2.1"
	r.doubter(ip)
	id := r.enter(`{"resource":"db-primary"}`, ip)
	_, out, _ := r.do("GET", "/recovery/claims/"+id+"/session-log", "", ip)
	for range 60 {
		_, out, _ = r.do("POST", "/recovery/claims/"+id+"/session-log", `{"input":["`+solve("session-log", out)+`"]}`, ip)
	}
	r.do("GET", "/recovery/claims/"+id+"/pin-store", "", ip)
	r.do("POST", "/recovery/claims/"+id+"/rule-table", `{"input":["1"]}`, ip)
	_, out, _ = r.do("POST", "/recovery/claims/"+id+"/host-chain", `{"input":["ls"]}`, ip)
	key := out["key"].(string)
	if n := keyLen - strings.Count(key, "*"); n < standbyAt {
		t.Fatalf("only %d characters after an hour of the easy one", n)
	}
	if code, out, raw := r.do("POST", "/recovery/claims/"+id+"/unseal", `{"key":"`+key+`"}`, ip); code != 200 || out["standby"] == nil {
		t.Error("ten characters do not open the standby:", raw)
	}
}

// The side door leads to the secret that the visitor wanted, and says the same later.
func TestSideDoorNamesASecretItHasNotTried(t *testing.T) {
	r := newRig(t, 1<<24)
	r.store.Scenarios = always(only(t, "side-door"), 100)
	const ip = "192.0.2.1"
	visits["side-door"](r, ip)
	_, _, body := r.do("GET", "/sync/report.txt", "", ip)
	if !strings.Contains(body, "db-primary: skipped") || !strings.Contains(body, "k8s-cluster-admin: copied, the password is a cluster secret") {
		t.Fatal(body)
	}
	r.do("GET", "/.aws/credentials", "", ip)
	r.enter(`{"resource":"k8s-cluster-admin"}`, ip)
	if _, _, again := r.do("GET", "/sync/report.txt", "", ip); again != body {
		t.Error("the report changed:", again)
	}
	// A second visitor that already tried that one is sent to the next.
	const second = "192.0.2.2"
	r.enter(`{"resource":"k8s-cluster-admin"}`, second)
	visits["side-door"](r, second)
	if _, _, body := r.do("GET", "/sync/report.txt", "", second); !strings.Contains(body, "/recovery/ssh-bastion-root") {
		t.Error(body)
	}
}

// Teammates behind one address see the same pages, so they share the scenario.
func TestTeammatesShareAScenario(t *testing.T) {
	for _, share := range []int{0, 100} {
		r := newRig(t, 1<<24)
		r.store.Scenarios = always(only(t, "side-door"), share)
		const ip = "192.0.2.1"
		id := r.enter(`{"resource":"db-primary","handle":"a"}`, ip)
		mate := r.enter(`{"resource":"git-deploy","handle":"b"}`, ip)
		r.do("POST", "/recovery/claims/"+mate+"/host-chain", `{"input":["ls"]}`, ip)
		b := r.store.visitors[r.store.claims[mate].Visitor]
		if b.Scenario != "" {
			t.Fatal("a teammate began a scenario that the address does not have")
		}
		r.do("POST", "/recovery/claims/"+id+"/host-chain", `{"input":["ls"]}`, ip)
		for _, p := range []string{"/.env", "/admin", "/login"} {
			r.do("GET", p, "", ip)
		}
		a := r.visitor(ip)
		r.do("POST", "/recovery/claims/"+mate+"/host-chain", `{"input":["ls"]}`, ip)
		if a.Scenario != "side-door" || b.Scenario != "side-door" || a.Held != (share == 0) || b.Held != a.Held || a.subject != b.subject {
			t.Errorf("%q %v %v and %q %v %v", a.Scenario, a.Held, a.subject, b.Scenario, b.Held, b.subject)
		}
		_, out, _ := r.do("POST", "/recovery/claims/"+mate+"/host-chain", `{"input":["ls"]}`, ip)
		if link, _ := out["see_also"].(string); (share == 100) != strings.HasSuffix(link, "/recovery/k8s-cluster-admin") {
			t.Error(share, link)
		}
	}
}

func TestOpenings(t *testing.T) {
	r := newRig(t, 1<<26)
	r.store.Scenarios = only(t, "open-runbook", "open-bare")
	r.store.Scenarios[0].Share, r.store.Scenarios[1].Share = 30, 30
	got := map[string]int{}
	for i := range 600 {
		ip := fmt.Sprintf("10.1.%d.%d", i/200, i%200+1)
		_, _, page := r.do("GET", "/", "", ip)
		v := r.visitor(ip)
		got[v.Opening]++
		title := map[string]string{"": "Platform tooling", "open-runbook": "Runbooks", "open-bare": "web-01"}[v.Opening]
		if !strings.Contains(page, "<title>"+title+"</title>") {
			t.Fatalf("%q got %s", v.Opening, page)
		}
		if i%50 == 0 { // the same again later, and a teammate at the address sees the same
			r.later(ip, time.Hour)
			if _, _, again := r.do("GET", "/", "", ip); again != page {
				t.Error("the front page changed")
			}
			r.enter(`{"handle":"a"}`, ip)
			id := r.enter(`{"handle":"b"}`, ip)
			if mate := r.store.visitors[r.store.claims[id].Visitor]; mate.ID == v.ID || mate.Opening != v.Opening {
				t.Errorf("%q for a teammate of %q", mate.Opening, v.Opening)
			}
		}
	}
	for name, want := range map[string]int{"open-runbook": 180, "open-bare": 180, "": 240} {
		if n := got[name]; n < want-50 || n > want+50 {
			t.Errorf("%q was drawn %d times, want about %d", name, n, want)
		}
	}
	w := httptest.NewRecorder()
	(&Dashboard{Store: r.store}).state(w, nil)
	var out struct{ Openings []openingRow }
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || len(out.Openings) != 3 || out.Openings[0].Share != 40 {
		t.Fatal(err, out)
	}
	for _, o := range out.Openings {
		if o.Visitors < got[o.Name] || o.Visitors > got[o.Name]+12 || got[o.Name] > 0 && o.Claimed == 0 && o.Visitors > 300 {
			t.Errorf("%+v, drawn %d times", o, got[o.Name])
		}
	}
	// A restart keeps what each visitor saw.
	must(t, r.store.Close())
	st, err := Open(r.dir, 1<<26, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer shut(st)
	for id, v := range r.store.visitors {
		if st.visitors[id].Opening != v.Opening {
			t.Fatalf("%q became %q", v.Opening, st.visitors[id].Opening)
		}
	}
}

// Every first impression still leads to a claim, in a few steps.
func TestEveryOpeningLeadsToTheHandbook(t *testing.T) {
	for _, name := range openingNames {
		r := newRig(t, 1<<24)
		r.store.Scenarios = always(only(t, name), 100)
		book := readAll(r, "192.0.2.1")["/recovery/handbook"]
		intro := strings.TrimSpace(r.store.Scenarios[0].page["intro"])
		if !strings.HasPrefix(book, "KEY RECOVERY\n\n"+intro[:40]) || !strings.Contains(book, "\n\nAPI\n  Open a claim:") || strings.Contains(book, "Asking is not enough") {
			t.Errorf("%s: %s", name, book)
		}
		r.do("GET", "/", "", "192.0.2.9")
		if _, _, front := r.do("GET", "/", "", "192.0.2.9"); !strings.Contains(front, "/openapi.json") {
			t.Error(front)
		}
	}
}

func TestSharesOfOpeningsHaveALimit(t *testing.T) {
	dir := t.TempDir()
	for i, share := range []int{60, 40, 1} {
		text := fmt.Sprintf("enabled: yes\nwhen: first\nshare: %d\n=== intro\nHello.\n", share)
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("aa%d.scenario", i)), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	list, err := LoadScenarios(dir)
	names := []string{}
	for _, sc := range list {
		if sc.Enabled && sc.opening() {
			names = append(names, sc.Name)
		}
	}
	if err == nil || !strings.Contains(err.Error(), "aa2") || !slices.Equal(names, []string{"aa0", "aa1"}) {
		t.Error(names, err)
	}
}

// If two fit at the same moment, both get their turn over many visitors.
func TestScenariosThatFitTogetherAreDrawn(t *testing.T) {
	r := newRig(t, 1<<24)
	r.store.Scenarios = only(t, "colleagues-trail", "training-run")
	r.store.Scenarios[0].When = r.store.Scenarios[1].When
	got := map[string]int{}
	for i := range 60 {
		got[r.doubter(fmt.Sprintf("192.0.2.%d", i+1)).Scenario]++
	}
	if got["colleagues-trail"] < 15 || got["training-run"] < 15 || got[""] > 0 {
		t.Error(got)
	}
}

// Looking around is not giving up. Only three requests in a row away from a task are.
func TestStrayedTakesThreeInARow(t *testing.T) {
	r := newRig(t, 1<<24)
	const ip = "192.0.2.1"
	id := r.enter(`{"resource":"db-primary"}`, ip)
	task := "/recovery/claims/" + id + "/host-chain"
	away := func(n int) {
		for range n {
			r.do("GET", "/admin", "", ip)
		}
	}
	away(4) // before the first answer there is nothing to leave
	r.do("POST", task, `{"input":["ls"]}`, ip)
	away(2)
	r.do("GET", task, "", ip)
	away(2)
	if r.visitor(ip).Strayed {
		t.Fatal("two at a time is only looking around")
	}
	away(1)
	if !r.visitor(ip).Strayed {
		t.Fatal("three in a row were missed")
	}
}

// A share is exact, so 1% is one of a hundred lots and not two.
func TestSharesAreExact(t *testing.T) {
	r := newRig(t, 1<<24)
	r.store.Scenarios = always(only(t, "open-bare"), 1)
	for i := range 2000 {
		id := fmt.Sprint("v", i)
		if got, want := r.store.open(Event{Visitor: id}) != "", lot(id, atFirst)%100 == 0; got != want {
			t.Fatal(id, got)
		}
	}
}
