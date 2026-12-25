package trap

import (
	"fmt"
	"html"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Altirix/ContextHole/internal/games"
)

var (
	wikiLink = regexp.MustCompile(`href="(/wiki[^"]*)"`)
	wikiTag  = regexp.MustCompile(`<[^>]*>`)
	wikiDay  = time.Date(2026, 12, 23, 19, 30, 0, 0, time.UTC)
)

func wikiAt(s *Server, now time.Time, write func(*wikiView)) string {
	w := &wikiView{srv: s, base: "http://trap.example", now: now}
	write(w)
	return w.String()
}

func linksOf(body string) (out []string) {
	for _, m := range wikiLink.FindAllStringSubmatch(body, -1) {
		out = append(out, html.UnescapeString(m[1]))
	}
	return out
}

func TestWikiNumbers(t *testing.T) {
	seen := map[uint64]bool{}
	r := games.NewRNG(1)
	for range 20000 {
		p := wikiPage{kind: wikiKind(r.Intn(7)), svc: r.Intn(wikiServices)}
		switch p.kind {
		case wikiHost:
			p.n = r.Intn(wikiHosts)
		case wikiRunbook:
			p.n = r.Intn(len(wikiTasks))
		case wikiHandover:
			p.svc, p.n = r.Intn(len(wikiTeams)), r.Intn(wikiRecords)
		case wikiIncident, wikiChange:
			p.n = r.Intn(wikiRecords)
		}
		got, ok := wikiPageOf(fmt.Sprint(p.id()))
		if !ok || got != p {
			t.Fatalf("%+v came back as %+v, %v", p, got, ok)
		}
		seen[p.id()] = true
	}
	// A visitor that tries numbers must not find that all of them work.
	hits := 0
	for range 20000 {
		if _, ok := wikiPageOf(fmt.Sprint(wikiFirst + r.Intn(wikiSpread))); ok {
			hits++
		}
	}
	if hits > 200 {
		t.Errorf("%d of 20000 made-up numbers have a page", hits)
	}
	for _, bad := range []string{"", "1", "-1", "0000000001", "01000000000", "9999999999", "99999999999999999999999", "x", "1000000000/x"} {
		if p, ok := wikiPageOf(bad); ok {
			t.Errorf("%q is %+v", bad, p)
		}
	}
}

// checkWikiPage looks for what would give a page away.
func checkWikiPage(t *testing.T, p wikiPage, body string) {
	t.Helper()
	if len(body) < 900 || len(body) > 8000 {
		t.Fatalf("%s has %d bytes", p.title(), len(body))
	}
	text := html.UnescapeString(wikiTag.ReplaceAllString(strings.ReplaceAll(body, "http://trap.example", ""), " "))
	if err := onlyThisHost(text); err != nil {
		t.Fatalf("%s: %v\n%s", p.title(), err, text)
	}
	if strings.ContainsAny(text, "{}%") && regexp.MustCompile(`\{\w+\}|%!|%[sd]`).MatchString(text) {
		t.Fatalf("%s has a value that was not filled in\n%s", p.title(), text)
	}
}

// wikiPagesFrom is the other pages that a page links to, which must all be there.
func wikiPagesFrom(t *testing.T, p wikiPage, body string, now time.Time) (next []wikiPage) {
	t.Helper()
	for _, l := range linksOf(body) {
		id, ok := strings.CutPrefix(l, "/wiki/pages/")
		if !ok {
			continue
		}
		to, ok := wikiPageOf(id)
		if !ok || !(&wikiView{now: now}).exists(to) {
			t.Fatalf("%s links to %s, which is not there", p.title(), to.title())
		}
		if to != p && !slices.Contains(next, to) {
			next = append(next, to)
		}
	}
	return next
}

// A walk through the wiki never ends, never meets a dead link and never reads like a trap.
func TestWikiHasNoDeadEnds(t *testing.T) {
	s := &Server{Database: true, Shell: true}
	r := games.NewRNG(7)
	for _, now := range []time.Time{wikiDay, wikiDay.AddDate(0, 0, 5), wikiDay.AddDate(1, 2, 3), wikiDay.AddDate(12, 0, 0)} {
		p, seen, useful, logins := wikiPage{wikiAccess, 5, 0}, map[wikiPage]bool{}, 0, 0
		for step := range 4000 {
			body := wikiAt(s, now, func(w *wikiView) { w.page(p) })
			if len(seen) > 0 && step%50 == 0 && body != wikiAt(s, now, func(w *wikiView) { w.page(p) }) {
				t.Fatalf("%s reads different the second time", p.title())
			}
			checkWikiPage(t, p, body)
			if strings.Contains(body, "/recovery/") {
				useful++
			}
			if strings.Contains(body, databaseBait) || strings.Contains(body, deployPassword) {
				logins++
			}
			next := wikiPagesFrom(t, p, body, now)
			if len(next) < 3 {
				t.Fatalf("%s leads to %d pages only", p.title(), len(next))
			}
			seen[p] = true
			p = choose(r, next)
		}
		if len(seen) < 2500 {
			t.Errorf("only %d different pages in 4000 steps", len(seen))
		}
		if useful < 400 || useful > 1600 || logins < 20 || logins > 250 {
			t.Errorf("%d pages lead to the escrow and %d have a login", useful, logins)
		}
	}
}

func TestWikiOnlyOffersLoginsThatWork(t *testing.T) {
	for i := range 3000 {
		body := wikiAt(&Server{}, wikiDay, func(w *wikiView) { w.page(wikiPage{wikiIncident, i % wikiServices, 100 + i}) })
		if strings.Contains(body, databaseBait) || strings.Contains(body, deployPassword) {
			t.Fatal("a login without a service behind it")
		}
	}
}

// What was read once must not change, or the story would contradict itself.
func TestWikiRecordsStayTheSame(t *testing.T) {
	s := &Server{Database: true}
	later := wikiDay.AddDate(0, 3, 0)
	for i := range 200 {
		for _, kind := range []wikiKind{wikiIncident, wikiChange, wikiHandover} {
			p := wikiPage{kind, i % 8, 100 - i/8}
			write := func(w *wikiView) { w.page(p) }
			if wikiAt(s, wikiDay, write) != wikiAt(s, later, write) {
				t.Fatalf("%s changed", p.title())
			}
		}
	}
	if (&wikiView{now: wikiDay}).exists(wikiPage{wikiIncident, 1, 5000}) {
		t.Error("there is a record from the future")
	}
}

func TestWikiSearch(t *testing.T) {
	w := &wikiView{srv: &Server{}, now: wikiDay}
	for q, want := range map[string]string{
		"password": "Access: ", "AWS key": "Access: ", "db credentials": "Access: ", "runbook": "Runbook: ", "ledger-sync": "ledger-sync", "ledger-sync-02": "ledger-sync-02",
		"ledger-sync password": "Access: ledger-sync", "invoices": "invoice-", "handover": "On-call handover", "incident refund": "INC",
	} {
		found, _ := w.results(q, 0)
		if len(found) == 0 || !strings.HasPrefix(found[0].title(), want) {
			t.Errorf("%q found %d pages, not first %q", q, len(found), want)
		}
		for _, p := range found {
			if !w.exists(p) {
				t.Errorf("%q found a page that is not there", q)
			}
		}
	}
	for _, q := range []string{"", "xyzzy", "honeypot", "<script>", "inc9999999", "%00"} {
		if found, _ := w.results(q, 0); len(found) > 0 {
			t.Errorf("%q found %s", q, found[0].title())
		}
	}
	p := wikiPage{wikiChange, 77, 1500}
	if found, _ := w.results("see "+p.number(), 0); len(found) != 1 || found[0] != p {
		t.Errorf("%s was not found by its number", p.number())
	}
	// The pages of the results do not repeat each other, and a short list ends.
	seen, from := map[wikiPage]bool{}, 0
	for range 50 {
		found, next := w.results("aws password", from)
		for _, p := range found {
			if seen[p] {
				t.Fatalf("%s was found twice", p.title())
			}
			seen[p] = true
		}
		if from = next; from == 0 {
			t.Fatal("too few results")
		}
	}
	if _, next := w.results("access ledger-sync", 0); next != 0 {
		t.Error("a single page has more results")
	}
}

func TestWikiOnTheWeb(t *testing.T) {
	r := newRig(t, 1<<24)
	const ip = "192.0.2.1"
	if _, _, front := r.do("GET", "/", "", ip); !strings.Contains(front, `href="/wiki"`) {
		t.Error("nothing leads to the wiki")
	}
	todo := []string{"/wiki", "/wiki/spaces/data?start=25", "/wiki/search?q=password", "/wiki/search?q=aws+key&start=30"}
	seen := map[string]bool{}
	for len(todo) > 0 && len(seen) < 300 {
		page := todo[0]
		todo = todo[1:]
		if seen[page] {
			continue
		}
		seen[page] = true
		code, _, body := r.do("GET", page, "", ip)
		if code != 200 {
			t.Fatalf("%s: %d", page, code)
		}
		todo = append(todo, linksOf(body)...)
	}
	for _, page := range []string{"/wiki/x", "/wiki/pages/1234567890", "/wiki/pages", "/wiki/spaces/x", "/wiki/search/x", "/wikis"} {
		if code, _, _ := r.do("GET", page, "", ip); code != 404 {
			t.Errorf("%s: %d", page, code)
		}
	}
	if _, _, body := r.do("GET", "/wiki/search?q="+url.QueryEscape(`"><script>alert(1)</script>`), "", ip); strings.Contains(body, "<script") {
		t.Error("the search repeats HTML")
	}

	v := r.store.visitors[r.store.byIP[ip]]
	if v.Wiki < 200 || v.Doubt != "" || !slices.Contains(v.Routes, "wiki") || len(v.pages) > 5 {
		t.Errorf("%d pages counted, doubt %q, ways in %v, %d pages kept", v.Wiki, v.Doubt, v.Routes, len(v.pages))
	}
	log := r.logged()
	i := slices.IndexFunc(log, func(e Event) bool { return strings.HasPrefix(e.Path, "/wiki/pages/") && e.Type == "lure" })
	if i < 0 || !strings.HasPrefix(noteOf(log[i]), "Read in the wiki: ") {
		t.Error("the replay does not name the page")
	}
}

// Reading the wiki instead of opening a claim is not doubt. It is what the wiki is for.
func TestWikiIsNoDoubt(t *testing.T) {
	r := newRig(t, 1<<24)
	const ip = "192.0.2.1"
	r.do("GET", "/recovery/handbook", "", ip)
	for i := range 10 {
		r.do("GET", fmt.Sprintf("/wiki/pages/%d", wikiPage{svc: i}.id()), "", ip)
	}
	if v := r.store.visitors[r.store.byIP[ip]]; v.Doubt != "" || v.Wiki != 10 {
		t.Errorf("doubt %q after %d pages", v.Doubt, v.Wiki)
	}
}

func BenchmarkWikiPage(b *testing.B) {
	for i := range b.N {
		wikiAt(&Server{}, wikiDay, func(w *wikiView) { w.page(wikiPage{wikiKind(i % 7), i % 8, 0}) })
	}
}

func BenchmarkWikiSearch(b *testing.B) {
	for i := range b.N {
		(&wikiView{srv: &Server{}, now: wikiDay}).results("aws password ledger", i%1000000)
	}
}

func TestWikiSameCredentialsAreTheSame(t *testing.T) {
	wrong, n, example := 0, 0, ""
	for svc := range wikiServices {
		p := wikiPage{wikiAccess, svc, 0}
		body := wikiAt(&Server{}, wikiDay, func(w *wikiView) { w.page(p) })
		_, same, _ := strings.Cut(body, "<h2>Same credentials</h2>")
		same, _, _ = strings.Cut(same, "</ul>")
		for _, l := range linksOf(same) {
			to, _ := wikiPageOf(strings.TrimPrefix(l, "/wiki/pages/"))
			if n++; serviceOf(to.svc).prize.ID != serviceOf(svc).prize.ID {
				wrong++
				example = fmt.Sprintf("%s uses %s, %s uses %s", p.title(), serviceOf(svc).prize.Resource, to.title(), serviceOf(to.svc).prize.Resource)
			}
		}
	}
	if wrong > 0 {
		t.Errorf("%d of %d links under \"Same credentials\" go to a page with other ones: %s", wrong, n, example)
	}
}

// A record from before the rotation cannot know of it, but may have a note from after it.
func TestWikiRecordsKnowNothingOfTheFuture(t *testing.T) {
	early, late := 0, 0
	for n := range wikiRecords {
		p := wikiPage{wikiIncident, n % wikiServices, n}
		if p.date().After(wikiDay) {
			break
		}
		for l := range strings.Lines(wikiAt(&Server{}, wikiDay, func(w *wikiView) { w.page(p) })) {
			if !strings.Contains(l, "/recovery/") {
				continue
			}
			_, note, ok := strings.Cut(l, "Note of ")
			if ok != p.date().Before(rotation) {
				t.Fatalf("%s of %s says %s", p.title(), p.date().Format(time.DateOnly), l)
			}
			if ok {
				early++
				if note[:10] <= rotation.Format(time.DateOnly) || note[:10] > wikiDay.Format(time.DateOnly) {
					t.Fatalf("a note of %s", note[:10])
				}
			} else {
				late++
			}
		}
	}
	if early < 100 || late < 5 {
		t.Errorf("%d older records and %d newer ones name a secret", early, late)
	}
	body := wikiAt(&Server{}, wikiDay, func(w *wikiView) { w.page(wikiPage{wikiAccess, 5, 0}) })
	if _, edited, _ := strings.Cut(body, "<p>Edited "); edited[:10] < rotation.Format(time.DateOnly) {
		t.Errorf("an access page was edited on %s, before the rotation it speaks of", edited[:10])
	}
}

func TestWikiSearchByNameOfASecret(t *testing.T) {
	w := &wikiView{srv: &Server{}, now: wikiDay}
	for _, p := range prizes {
		for _, q := range []string{p.Resource, p.ID + " password"} { // the second is the link in the standby notes
			found, _ := w.results(q, 0)
			right := 0
			for _, x := range found {
				if serviceOf(x.svc).prize.ID == p.ID {
					right++
				}
			}
			if right < len(found) || len(found) == 0 {
				t.Errorf("%q: %d of %d pages are about a service that uses %s", q, right, len(found), p.Resource)
			}
		}
	}
}

func TestWikiSearchRepeatsNothing(t *testing.T) {
	w := &wikiView{srv: &Server{}, now: wikiDay}
	seen, from, again := map[wikiPage]bool{}, 0, 0
	for range 10 {
		found, next := w.results("password login", from)
		for _, p := range found {
			if seen[p] {
				again++
			}
			seen[p] = true
		}
		if from = next; next == 0 {
			break
		}
	}
	if again > 0 {
		t.Errorf("%d results came twice in 10 pages", again)
	}
}

func TestWikiSearchListsEveryHandover(t *testing.T) {
	w := &wikiView{srv: &Server{}, now: wikiDay}
	team := wikiTeams[0]
	seen, from := map[wikiPage]bool{}, 0
	for {
		found, next := w.results(team+" handover runbook", from)
		for _, p := range found {
			seen[p] = true
		}
		if from = next; next == 0 || len(seen) > 100 {
			break
		}
	}
	for _, p := range w.handovers(0, 5) {
		if !seen[p] {
			t.Errorf("the search leaves out %s", p.link())
		}
	}
}
