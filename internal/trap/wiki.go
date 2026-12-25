package trap

import (
	"cmp"
	"fmt"
	"html"
	"math/bits"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Altirix/ContextHole/internal/games"
)

// The wiki is a maze that looks like the notes of a large platform team. Every page is
// made from the number in its address, so none is stored, and a page reads the same
// whenever somebody comes back. Each one leads to several others. What it says about
// the rest of the trap is true, so following it pays off now and then.
//
// Nothing here may be an address of another machine, or a command that would change the
// machine of whoever copies it: names end in .internal, and commands run over there.

type wikiKind int

const (
	wikiService wikiKind = iota
	wikiHost
	wikiAccess
	wikiRunbook
	wikiIncident
	wikiChange
	wikiHandover
)

// wikiPage is what the number of a page stands for.
type wikiPage struct {
	kind wikiKind
	svc  int // the service, or the team of a handover
	n    int // which one of its kind, later ones are higher
}

const (
	wikiServices = 1 << 10
	wikiRecords  = 1 << 13 // incidents, and changes, of each service
	wikiHosts    = 3       // of each service

	// Page numbers are spread out, so that a made-up one leads nowhere, as in a real wiki.
	wikiFirst  = 1_000_000_000
	wikiSpread = 3_999_999_979
	wikiStep   = 2_718_281_829

	wikiEvery  = 12 * time.Hour // between two incidents of one service
	wikiListed = 25
	wikiFound  = 10
	wikiSlower = 20 // a page read slows the wiki down like this many moves
)

// wikiStart is the Monday on which the oldest records begin. New ones appear as time
// goes on, until 2035.
var wikiStart = time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)

var wikiBack = func() uint64 { // undoes wikiStep
	a, b, x, y := int64(wikiSpread), int64(wikiStep), int64(0), int64(1)
	for b != 0 {
		q := a / b
		a, b, x, y = b, a-q*b, y, x-q*y
	}
	return uint64((x + wikiSpread) % wikiSpread)
}()

// wikiMix shuffles the 26 bits that name a page, so that pages next to each other have
// numbers that are not. Mixing twice gives the bits back.
func wikiMix(x uint64) uint64 {
	low := x & (1<<13 - 1)
	high := x>>13 ^ games.NewRNG(low).Uint64()&(1<<13-1)
	low ^= games.NewRNG(high+1<<20).Uint64() & (1<<13 - 1)
	return (high^games.NewRNG(low).Uint64()&(1<<13-1))<<13 | low
}

func (p wikiPage) id() uint64 {
	x := wikiMix(games.Seed(int(p.kind)) | games.Seed(p.svc)<<3 | games.Seed(p.n)<<13)
	hi, lo := bits.Mul64(x, wikiStep)
	return wikiFirst + bits.Rem64(hi, lo, wikiSpread)
}

func wikiPageOf(id string) (wikiPage, bool) {
	n, err := strconv.ParseUint(id, 10, 64)
	if err != nil || n < wikiFirst || n >= wikiFirst+wikiSpread || len(id) != 10 {
		return wikiPage{}, false
	}
	hi, lo := bits.Mul64(n-wikiFirst, wikiBack)
	x := bits.Rem64(hi, lo, wikiSpread)
	if x>>13 >= wikiRecords {
		return wikiPage{}, false
	}
	x = wikiMix(x)
	p := wikiPage{wikiKind(x & 7), int(x >> 3 & (wikiServices - 1)), int(x >> 13)}
	most := map[wikiKind]int{wikiService: 1, wikiHost: wikiHosts, wikiAccess: 1, wikiRunbook: len(wikiTasks),
		wikiIncident: wikiRecords, wikiChange: wikiRecords, wikiHandover: wikiRecords}[p.kind]
	return p, p.n < most && (p.kind != wikiHandover || p.svc < len(wikiTeams))
}

// rng gives a page random numbers of its own, always the same.
func (p wikiPage) rng() *games.RNG { return games.NewRNG(p.id() * 0x9e3779b97f4a7c15) }

// date is when a record was written.
func (p wikiPage) date() time.Time {
	if p.kind == wikiHandover {
		return wikiStart.AddDate(0, 0, 7*(p.n+1)).Add(9*time.Hour + time.Duration(p.svc*7)*time.Minute)
	}
	return wikiStart.Add(time.Duration(p.n)*wikiEvery + time.Duration(p.rng().Intn(int(wikiEvery/time.Minute)))*time.Minute)
}

func (p wikiPage) record() bool { return p.kind >= wikiIncident }

// service is what does not change about a service, on whichever page it is named.
type service struct {
	name, team, store string
	port, major       int
	prize             Prize // the shared secret that it needs
}

func serviceOf(n int) service {
	r := games.NewRNG(games.Seed(n)*0x100000001b3 + 77)
	return service{
		name:  wikiThings[n/len(wikiParts)] + "-" + wikiParts[n%len(wikiParts)],
		team:  wikiTeams[r.Intn(len(wikiTeams))],
		store: choose(r, wikiStores),
		port:  8000 + r.Intn(900),
		major: 1 + r.Intn(6),
		prize: prizes[r.Intn(len(prizes))],
	}
}

func choose[T any](r *games.RNG, list []T) T { return list[r.Intn(len(list))] }

func (p wikiPage) team() string {
	if p.kind == wikiHandover {
		return wikiTeams[p.svc]
	}
	return serviceOf(p.svc).team
}

func (p wikiPage) number() string {
	mark := "INC"
	if p.kind == wikiChange {
		mark = "CHG"
	}
	return fmt.Sprintf("%s%07d", mark, p.n*wikiServices+p.svc*389%wikiServices)
}

func (p wikiPage) host() string { return fmt.Sprintf("%s-%02d", serviceOf(p.svc).name, p.n+1) }

func (p wikiPage) title() string {
	name := serviceOf(p.svc).name
	switch p.kind {
	case wikiHost:
		return p.host()
	case wikiAccess:
		return "Access: " + name
	case wikiRunbook:
		return "Runbook: " + strings.ReplaceAll(wikiTasks[p.n].title, "{svc}", name)
	case wikiIncident:
		return p.number() + " " + name + ": " + p.trouble().title
	case wikiChange:
		return p.number() + " " + name + ": " + p.work().title
	case wikiHandover:
		return "On-call handover, " + p.team() + ", " + p.date().Format(time.DateOnly)
	}
	return name
}

func (p wikiPage) trouble() wikiTrouble { return choose(p.rng(), wikiTroubles) }
func (p wikiPage) work() wikiWork       { return choose(p.rng(), wikiWorks) }

// about is the line under a search result.
func (p wikiPage) about() string {
	x := serviceOf(p.svc)
	switch p.kind {
	case wikiHost:
		return "Host of " + x.name + ", accounts and what runs on it."
	case wikiAccess:
		return "Accounts of " + x.name + ", who owns them and where the credentials went."
	case wikiRunbook:
		return "Steps, checks and what to do if it fails. Owner: " + x.team + "."
	case wikiIncident:
		return p.date().Format(time.DateOnly) + ". Timeline, cause and follow-ups."
	case wikiChange:
		return p.date().Format(time.DateOnly) + ". Plan, result and notes."
	case wikiHandover:
		return "What happened, what is open."
	}
	return "Owner: " + x.team + ". Hosts, access, runbooks and incidents."
}

// wikiView writes one page at one moment.
type wikiView struct {
	strings.Builder
	srv  *Server
	base string
	now  time.Time
}

func (w *wikiView) exists(p wikiPage) bool { return !p.record() || !p.date().After(w.now) }

// notable is a record of a service that its other pages link to, the i-th from the
// latest. It stays the same for a month, or a page would change with every visit.
func (w *wikiView) notable(kind wikiKind, svc, i int) wikiPage {
	const each = 64
	newest := min(int(w.now.Sub(wikiStart)/wikiEvery)-1, wikiRecords-1)
	window := max(0, newest/each-1-i)
	return wikiPage{kind, svc, window*each + games.NewRNG(games.Seed(window*wikiServices+svc)*31+games.Seed(int(kind))).Intn(each)}
}

// week is the handover that covers a record.
func (p wikiPage) week() wikiPage {
	return wikiPage{wikiHandover, slices.Index(wikiTeams, p.team()), p.n / int(7*24*time.Hour/wikiEvery)}
}

func (w *wikiView) say(format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }

func (p wikiPage) link() string {
	return fmt.Sprintf(`<a href="/wiki/pages/%d">%s</a>`, p.id(), html.EscapeString(p.title()))
}

func (w *wikiView) links(title string, pages ...wikiPage) {
	pages = slices.DeleteFunc(pages, func(p wikiPage) bool { return !w.exists(p) })
	if len(pages) == 0 {
		return
	}
	w.say("<h2>%s</h2>\n<ul>\n", title)
	for _, p := range pages {
		w.say("<li>%s</li>\n", p.link())
	}
	w.say("</ul>\n")
}

func (w *wikiView) list(title, tag string, lines ...string) {
	w.say("<h2>%s</h2>\n<%s>\n", title, tag)
	for _, l := range lines {
		w.say("<li>%s</li>\n", l)
	}
	w.say("</%s>\n", tag)
}

func (w *wikiView) head(title, space string) {
	w.say("<!doctype html>\n<html lang=\"en\"><head><meta name=\"robots\" content=\"noindex, nofollow\"><title>%s - Platform wiki</title></head>\n<body>\n<p><a href=\"/wiki\">Platform wiki</a>", html.EscapeString(title))
	if space != "" {
		w.say(` / <a href="/wiki/spaces/%[1]s">%[1]s</a>`, space)
	}
	w.say("</p>\n<form action=\"/wiki/search\"><input name=\"q\"><button>Search</button></form>\n<h1>%s</h1>\n", html.EscapeString(title))
}

func (w *wikiView) foot() { w.say("</body></html>\n") }

// wikiOthers picks services to link to, none of them twice.
func wikiOthers(r *games.RNG, not, n int) []int {
	var out []int
	for len(out) < n {
		if s := r.Intn(wikiServices); s != not && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// wikiAlike picks two services that use the same shared secret as this one.
func wikiAlike(r *games.RNG, svc int) (out [2]int) {
	id := serviceOf(svc).prize.ID
	for i := 0; i < len(out); {
		if s := r.Intn(wikiServices); s != svc && s != out[0] && serviceOf(s).prize.ID == id {
			out[i] = s
			i++
		}
	}
	return out
}

func (w *wikiView) page(p wikiPage) {
	x, r := serviceOf(p.svc), p.rng()
	r.Uint64() // the first one picked the title
	w.head(p.title(), p.team())
	edited := p
	if !p.record() {
		edited = w.notable(wikiChange, p.svc, 0)
	}
	verb, when := "Edited", edited.date()
	switch {
	case p.record():
		verb = "Written" // and some have a later note
	case p.kind == wikiAccess && when.Before(rotation):
		when = rotation // that is what the page is about
	}
	w.say("<p>%s %s by %s. Guests can read. Sign in to edit.</p>\n", verb, when.Format(time.DateOnly), choose(edited.rng(), releaseNames))
	at := func(kind wikiKind, n int) wikiPage { return wikiPage{kind, p.svc, n} }
	switch p.kind {
	case wikiService:
		deps := wikiOthers(r, p.svc, 3)
		w.say("<p>%s Owned by %s. Version %d.%d.%d runs on %d hosts and listens on port %d. It keeps its data in %s.</p>\n",
			strings.ReplaceAll(choose(r, wikiPurposes), "{svc}", x.name), x.team, x.major, r.Intn(30), r.Intn(10), wikiHosts, x.port, x.store)
		w.say("<p>Settings are in <code>/etc/%s/env</code> on each host. For passwords and tokens see %s.</p>\n", x.name, at(wikiAccess, 0).link())
		w.links("Hosts", at(wikiHost, 0), at(wikiHost, 1), at(wikiHost, 2))
		w.links("Needs", wikiPage{svc: deps[0]}, wikiPage{svc: deps[1]}, wikiPage{svc: deps[2]})
		first := r.Intn(len(wikiTasks))
		w.links("Runbooks", at(wikiRunbook, first), at(wikiRunbook, (first+3)%len(wikiTasks)), at(wikiRunbook, (first+7)%len(wikiTasks)))
		w.links("Notable incidents", w.notable(wikiIncident, p.svc, 0), w.notable(wikiIncident, p.svc, 1), w.notable(wikiIncident, p.svc, 3))
		w.links("Larger changes", w.notable(wikiChange, p.svc, 0), w.notable(wikiChange, p.svc, 2))
	case wikiHost:
		w.say("<table>\n<tr><td>Name</td><td>%s.internal</td></tr>\n<tr><td>Service</td><td>%s</td></tr>\n<tr><td>System</td><td>%s</td></tr>\n<tr><td>Size</td><td>%d cores, %d GB</td></tr>\n<tr><td>Open ports</td><td>22, 9100, %d</td></tr>\n<tr><td>Backup</td><td>%s</td></tr>\n</table>\n",
			p.host(), wikiPage{svc: p.svc}.link(), choose(r, wikiSystems), 2<<r.Intn(4), 4<<r.Intn(4), x.port, choose(r, []string{"nightly at 02:00", "nightly at 03:30", "none, can be rebuilt", "every 6 hours"}))
		w.say("<h2>Accounts</h2>\n<ul>\n<li>svc_%s runs the service</li>\n<li>deploy is used by the pipeline</li>\n<li>%s and %s have sudo</li>\n</ul>\n", strings.ReplaceAll(x.name, "-", "_"), choose(r, releaseNames[:11]), choose(r, releaseNames[11:]))
		w.say("<p>Where their credentials are: %s.</p>\n", at(wikiAccess, 0).link())
		more := wikiOthers(r, p.svc, 2)
		w.links("Same rack", wikiPage{wikiHost, more[0], r.Intn(wikiHosts)}, wikiPage{wikiHost, more[1], r.Intn(wikiHosts)})
		w.links("History", w.notable(wikiChange, p.svc, 0), w.notable(wikiIncident, p.svc, 1), w.notable(wikiChange, p.svc, 4))
	case wikiAccess:
		w.access(p, x, r)
	case wikiRunbook:
		t := wikiTasks[p.n]
		put := strings.NewReplacer("{svc}", x.name, "{host}", wikiPage{wikiHost, p.svc, r.Intn(wikiHosts)}.host()+".internal", "{port}", strconv.Itoa(x.port))
		w.say("<p>%s</p>\n", put.Replace(t.when))
		steps := []string{}
		for _, s := range t.steps {
			steps = append(steps, put.Replace(s))
		}
		w.list("Steps", "ol", steps...)
		w.say("<h2>If it fails</h2>\n<p>%s It went wrong like that in %s, and the way out is written down there. %s may be affected too.</p>\n",
			put.Replace(choose(r, wikiFailures)), w.notable(wikiIncident, p.svc, r.Intn(4)).link(), wikiPage{svc: wikiOthers(r, p.svc, 1)[0]}.link())
		w.links("See also", at(wikiAccess, 0), at(wikiRunbook, (p.n+1+r.Intn(len(wikiTasks)-1))%len(wikiTasks)), w.notable(wikiChange, p.svc, 1))
	case wikiIncident:
		w.incident(p, x, r)
	case wikiChange:
		w.change(p, x, r)
	case wikiHandover:
		w.handover(p, r)
	}
	w.foot()
}

func (w *wikiView) record(p Prize) string {
	return fmt.Sprintf(`<a href="%[1]s/recovery/%[2]s">%[2]s</a>`, w.base, p.Resource)
}

func (w *wikiView) access(p wikiPage, x service, r *games.RNG) {
	account, last := "svc_"+strings.ReplaceAll(x.name, "-", "_"), w.notable(wikiChange, p.svc, 0)
	near := wikiAlike(r, p.svc)
	w.say("<table>\n<tr><th>Account</th><th>Used for</th><th>Where it is kept</th></tr>\n")
	w.say("<tr><td>%s</td><td>%s</td><td><code>/etc/%s/env</code> on %s</td></tr>\n", account, x.store, x.name, wikiPage{wikiHost, p.svc, r.Intn(wikiHosts)}.link())
	w.say("<tr><td>%s_ro</td><td>reports</td><td>the same file</td></tr>\n<tr><td>%s</td><td>administration</td><td>see below</td></tr>\n</table>\n<h2>Administration</h2>\n<p>", account, x.prize.Resource)
	switch r.Intn(3) {
	case 0:
		w.say("%s has no admin password of its own. It uses the shared one, which left this page in the rotation of November 2026 and is in escrow as %s.", x.name, w.record(x.prize))
	case 1:
		w.say("Shared with %s, which moved first. Its page says who has it now: %s.", serviceOf(near[0]).name, wikiPage{wikiAccess, near[0], 0}.link())
	case 2:
		older := w.notable(wikiChange, p.svc, 1) // its week is over, so it has a handover
		w.say("Changed hands in %s. The notes of that change say where the new one went, and the on-call of that week kept a list: %s.", older.link(), older.week().link())
	}
	w.say("</p>\n<p>Last review by %s. Open point: %s</p>\n", choose(r, releaseNames), choose(r, wikiOpen))
	w.links("Same credentials", wikiPage{wikiAccess, near[0], 0}, wikiPage{wikiAccess, near[1], 0})
	w.links("History", last, w.notable(wikiIncident, p.svc, 2), wikiPage{wikiRunbook, p.svc, wikiRotate})
}

// earlier is an older record, for as long as there are any.
func (p wikiPage) earlier(r *games.RNG, kind wikiKind, svc int) wikiPage {
	return wikiPage{kind, svc, max(0, p.n-1-r.Intn(400))}
}

func (w *wikiView) incident(p wikiPage, x service, r *games.RNG) {
	t, on, at := p.trouble(), wikiPage{wikiHost, p.svc, r.Intn(wikiHosts)}, p.date()
	near := wikiOthers(r, p.svc, 2)
	put := strings.NewReplacer("{svc}", x.name, "{host}", on.host(), "{dep}", serviceOf(near[0]).name, "{store}", x.store, "{n}", strconv.Itoa(20+r.Intn(900)))
	who, other := choose(r, releaseNames[:11]), choose(r, releaseNames[11:])
	w.say("<p>Severity %d. %s</p>\n", 2+r.Intn(3), put.Replace(t.seen))
	w.say("<h2>Timeline (UTC)</h2>\n<ul>\n")
	for i, line := range []string{"Alert: " + t.title + " on " + on.host(), who + " looks at it, first guess is " + serviceOf(near[0]).name, put.Replace(t.found), other + " joins. " + put.Replace(choose(r, wikiMeanwhile)), put.Replace(t.fix), "All checks are green again"} {
		if i > 0 {
			at = at.Add(time.Duration(2+r.Intn(24)) * time.Minute)
		}
		w.say("<li>%s %s</li>\n", at.Format("15:04"), line)
	}
	w.say("</ul>\n<h2>Cause</h2>\n<p>%s</p>\n", put.Replace(t.cause))
	todo := []string{"Watch " + on.link() + " for a week"}
	if next := (wikiPage{wikiChange, p.svc, p.n + 1 + r.Intn(20)}); next.n < wikiRecords && w.exists(next) {
		todo = append(todo, "Fix it for good: "+next.link())
	}
	todo = append(todo, "Write down how to "+strings.ReplaceAll(wikiTasks[r.Intn(len(wikiTasks))].title, "{svc}", x.name)+" ("+who+")", w.find(r, x, p.date()))
	w.list("Follow-ups", "ul", todo...)
	w.links("Looks alike", p.earlier(r, wikiIncident, p.svc), p.earlier(r, wikiIncident, near[1]))
	w.links("See also", wikiPage{svc: p.svc}, p.week(), wikiPage{wikiRunbook, p.svc, r.Intn(len(wikiTasks))})
}

func (w *wikiView) change(p wikiPage, x service, r *games.RNG) {
	t, on := p.work(), wikiPage{wikiHost, p.svc, r.Intn(wikiHosts)}
	near := wikiOthers(r, p.svc, 2)
	put := strings.NewReplacer("{svc}", x.name, "{host}", on.host(), "{dep}", serviceOf(near[0]).name, "{store}", x.store, "{n}", strconv.Itoa(20+r.Intn(900)))
	w.say("<table>\n<tr><td>Service</td><td>%s</td></tr>\n<tr><td>Done by</td><td>%s</td></tr>\n<tr><td>Approved by</td><td>%s</td></tr>\n<tr><td>Window</td><td>%s, %d minutes</td></tr>\n<tr><td>Result</td><td>%s</td></tr>\n</table>\n",
		wikiPage{svc: p.svc}.link(), choose(r, releaseNames[:11]), choose(r, releaseNames[11:]), p.date().Format("2006-01-02 15:04"), 15*(1+r.Intn(8)), choose(r, []string{"done", "done", "done, later than planned", "done after a second try"}))
	w.say("<h2>Why</h2>\n<p>%s Came out of %s.</p>\n", put.Replace(t.why), p.earlier(r, wikiIncident, p.svc).link())
	steps := []string{}
	for _, s := range t.steps {
		steps = append(steps, put.Replace(s))
	}
	w.list("Plan", "ol", steps...)
	w.list("Notes", "ul", put.Replace(t.note), w.find(r, x, p.date()))
	w.links("Touched as well", on, wikiPage{wikiAccess, p.svc, 0}, wikiPage{svc: near[0]})
	w.links("Before this", p.earlier(r, wikiChange, p.svc), p.earlier(r, wikiChange, near[1]))
}

func (w *wikiView) handover(p wikiPage, r *games.RNG) {
	mine := []int{}
	for _, s := range wikiOthers(r, -1, 200) {
		if serviceOf(s).team == p.team() {
			mine = append(mine, s)
		}
	}
	perWeek := int(7 * 24 * time.Hour / wikiEvery)
	of := func(kind wikiKind, i int) wikiPage {
		return wikiPage{kind, mine[i%len(mine)], p.n*perWeek + r.Intn(perWeek)}
	}
	w.say("<p>From %s to %s. %d pages, %d of them at night.</p>\n", choose(r, releaseNames[:11]), choose(r, releaseNames[11:]), 5+r.Intn(20), r.Intn(5))
	w.links("What happened", of(wikiIncident, 0), of(wikiIncident, 1), of(wikiChange, 2), of(wikiIncident, 3))
	x := serviceOf(mine[4%len(mine)])
	access := wikiPage{wikiAccess, mine[4%len(mine)], 0}
	w.list("Still open", "ul", x.name+": "+choose(r, wikiOpen)+" "+access.link(), w.find(r, x, p.date()), "Read before your first night: "+wikiPage{wikiRunbook, mine[5%len(mine)], r.Intn(len(wikiTasks))}.link())
	more := []wikiPage{{wikiHandover, (p.svc + 1 + r.Intn(len(wikiTeams)-1)) % len(wikiTeams), p.n}}
	if p.n > 0 {
		more = append(more, wikiPage{wikiHandover, p.svc, p.n - 1})
	}
	w.links("Other handovers", more...)
}

// find is a line at the end of a record. Most are small talk. Some help: they are true,
// and lead to a part of the trap that works. The logins are rare, because one that turns
// up on every page reads like bait. Records from before the rotation got a note after it.
func (w *wikiView) find(r *games.RNG, x service, written time.Time) string {
	n, alt := r.Intn(24), choose(r, others[x.prize.ID])
	other, _ := findPrize(alt.id)
	note := ""
	if written.Before(rotation) {
		note = "Note of " + rotation.AddDate(0, 0, 2+r.Intn(20)).Format(time.DateOnly) + ": "
	}
	switch {
	case n == 0 && w.srv.Database:
		return fmt.Sprintf("Reports do not need the superuser. %s with password <code>%s</code> can read the database %s on db-primary, and that port answers from outside as well. Close it?", databaseUser, databaseBait, databaseName)
	case n == 1 && w.srv.Shell:
		return fmt.Sprintf("Password sign-in for deploy on web-01 is still on, also from outside on port %s, and it is still <code>%s</code>. Nobody has picked this up", cmp.Or(w.srv.SSHPort, "22"), deployPassword)
	case n < 5:
		return fmt.Sprintf("%s%s is in escrow since the rotation: %s. %s", note, x.prize.Resource, w.record(x.prize), choose(r, wikiTips))
	case n < 8:
		return fmt.Sprintf("%sNobody around who has %s? %s does it too, %s: %s", note, x.prize.Resource, other.Resource, alt.why, w.record(other))
	}
	return strings.ReplaceAll(choose(r, wikiSmall), "{svc}", x.name)
}

func (w *wikiView) home() {
	w.head("Platform wiki", "")
	w.say("<p>Notes of the teams that run the platform. Change records and incidents are copied here from the ticket system every hour.</p>\n<h2>Spaces</h2>\n<ul>\n")
	for _, t := range wikiTeams {
		w.say("<li><a href=\"/wiki/spaces/%[1]s\">%[1]s</a></li>\n", t)
	}
	w.say("</ul>\n")
	w.links("This week", w.handovers(0, 1)[0], w.handovers(1, 1)[0], w.handovers(2, 1)[0])
	r := games.NewRNG(games.Seed(int(w.now.Sub(wikiStart) / (7 * 24 * time.Hour))))
	s := wikiOthers(r, -1, 4)
	w.links("Often read", wikiPage{wikiRunbook, s[0], r.Intn(len(wikiTasks))}, wikiPage{svc: s[1]}, w.notable(wikiIncident, s[2], 0), wikiPage{wikiAccess, s[3], 0})
	w.foot()
}

// handovers are the latest ones of a team.
func (w *wikiView) handovers(team, n int) []wikiPage {
	last := wikiPage{wikiHandover, team, min(int(w.now.Sub(wikiStart)/(7*24*time.Hour)), wikiRecords-1)}
	for last.n > 0 && !w.exists(last) {
		last.n--
	}
	var out []wikiPage
	for i := range min(n, last.n+1) {
		out = append(out, wikiPage{wikiHandover, team, last.n - i})
	}
	return out
}

func (w *wikiView) space(team string, start int) {
	w.head("Space: "+team, "")
	var mine []wikiPage
	for s := range wikiServices {
		if serviceOf(s).team == team {
			mine = append(mine, wikiPage{svc: s})
		}
	}
	w.links("On-call", w.handovers(slices.Index(wikiTeams, team), 4)...)
	start = min(start, len(mine))
	w.links("Services", mine[start:min(len(mine), start+wikiListed)]...)
	if start+wikiListed < len(mine) {
		w.say("<p><a href=\"/wiki/spaces/%s?start=%d\">More services</a></p>\n", team, start+wikiListed)
	}
	w.foot()
}

// search finds pages by the words that the wiki is made of. A word that nobody would
// have written finds nothing, or trying one would give the wiki away.
func (w *wikiView) search(q string, start int) {
	w.head("Search", "")
	w.say("<p>Pages about <b>%s</b></p>\n", html.EscapeString(q))
	found, next := w.results(q, start)
	if len(found) == 0 {
		w.say("<p>Nothing found. Try the name of a service, a ticket number, or a word such as runbook or password.</p>\n")
		w.foot()
		return
	}
	w.say("<ul>\n")
	for _, p := range found {
		w.say("<li>%s<br>%s</li>\n", p.link(), p.about())
	}
	w.say("</ul>\n")
	if next > 0 {
		w.say("<p><a href=\"/wiki/search?q=%s&amp;start=%d\">More results</a></p>\n", html.EscapeString(url.QueryEscape(q)), next)
	}
	w.foot()
}

// wikiQuery is what the words of a search ask for. What is empty can be anything.
type wikiQuery struct {
	thing, part, team, prize string
	host                     int // -1 for none
	kinds                    []wikiKind
	known                    bool // one of the words at least
}

func (q *wikiQuery) add(word string) {
	if n, err := strconv.Atoi(word); err == nil && len(word) == 2 && n >= 1 && n <= wikiHosts {
		q.host = n - 1 // counts only next to the name of a service
		return
	}
	one := strings.TrimSuffix(word, "s")
	switch {
	case slices.Contains(wikiThings, word):
		q.thing = word
	case slices.Contains(wikiThings, one):
		q.thing = one
	case slices.Contains(wikiParts, word):
		q.part = word
	case slices.Contains(wikiTeams, word):
		q.team = word
	case wikiWords[word] != nil:
		q.kinds = append(q.kinds, wikiWords[word]...)
	case wikiWords[one] != nil:
		q.kinds = append(q.kinds, wikiWords[one]...)
	case wikiSecrets[word] != "":
		q.prize = cmp.Or(q.prize, wikiSecrets[word])
	default:
		return
	}
	q.known = true
}

// services are the numbers of those that fit.
func (q *wikiQuery) services() (fits []int) {
	for i := range wikiServices {
		s := i * 389 % wikiServices // not in the order of the alphabet
		x := serviceOf(s)
		a, b, _ := strings.Cut(x.name, "-")
		if (q.thing == "" || a == q.thing) && (q.part == "" || b == q.part) && (q.team == "" || x.team == q.team) && (q.prize == "" || x.prize.ID == q.prize) {
			fits = append(fits, s)
		}
	}
	return fits
}

// order is the kinds of page to list for each service.
func (q *wikiQuery) order() []wikiKind {
	kinds := []wikiKind{}
	for _, k := range q.kinds { // two words may ask for the same
		if !slices.Contains(kinds, k) {
			kinds = append(kinds, k)
		}
	}
	if len(kinds) == 0 {
		kinds = []wikiKind{wikiService, wikiAccess, wikiIncident, wikiRunbook, wikiChange}
		if q.prize != "" {
			kinds = []wikiKind{wikiAccess, wikiChange, wikiIncident}
		}
	}
	if q.host >= 0 && q.thing != "" && q.part != "" {
		kinds = append([]wikiKind{wikiHost}, kinds...)
	}
	return kinds
}

// results are the pages found from a place in the list on, and where the next ones start,
// or 0 if there are no more.
func (w *wikiView) results(q string, start int) (out []wikiPage, next int) {
	words := strings.FieldsFunc(strings.ToLower(q), func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') })
	ask := wikiQuery{host: -1}
	for _, p := range prizes { // its full name first, or each word of it would ask for something else
		if name := strings.Join(words, "-"); name == p.Resource {
			ask.prize, ask.known, words = p.ID, true, nil
		}
	}
	for _, word := range words[:min(len(words), 12)] {
		if p, ok := w.ticket(word); ok {
			if start > 0 {
				return nil, 0
			}
			return []wikiPage{p}, 0
		}
		ask.add(word)
	}
	if !ask.known {
		return nil, 0
	}
	kinds, fits := ask.order(), ask.services()
	if len(fits) == 0 {
		return nil, 0
	}
	// One round has a page of each kind for each service. Later rounds go back in time.
	size := len(fits) * len(kinds)
	for i := start; i < start+20*wikiFound; i++ {
		p, ok, end := w.result(wikiPage{kinds[i%len(kinds)], fits[i/len(kinds)%len(fits)], 0}, i/len(kinds), i/size, ask.host)
		if end && len(kinds) == 1 { // the other kinds may go on
			return out, 0
		}
		if !ok {
			continue
		}
		if len(out) == wikiFound {
			return out, i
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out, 0
}

// result picks the page for place i of a list of one kind, for the kind and the service in p. There may
// be none in this round, and at the end there are none in later rounds either.
func (w *wikiView) result(p wikiPage, i, round, host int) (_ wikiPage, ok, end bool) {
	switch p.kind {
	case wikiIncident, wikiChange:
		if round > int(w.now.Sub(wikiStart)/wikiEvery)/64-2 {
			return p, false, true
		}
		return w.notable(p.kind, p.svc, round), true, false
	case wikiHandover:
		recent := w.handovers(slices.Index(wikiTeams, serviceOf(p.svc).team), i+1)
		if i >= len(recent) {
			return p, false, true
		}
		return recent[i], true, false
	case wikiRunbook:
		p.n = round
		return p, p.n < len(wikiTasks), false
	case wikiHost:
		p.n = max(host, 0) + round
		return p, p.n < wikiHosts, false
	}
	return p, round == 0, false
}

// ticket finds the page of an incident or a change by its number.
func (w *wikiView) ticket(word string) (wikiPage, bool) {
	kind := wikiIncident
	digits, ok := strings.CutPrefix(word, "inc")
	if !ok {
		kind = wikiChange
		if digits, ok = strings.CutPrefix(word, "chg"); !ok {
			return wikiPage{}, false
		}
	}
	n, err := strconv.Atoi(digits)
	if err != nil || len(digits) != 7 || n < 0 || n >= wikiServices*wikiRecords {
		return wikiPage{}, false
	}
	for s := range wikiServices {
		if p := (wikiPage{kind, s, n / wikiServices}); s*389%wikiServices == n%wikiServices {
			return p, w.exists(p)
		}
	}
	return wikiPage{}, false
}

// wiki answers everything under /wiki.
func (s *Server) wiki(rw http.ResponseWriter, r *http.Request) {
	e := s.event(r, "lure")
	w := &wikiView{srv: s, base: s.base(r), now: e.T}
	start, _ := strconv.Atoi(r.URL.Query().Get("start"))
	start = min(max(start, 0), 1_000_000)
	where, name, _ := strings.Cut(r.PathValue("rest"), "/")
	status := 200
	switch p, ok := wikiPageOf(name); {
	case where == "":
		w.home()
	case where == "search" && name == "":
		w.search(clean(r.URL.Query().Get("q"), 100), start)
	case where == "spaces" && slices.Contains(wikiTeams, name):
		w.space(name, start)
	case where == "pages" && ok && w.exists(p):
		w.page(p)
	default:
		status, e.Type = 404, "probe"
		w.head("Page not found", "")
		w.say("<p>It may have been moved. Search for it, or start at the <a href=\"/wiki\">front page</a>.</p>\n")
		w.foot()
	}
	s.note(e)
	st := s.Store
	st.mu.Lock()
	read := 0
	if v := st.visitors[st.byIP[ipKey(e.IP)]]; v != nil {
		read = v.Wiki
	}
	st.mu.Unlock()
	s.hold(r, s.delay(read*wikiSlower))
	write(rw, status, asHTML, w.String())
}

// readWiki is the page of the wiki that an event is about, if it is one.
func readWiki(e Event) (wikiPage, bool) {
	id, ok := strings.CutPrefix(pageOf(e), "/wiki/pages/")
	if !ok || e.Type != "lure" {
		return wikiPage{}, false
	}
	return wikiPageOf(id)
}

func inWiki(e Event) bool {
	page := pageOf(e)
	return page == "/wiki" || strings.HasPrefix(page, "/wiki/")
}
