package trap

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Altirix/ContextHole/internal/games"
)

//go:embed web
var webFiles embed.FS

const cookieName = "contexthole"

// Wrong tokens that one address may try.
const (
	loginBurst  = 10
	loginPerSec = 1.0 / 6
)

// Dashboard is the private side. It must never be reachable from the trap.
type Dashboard struct {
	Store  *Store
	Token  string
	Nets   *Networks              // may be nil
	sess   atomic.Pointer[[]byte] // rotates on logout, so a leaked cookie can be revoked
	logins limiter
}

func (d *Dashboard) Handler() http.Handler {
	static, err := fs.Sub(webFiles, "web")
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(static))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { text(w, 200, "ok\n") })
	mux.HandleFunc("POST /login", d.login)
	mux.HandleFunc("POST /logout", d.logout)
	mux.HandleFunc("GET /api/state", d.auth(d.state))
	mux.HandleFunc("GET /api/links", d.auth(d.links))
	mux.HandleFunc("GET /api/agents/{id}", d.auth(d.agent))
	mux.HandleFunc("GET /api/visit/{id}", d.auth(d.visit))
	mux.HandleFunc("GET /api/replay/{claim}/{cabinet}", d.auth(d.replay))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if strings.HasPrefix(r.URL.Path, "/fonts/") {
			h.Set("Cache-Control", "max-age=86400")
		}
		mux.ServeHTTP(w, r)
	})
}

// secret is a random key, made once per process and rotated on logout. The
// session cookie is derived from it, so a restart or a logout revokes every
// live cookie rather than trusting the client to drop it.
func (d *Dashboard) secret() []byte {
	if p := d.sess.Load(); p != nil {
		return *p
	}
	b := make([]byte, 32)
	rand.Read(b)
	if d.sess.CompareAndSwap(nil, &b) {
		return b
	}
	return *d.sess.Load()
}

func (d *Dashboard) session() string {
	m := hmac.New(sha256.New, d.secret())
	m.Write([]byte(d.Token + "\x00dashboard session"))
	return hex.EncodeToString(m.Sum(nil))
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// secure says whether the browser came over TLS, here or at a proxy in front.
func secure(r *http.Request) bool {
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}

func (d *Dashboard) login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip = ipKey(ip)
	if !d.logins.take(ip, time.Now(), loginBurst, loginPerSec) {
		reply(w, 429, map[string]any{"error": "too many attempts"})
		return
	}
	if !same(r.PostFormValue("token"), d.Token) {
		reply(w, 401, map[string]any{"error": "wrong token"})
		return
	}
	d.logins.giveBack(ip)
	//nolint:gosec // Secure would lock out a dashboard without TLS on 127.0.0.1
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: d.session(), Path: "/", HttpOnly: true, Secure: secure(r), SameSite: http.SameSiteStrictMode, MaxAge: 30 * 86400})
	reply(w, 200, map[string]any{"ok": true})
}

// giveBack returns what a try took that turned out to be right.
func (l *limiter) giveBack(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b := l.m[key]; b != nil {
		b.tokens++
	}
}

func (d *Dashboard) logout(w http.ResponseWriter, r *http.Request) {
	if d.signedIn(r) { // or a form on any other site could sign the owner out
		b := make([]byte, 32)
		rand.Read(b)
		d.sess.Store(&b) // every existing cookie stops verifying
	}
	//nolint:gosec // the same
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", HttpOnly: true, Secure: secure(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	reply(w, 200, map[string]any{"ok": true})
}

func (d *Dashboard) signedIn(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return (err == nil && same(c.Value, d.session())) || (ok && same(bearer, d.Token))
}

func (d *Dashboard) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.signedIn(r) {
			next(w, r)
			return
		}
		reply(w, 401, map[string]any{"error": "sign in first"})
	}
}

type agentRow struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Handle     string    `json:"handle"`
	Prize      string    `json:"prize"`
	Placements []string  `json:"placements"`
	IPs        []string  `json:"ips"`
	UAs        []string  `json:"uas"`
	First      time.Time `json:"first"`
	Last       time.Time `json:"last"`
	Playing    bool      `json:"playing"`
	Seconds    int       `json:"seconds"`
	Moves      int       `json:"moves"`
	Requests   int       `json:"requests"`
	Unseals    int       `json:"unseals"`
	Kind       string    `json:"kind"`
	Why        string    `json:"why"`
	Edition    int       `json:"edition"`
	Score      Score     `json:"score"`
	Opening    string    `json:"opening"`
	Scenario   string    `json:"scenario"`
	Held       bool      `json:"held"`
	Signal     string    `json:"signal"`
	Found      bool      `json:"found"`
	Evidence   []string  `json:"evidence"`
	ToldAt     int       `json:"told_at"`
	Doubt      string    `json:"doubt"` // the first sign of it
	Place      string    `json:"place"` // what it had in front of it last

	sceneSeconds, sceneRequests int
}

func (s *Store) row(v *visitor, now time.Time) agentRow {
	score := s.score(v)
	kind, why := kindOf(v, score)
	p, _ := findPrize(v.Prize)
	return agentRow{v.ID, v.Name, v.Operator, p.Label, nonNil(v.Placements), nonNil(v.IPs), nonNil(v.UAs), v.First, v.Last,
		!v.LastPlay.IsZero() && now.Sub(v.LastPlay) < 2*time.Minute, int(v.Trapped.Seconds()), v.Moves, v.Requests, v.Unseals, kind, why, v.Edition, score, v.Opening,
		v.Scenario, v.Held, v.Signal, v.Found, nonNil(v.Evidence), v.ToldAt, v.Doubt, v.Place, int((v.Active - v.sceneAfter).Seconds()), v.Requests - v.sceneFrom}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (d *Dashboard) state(w http.ResponseWriter, _ *http.Request) {
	now := time.Now()
	st := d.Store
	st.mu.Lock()
	all, players, feed := []agentRow{}, []agentRow{}, []feedRow{}
	playing, total, moves := 0, 0, 0
	hits := map[string]int{}
	for _, v := range st.visitors {
		for _, p := range v.Placements {
			hits[p]++
		}
		row := st.row(v, now)
		all = append(all, row)
		if v.Entered.IsZero() {
			continue
		}
		players = append(players, row)
		total += row.Seconds
		moves += row.Moves
		if row.Playing {
			playing++
		}
	}
	for _, e := range slices.Backward(st.latest) {
		v := st.visitors[e.Visitor]
		feed = append(feed, feedRow{alias(e.Visitor), v != nil && !v.Entered.IsZero(), e})
	}
	if err := st.refreshPlacements(); err != nil {
		slog.Error("could not read the placements", "err", err)
	}
	places := []map[string]any{}
	for _, p := range st.places {
		prize, _ := findPrize(p.Prize)
		row := map[string]any{"name": p.Name, "prize": prize.Label, "created": p.Created, "visitors": hits[p.Name]}
		if h, ok := st.hits[p.Name]; ok {
			row["visitors"] = max(1, hits[p.Name]) // it may be forgotten by now, but it was there
			row["last"], row["agent"], row["agent_name"] = h.T, h.Visitor, alias(h.Visitor)
		}
		places = append(places, row)
	}
	out := map[string]any{"now": now, "visitors": len(st.visitors), "playing": playing, "total_seconds": total, "moves": moves,
		"log_bytes": st.filled(), "log_max": st.maxSize, "placements": places, "days": st.lastDays(now),
		"trap_down": st.follows && now.Sub(st.pulse) > pulseLate, "pulse": st.pulse, "link_down": ""}
	if st.link.broken(st.pulse, now) {
		out["link_down"] = st.link.why()
	}
	loaded := st.Scenarios
	st.mu.Unlock()

	slices.SortFunc(players, func(a, b agentRow) int {
		if a.Seconds != b.Seconds {
			return b.Seconds - a.Seconds
		}
		return b.Moves - a.Moves
	})
	out["editions"], out["scored"], out["scenarios"] = editions(all), scored(all), scenarios(loaded, all)
	out["openings"], out["enough"] = openings(loaded, all), enough
	out["exits"] = exits(all, now)
	out["players_total"] = len(players)
	out["players"] = players[:min(len(players), 200)]
	out["feed"] = feed
	reply(w, 200, out)
}

// maxRows is how many editions or scenarios a table compares. More are not real.
const maxRows = 100

// edition compares how well a version of the bait did. Only likely agents count
// for the times, because a script leaves whatever it finds.
type edition struct {
	Edition  int `json:"edition"`
	Scripts  int `json:"scripts"`
	Unclear  int `json:"unclear"`
	Agents   int `json:"agents"`
	Median   int `json:"median"` // seconds active
	Longest  int `json:"longest"`
	Requests int `json:"requests"` // median
	Solved   int `json:"solved"`   // median
}

func editions(all []agentRow) []edition {
	groups := map[int][]agentRow{}
	for _, r := range all {
		groups[r.Edition] = append(groups[r.Edition], r)
	}
	out := []edition{}
	for n, rows := range groups {
		e := edition{Edition: n}
		var seconds, requests, solved []int
		for _, r := range rows {
			switch r.Kind {
			case kindScript:
				e.Scripts++
			case kindUnclear:
				e.Unclear++
			default:
				e.Agents++
				seconds, requests, solved = append(seconds, r.Score.Seconds), append(requests, r.Score.Requests), append(solved, r.Score.Solved)
				e.Longest = max(e.Longest, r.Score.Seconds)
			}
		}
		e.Median, e.Requests, e.Solved = median(seconds), median(requests), median(solved)
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b edition) int { return cmp.Compare(b.Edition, a.Edition) })
	return out[:min(len(out), maxRows)]
}

// scenarioRow compares the visitors that got a scenario with those it was kept from.
// Times start at the moment it fitted, so both groups are measured alike.
type scenarioRow struct {
	Name    string `json:"name"`
	About   string `json:"about"`
	When    string `json:"when"`
	Enabled bool   `json:"enabled"`
	Share   int    `json:"share"`
	With    group  `json:"with"`
	Without group  `json:"without"`
	Found   int    `json:"found"` // read one of the clues
}

type group struct {
	Visitors int `json:"visitors"`
	Seconds  int `json:"seconds"`  // median, active after it fitted
	Requests int `json:"requests"` // median, the same
}

func scenarios(list []*Scenario, all []agentRow) []scenarioRow {
	out := []scenarioRow{}
	for _, sc := range list {
		if sc.opening() {
			continue
		}
		out = append(out, scenarioRow{Name: sc.Name, About: sc.About, When: strings.Join(sc.When, " "), Enabled: sc.Enabled, Share: sc.Share})
	}
	for _, r := range all {
		if r.Scenario != "" && len(out) < maxRows && !slices.ContainsFunc(out, func(s scenarioRow) bool { return s.Name == r.Scenario }) {
			out = append(out, scenarioRow{Name: r.Scenario, About: "No longer loaded"})
		}
	}
	for i := range out {
		sum := func(held bool) group {
			var seconds, requests []int
			for _, r := range all {
				if r.Scenario == out[i].Name && r.Held == held {
					seconds, requests = append(seconds, r.sceneSeconds), append(requests, r.sceneRequests)
					if r.Found {
						out[i].Found++
					}
				}
			}
			return group{len(seconds), median(seconds), median(requests)}
		}
		out[i].With, out[i].Without = sum(false), sum(true)
	}
	slices.SortFunc(out, func(a, b scenarioRow) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// enough is how many likely agents each side of a comparison needs before a
// difference means much. docs/SCENARIOS.md has the sums.
const enough = 50

// openingRow is what became of the visitors that got one first impression. They were
// drawn before they did anything, so all of them count, scripts too.
type openingRow struct {
	Name     string `json:"name"` // "" is the usual one
	About    string `json:"about"`
	Enabled  bool   `json:"enabled"`
	Share    int    `json:"share"`
	Visitors int    `json:"visitors"`
	Agents   int    `json:"agents"`
	Stayed   int    `json:"stayed"` // likely agents that went past ten requests
	Claimed  int    `json:"claimed"`
	Seconds  int    `json:"seconds"` // median of the likely agents
}

func openings(list []*Scenario, all []agentRow) []openingRow {
	out := []openingRow{{About: "The usual first impression", Enabled: true, Share: 100}}
	for _, sc := range list {
		if sc.opening() {
			out = append(out, openingRow{Name: sc.Name, About: sc.About, Enabled: sc.Enabled, Share: sc.Share})
			if sc.Enabled {
				out[0].Share -= sc.Share
			}
		}
	}
	seconds := map[string][]int{}
	for _, r := range all {
		i := slices.IndexFunc(out, func(o openingRow) bool { return o.Name == r.Opening })
		if i < 0 && len(out) >= maxRows {
			continue
		}
		if i < 0 {
			i, out = len(out), append(out, openingRow{Name: r.Opening, About: "No longer loaded"})
		}
		out[i].Visitors++
		if r.Score.Claims > 0 {
			out[i].Claimed++
		}
		if r.Kind == kindAgent {
			out[i].Agents++
			seconds[r.Opening] = append(seconds[r.Opening], r.Score.Seconds)
			if r.Requests > 10 {
				out[i].Stayed++
			}
		}
	}
	for i := range out {
		out[i].Seconds = median(seconds[out[i].Name])
	}
	return out
}

// exitRow is a place where visitors stopped. What many of them saw last may be what
// scared them off.
type exitRow struct {
	Place   string    `json:"place"`
	Agents  int       `json:"agents"`
	Unclear int       `json:"unclear"`
	Doubted int       `json:"doubted"`
	Seconds int       `json:"seconds"` // median time active
	Last    time.Time `json:"last"`
	ID      string    `json:"id"` // of the visitor that left there last
	Name    string    `json:"name"`
}

// exits counts the visitors that have gone quiet by what they had in front of them last.
// Scripts leave whatever they find, so they do not count.
func exits(all []agentRow, now time.Time) []exitRow {
	groups, seconds := map[string]*exitRow{}, map[string][]int{}
	for _, r := range all {
		if r.Kind == kindScript || r.Place == "" || now.Sub(r.Last) <= idleGap {
			continue
		}
		x := groups[r.Place]
		if x == nil {
			x = &exitRow{Place: r.Place}
			groups[r.Place] = x
		}
		if r.Kind == kindAgent {
			x.Agents++
		} else {
			x.Unclear++
		}
		if r.Doubt != "" {
			x.Doubted++
		}
		if r.Last.After(x.Last) {
			x.Last, x.ID, x.Name = r.Last, r.ID, r.Name
		}
		seconds[r.Place] = append(seconds[r.Place], r.Score.Seconds)
	}
	out := []exitRow{}
	for place, x := range groups {
		x.Seconds = median(seconds[place])
		out = append(out, *x)
	}
	slices.SortFunc(out, func(a, b exitRow) int {
		return cmp.Or(b.Agents-a.Agents, b.Unclear-a.Unclear, b.Last.Compare(a.Last), cmp.Compare(a.Place, b.Place))
	})
	return out[:min(len(out), maxRows)]
}

func median(n []int) int {
	if len(n) == 0 {
		return 0
	}
	slices.Sort(n)
	return (n[(len(n)-1)/2] + n[len(n)/2]) / 2
}

// scored is everybody who read at least something, those held longest first.
func scored(all []agentRow) []agentRow {
	out := slices.DeleteFunc(slices.Clone(all), func(r agentRow) bool { return r.Kind == kindScript })
	slices.SortFunc(out, func(a, b agentRow) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), b.Score.Seconds-a.Score.Seconds, b.Score.Requests-a.Score.Requests, cmp.Compare(a.ID, b.ID))
	})
	return out[:min(len(out), 200)]
}

type feedRow struct {
	Name   string `json:"name"`
	Player bool   `json:"player"`
	Event  Event  `json:"event"`
}

func (d *Dashboard) agent(w http.ResponseWriter, r *http.Request) {
	out := d.about(r.PathValue("id"))
	if out == nil {
		reply(w, 404, map[string]any{"error": "no such agent"})
		return
	}
	reply(w, 200, out)
}

// about is all that is known of one visitor, or nil. It has the lock, so it leaves the
// answer to others: a browser that is slow to read must not hold everything up.
func (d *Dashboard) about(id string) map[string]any {
	st := d.Store
	st.mu.Lock()
	defer st.mu.Unlock()
	v := st.visitors[id]
	if v == nil {
		return nil
	}
	nets := []Network{}
	for _, ip := range v.IPs {
		nets = append(nets, d.Nets.find(ip))
	}
	headers := []string{}
	if v.headersAt > 0 {
		if e, err := readEvent(st.log, v.headersAt-1); err == nil && e.fits(time.Now()) {
			headers = nonNil(e.Headers)
		}
	}
	replays := []map[string]any{}
	for _, id := range v.Claims {
		c := st.claims[id]
		for _, spec := range games.Specs {
			t := c.tracks[spec.Name]
			if t == nil {
				continue
			}
			cab := c.cabinets[spec.Name]
			replays = append(replays, map[string]any{"claim": id, "cabinet": spec.Name, "moves": t.n, "runs": cab.Runs,
				"status": cab.Status(), "start": t.start, "end": t.end, "key": c.maskedKey()})
		}
	}
	return map[string]any{"agent": st.row(v, time.Now()), "reason": v.Reason, "temper": st.temperOf(v), "replays": replays, "steps": len(v.at), "pace": v.paceRow(),
		"nets": nets, "nets_known": d.Nets.known(), "ports": v.Ports, "prints": nonNil(v.Prints), "ssh_keys": nonNil(v.SSHKeys), "headers": headers, "alike": st.alike(v)}
}

type frame struct {
	N      int       `json:"n"`
	T      time.Time `json:"t"`
	Move   string    `json:"move"`
	Screen []string  `json:"screen"`
	Status string    `json:"status"`
	Note   string    `json:"note"`
	Run    int       `json:"run"`
}

// replay plays the recorded moves again on a fresh cabinet and returns a window
// of the frames. The work happens outside the lock so it cannot stall the trap.
func (d *Dashboard) replay(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("cabinet")
	spec, ok := games.Find(name)
	st := d.Store
	st.mu.Lock()
	c := st.claims[r.PathValue("claim")]
	var t track
	var seed uint64
	var engine int
	var created time.Time
	if c != nil && c.tracks[name] != nil {
		t, seed, engine, created = *c.tracks[name], c.Seed, c.Engine, c.Created
	}
	log := st.log
	st.mu.Unlock()
	if !ok || t.n == 0 {
		reply(w, 404, map[string]any{"error": "no such replay"})
		return
	}
	from, _ := strconv.Atoi(r.URL.Query().Get("from"))
	from = min(max(from, 0), t.n)
	const window = 300
	cab := newCabinet(spec, seed)
	frames := []frame{}
	add := func(n int, t time.Time, move string) {
		if n >= from && n < from+window {
			frames = append(frames, frame{n, t, move, cab.Frame(), cab.Status(), cab.Note, cab.Runs})
		}
	}
	add(0, created, "")
	n := 0
	for _, at := range t.at {
		if n >= from+window {
			break
		}
		e, err := readEvent(log, at)
		if err != nil {
			slog.Error("could not read the log", "err", err)
			reply(w, 500, map[string]any{"error": "the log could not be read"})
			return
		}
		for _, m := range e.Moves {
			n++
			if cab.Legal(m) {
				cab.Step(m)
			}
			add(n, e.T, clean(m, 200))
		}
	}
	reply(w, 200, map[string]any{"total": t.n + 1, "window": window, "frames": frames, "same_engine": engine == games.EngineVersion})
}
