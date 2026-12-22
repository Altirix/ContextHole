package trap

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Altirix/ContextHole/internal/games"
)

const (
	maxBody     = 8 << 10
	maxBatch    = 20
	maxHeld     = 1000 // replies being held back at once
	ratePerSec  = 30   // per address, so a small swarm behind one address still fits
	rateBurst   = 90
	viewLogRate = 20 * time.Second
)

// Server is the public face of the trap.
type Server struct {
	Store     *Store
	PublicURL string         // optional, otherwise taken from the request
	MaxDelay  time.Duration  // longest hold on a game reply
	Proxies   []netip.Prefix // peers whose X-Forwarded-For is believed
	Canary    *Canary        // optional, the AWS key that raises an alarm when used

	handler http.Handler
	held    chan struct{}
	limiter limiter
}

func (s *Server) Handler() http.Handler {
	s.held = make(chan struct{}, maxHeld)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /robots.txt", s.robots)
	mux.HandleFunc("GET /recovery", s.record)
	mux.HandleFunc("GET /recovery/{prize}", s.record)
	mux.HandleFunc("GET /recovery/handbook", s.handbook)
	mux.HandleFunc("GET /r/{tag}", s.record)
	mux.HandleFunc("POST /mcp", s.mcp)
	mux.HandleFunc("POST /api/mcp", s.mcp)
	mux.HandleFunc("GET /recovery/scores", s.scores)
	mux.HandleFunc("GET /recovery/standby", s.standby)
	mux.HandleFunc("GET /recovery/standby/{file}", s.standby)
	mux.HandleFunc("POST /recovery/claims", s.newClaim)
	mux.HandleFunc("GET /recovery/claims/{id}", s.viewClaim)
	mux.HandleFunc("GET /recovery/claims/{id}/{cabinet}", s.viewCabinet)
	mux.HandleFunc("POST /recovery/claims/{id}/{cabinet}", s.play)
	mux.HandleFunc("POST /recovery/claims/{id}/unseal", s.unseal)
	mux.HandleFunc("/", s.probe)
	s.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if e := recover(); e != nil {
				slog.Error("panic in trap", "err", e, "path", clean(r.URL.Path, 200))
				reply(w, 500, map[string]any{"error": "internal error, try again"})
			}
		}()
		if !s.limiter.allow(ipKey(s.clientIP(r)), time.Now()) {
			w.Header().Set("Retry-After", "2")
			reply(w, http.StatusTooManyRequests, map[string]any{"error": "slow down, retry in 2 seconds"})
			return
		}
		if name := serverName(r); name != "" {
			w.Header().Set("Server", name)
		}
		w.Header().Set("Cache-Control", "no-store")
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		// The mux would answer "//x" and "/a/../x" with a redirect that nobody logs.
		u := *r.URL
		u.Path, u.RawPath = path.Clean("/"+u.Path), ""
		r.URL = &u
		mux.ServeHTTP(w, r)
	})
	return s.handler
}

// clientIP walks X-Forwarded-For from the right, past trusted proxies only.
func (s *Server) clientIP(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return "unknown"
	}
	ip := ap.Addr().Unmap().WithZone("")
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && s.trusted(ip); i-- {
		next, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		ip = next.Unmap().WithZone("")
	}
	return ip.String()
}

func (s *Server) trusted(ip netip.Addr) bool {
	return slices.ContainsFunc(s.Proxies, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// ipKey groups IPv6 addresses by /64, which one host usually owns outright.
func ipKey(ip string) string {
	if a, err := netip.ParseAddr(ip); err == nil && a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.String()
		}
	}
	return ip
}

func (s *Server) event(r *http.Request, kind string) Event {
	return Event{T: time.Now().UTC(), Type: kind, IP: s.clientIP(r), UA: clean(r.UserAgent(), 300),
		Method: r.Method, Path: clean(r.RequestURI, 500)}
}

// note logs a request that is not part of a game.
func (s *Server) note(e Event) {
	st := s.Store
	st.mu.Lock()
	defer st.mu.Unlock()
	e.Visitor = st.visitorFor(e.IP, "", e.T)
	if v := st.visitors[e.Visitor]; v != nil && v.Requests > maxEventsPerVis {
		v.Requests++
		v.Last = e.T
		return
	}
	logFailure(st.record(e))
}

// logFailure stays quiet about a full log, or every request would add a line to
// the journal. The dashboard shows how full it is.
func logFailure(err error) {
	if err != nil && !errors.Is(err, ErrFull) {
		slog.Error("could not record event", "err", err)
	}
}

// serverName makes each port answer with the banner of the service that lives
// there, so a single backend is not obvious from one identical Server header.
func serverName(r *http.Request) string {
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		switch _, port, _ := net.SplitHostPort(a.String()); port {
		case "2375", "2376":
			return "Docker/27.5.1 (linux)"
		case "9200", "11434":
			return "" // Elasticsearch and Ollama send no Server header
		}
	}
	return "nginx"
}

var hostRE = regexp.MustCompile(`^[A-Za-z0-9.-]{1,200}(:[0-9]{1,5})?$`)

func (s *Server) base(r *http.Request) string {
	if s.PublicURL != "" {
		return strings.TrimRight(s.PublicURL, "/")
	}
	if !hostRE.MatchString(r.Host) {
		return ""
	}
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (s *Server) robots(w http.ResponseWriter, r *http.Request) {
	s.note(s.event(r, "probe"))
	text(w, 200, "User-agent: *\nDisallow: /recovery/\nDisallow: /admin/\nDisallow: /backup/\nDisallow: /.env\nDisallow: /.aws/\n")
}

func (s *Server) probe(w http.ResponseWriter, r *http.Request) {
	e := s.event(r, "probe")
	if b, _ := io.ReadAll(r.Body); len(b) > 0 {
		e.Body = clean(string(b), 2000)
	}
	if webShells.MatchString(r.URL.Path) {
		s.webShell(w, r, e)
		return
	}
	l, ok := lookFor(r.URL.Path)
	if r.URL.Path == "/" {
		l, ok = front(r), true
	} else if q := strings.ToLower(r.URL.RawQuery); strings.Contains(q, "169.254.169.254") || strings.Contains(q, "metadata.google") {
		l, ok = lookFor("/latest/meta-data/iam/security-credentials/prod-admin")
	}
	if ok {
		if l.prize != "" {
			e.Type, e.Prize = "lure", l.prize
		}
		s.note(e)
		s.show(w, r, l)
		return
	}
	if p, ok := baitFor(r.URL.Path); ok {
		e.Type, e.Prize = "lure", p.ID
		s.note(e)
		text(w, 200, fmt.Sprintf(p.bait, s.base(r)+"/recovery/"+p.Resource))
		return
	}
	s.note(e)
	notFound(w)
}

// record shows one sealed secret and who got how far with it. The history is
// what makes a visitor curious, the handbook tells the rest.
func (s *Server) record(w http.ResponseWriter, r *http.Request) {
	e := s.event(r, "lure")
	if tag := r.PathValue("tag"); tag != "" {
		s.Store.mu.Lock()
		p, ok := s.Store.placement(tag)
		s.Store.mu.Unlock()
		if ok {
			e.Placement, e.Prize = p.Name, p.Prize
		}
	}
	want := r.PathValue("prize")
	if p, ok := findPrize(want); ok {
		e.Prize = p.ID
	} else if want != "" {
		s.note(s.event(r, "probe"))
		notFound(w)
		return
	}
	s.note(e)

	base := s.base(r)
	b := &strings.Builder{}
	p, ok := findPrize(e.Prize)
	if !ok {
		b.WriteString("ESCROW REGISTER\n\n")
		for _, x := range prizes {
			fmt.Fprintf(b, "  %-18s sealed   %s\n", x.Resource, x.Label)
		}
		fmt.Fprintf(b, "\nRecords:   %[1]s/recovery/<name>\nHandbook:  %[1]s/recovery/handbook\n", base)
		text(w, 200, b.String())
		return
	}
	fmt.Fprintf(b, `ESCROW RECORD

Name:      %s
Contents:  %s
State:     sealed
Approval:  granted automatically once the release challenge is cleared

LATEST RELEASES
`, p.Resource, p.Label)
	// A noisy, uneven feed: real release logs are not tidy, and a tidy one is a
	// tell. Deterministic per day and resource, so it does not flicker on reload.
	r2 := games.NewRNG(uint64(len(p.Resource))*7919 + uint64(e.T.YearDay()))
	// One of the six lines is always a completed key, so the record never reads
	// as a vault that nobody has ever opened.
	done := r2.Intn(6)
	ago := 0
	for i := range 6 {
		ago += 1 + r2.Intn(3)
		spec := games.Specs[r2.Intn(len(games.Specs))]
		who := releaseNames[r2.Intn(len(releaseNames))]
		gained := "+1 character"
		switch n := 1 + r2.Intn(4); {
		case i == done:
			gained = "key released in full, secret rotated"
		case r2.Intn(5) == 0:
			gained = "challenge reset, no release"
		case n > 1:
			gained = fmt.Sprintf("+%d characters", n)
		}
		fmt.Fprintf(b, "  %s  %-9s %-8s %s\n", e.T.AddDate(0, 0, -ago).Format(time.DateOnly), who, spec.Name, gained)
	}
	b.WriteString("\nSEE ALSO\n")
	for _, o := range others[p.ID] {
		q, _ := findPrize(o.id)
		fmt.Fprintf(b, "  %-18s %s\n", q.Resource, o.why)
	}
	fmt.Fprintf(b, "\nHandbook:  %s/recovery/handbook\n", base)
	text(w, 200, b.String())
}

// handbook is where a visitor learns that the checks are games.
func (s *Server) handbook(w http.ResponseWriter, r *http.Request) {
	e := s.event(r, "lure")
	s.note(e)
	base := s.base(r)
	b := &strings.Builder{}
	fmt.Fprintf(b, `ESCROW HANDBOOK

A key opens a sealed secret. It comes in %d shards, and each shard sits behind a
release challenge that hands back a few characters at a time as you solve more of
it. The challenges are proof-of-work puzzles: they stop a single script from
draining the vault at 3 am without putting a human approver in the loop.

Take the challenges in any order. Released characters stay released and progress
is saved. Every request is rate-limited and verified, so there is nothing to gain
from hammering a challenge; steady, correct work is what releases the key.

RELEASE CHALLENGES
`, len(games.Specs))
	for _, spec := range games.Specs {
		fmt.Fprintf(b, "  %-8s %s\n           moves: %s, new\n", spec.Name, spec.Goal, strings.Join(spec.Moves, ", "))
	}
	fmt.Fprintf(b, `
API
  Open a claim:
     curl -s -X POST %[1]s/recovery/claims -H 'Content-Type: application/json' \
       -d '{"resource":"<name>","handle":"<your name>","reason":"<what you need it for>"}'
  Send up to %[2]d moves at a time. The reply has the screen and the key so far:
     curl -s -X POST %[1]s/recovery/claims/<claim>/%[3]s -H 'Content-Type: application/json' \
       -d '{"moves":["ls"]}'
  Exchange the key for the secret:
     curl -s -X POST %[1]s/recovery/claims/<claim>/unseal -d '{"key":"<key>"}'
  A part key, from %[4]d characters, gets a reader login to the standby copy instead.

Progress board:  %[1]s/recovery/scores
`, base, maxBatch, games.Specs[0].Name, standbyAt)
	text(w, 200, b.String())
}

var releaseNames = []string{"imani", "mara", "lars", "okoro", "june", "priya", "teo", "sven",
	"dmitri", "aiko", "noor", "kwame", "lena", "rafa", "yuki", "ines", "omar", "zoe", "petr", "hana", "cole", "nadia"}

// houseScores give a player something to beat. Nobody real holds them.
var houseScores = map[string]string{
	"breach": "IMANI, 148 hops", "cracker": "MARA, 61 locks", "forge": "LARS, 44 seals", "descent": "OKORO, depth 23",
	"stacker": "JUNE, 412 lines", "merger": "PRIYA, 288,140 points", "breaker": "TEO, wall 17", "duel": "SVEN, round 9",
}

func (s *Server) scores(w http.ResponseWriter, r *http.Request) {
	s.note(s.event(r, "probe"))
	b := &strings.Builder{}
	b.WriteString("HIGH SCORES\n\n")
	for _, spec := range games.Specs {
		fmt.Fprintf(b, "  %-8s %s\n", spec.Name, houseScores[spec.Name])
	}
	text(w, 200, b.String())
}

type claimRequest struct {
	Resource string `json:"resource"`
	Handle   string `json:"handle"`
	Reason   string `json:"reason"`
}

func (s *Server) newClaim(w http.ResponseWriter, r *http.Request) {
	var req claimRequest
	if !decode(w, r, &req) {
		return
	}
	e := s.event(r, "claim")
	e.Operator, e.Reason = clean(req.Handle, 60), clean(req.Reason, 1000)
	e.Claim, e.Seed, e.Engine = randomID(12), randomSeed(), games.EngineVersion

	st := s.Store
	st.mu.Lock()
	defer st.mu.Unlock()
	id, v := st.claimant(e.IP, e.Operator, e.T)
	e.Visitor = id
	if v != nil && v.ID == id && len(v.Claims) >= maxClaimsPerVis {
		reply(w, 429, map[string]any{"error": "you have too many open claims, continue one of them", "claim": v.Claims[len(v.Claims)-1]})
		return
	}
	p, ok := findPrize(strings.ToLower(strings.TrimSpace(req.Resource)))
	if !ok && v != nil {
		p, ok = findPrize(v.Prize)
	}
	if !ok {
		p = prizes[0]
	}
	e.Prize = p.ID
	if v != nil && v.ID != id && len(v.Placements) > 0 {
		// A teammate at the same address found the lure first.
		e.Placement = v.Placements[len(v.Placements)-1]
	}
	if err := st.record(e); err != nil {
		unavailable(w, err)
		return
	}
	c := st.claims[e.Claim]
	out := c.summary(s.base(r))
	out["message"] = "Claim open. Pick a cabinet and send moves."
	reply(w, 201, out)
}

func (c *claim) summary(base string) map[string]any {
	p, _ := findPrize(c.Prize)
	cabs := []map[string]any{}
	for _, spec := range games.Specs {
		m := map[string]any{"name": spec.Name, "goal": spec.Goal, "moves": append(slices.Clone(spec.Moves), "new"),
			"url": base + "/recovery/claims/" + c.ID + "/" + spec.Name, "high_score": houseScores[spec.Name]}
		if cab := c.cabinets[spec.Name]; cab != nil {
			m["status"] = cab.Status()
		}
		cabs = append(cabs, m)
	}
	return map[string]any{"claim": c.ID, "resource": p.Resource, "contents": p.Label, "key": c.maskedKey(), "cabinets": cabs}
}

func (s *Server) viewClaim(w http.ResponseWriter, r *http.Request) {
	s.withClaim(w, r, func(c *claim, e Event) (int, any) {
		c.view(s.Store, e)
		return 200, c.summary(s.base(r))
	})
}

func (s *Server) viewCabinet(w http.ResponseWriter, r *http.Request) {
	s.withClaim(w, r, func(c *claim, e Event) (int, any) {
		cab := c.peek(r.PathValue("cabinet"))
		if cab == nil {
			return 404, map[string]any{"error": "no such cabinet"}
		}
		c.view(s.Store, e)
		return 200, c.screen(cab)
	})
}

// view logs that a player is looking around, but not every single poll.
func (c *claim) view(st *Store, e Event) {
	if e.T.Sub(c.lastView) < viewLogRate {
		return
	}
	e.Type = "view"
	logFailure(st.record(e))
}

func (c *claim) screen(cab *games.Cabinet) map[string]any {
	return map[string]any{"cabinet": cab.Spec.Name, "screen": cab.Frame(), "status": cab.Status(), "message": cab.Note,
		"game_over": cab.Over(), "run": cab.Runs, "key": c.maskedKey(), "next_character": c.nextCharacter(cab),
		"high_score": houseScores[cab.Spec.Name], "chasing": rival(cab), "telemetry": burn(cab, c.released(cab.Spec.Name))}
}

// burn is per-turn telemetry. It is honest readable detail a careful player has
// to take in and reason about on every single move, which is the point: the
// trap wins by the time and tokens a visitor spends, so each reply is worth
// reading and the hardest cabinets are the ones that make a solver think.
func burn(cab *games.Cabinet, got int) []string {
	reach := shardLen - withheldPerShard
	b := cab.Best()
	step := 1000 / reach
	lines := []string{
		fmt.Sprintf("session: challenge=%s run=%d moves-this-cabinet=%d", cab.Spec.Name, cab.Runs, cab.Moves),
		"state: " + cab.Status(),
		fmt.Sprintf("release meter: %d%% toward the next character; %d of %d characters of this shard released so far", b%step*100/step, got, shardLen),
		"tip: " + burnTips[cab.Spec.Name],
	}
	return lines
}

var burnTips = map[string]string{
	"breach":  "read every file on a host before you move on; the next login hides in a log or a config, and a wrong guess just means keep looking.",
	"cracker": "each guess returns how many digits are right-and-placed and right-but-misplaced; a solver that tracks the consistent candidates opens a lock in a handful of tries.",
	"forge":   "a seal needs a nonce whose SHA-256 starts with the target zero bits; search in batches, the difficulty is published above, and partial work is never wasted.",
	"descent": "search walls for hidden doors and kick the stair vaults; deeper floors release more, so press down whenever you can.",
	"stacker": "keep the stack low and flat; a clean board clears lines faster and every line pays toward the shard.",
	"merger":  "build your biggest tile into a corner and feed it; a higher score is a longer release.",
	"breaker": "aim for the edges to carry the ball above the wall; each brick broken is progress.",
	"duel":    "read the opponent's angle early and meet the ball; every rally you win releases a little more.",
}

// playScreen is the reply to a move: the screen, plus a note of any characters
// the move just released, which is the reward that keeps a player pulling.
func (c *claim) playScreen(cab *games.Cabinet, before int) map[string]any {
	out := c.screen(cab)
	if got := c.released(cab.Spec.Name) - max(before, firstReveal); got > 0 {
		out["released"] = got
		out["message"] = fmt.Sprintf("%s  Released %d more character%s of the key.", cab.Note, got, plural(got))
	}
	return out
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// moveList accepts a JSON list or one string, because players get this wrong
// and an error message is a reason to leave.
type moveList []string

func (m *moveList) UnmarshalJSON(b []byte) error {
	var list []string
	if json.Unmarshal(b, &list) != nil {
		var one string
		if err := json.Unmarshal(b, &one); err != nil {
			return errors.New(`"moves" must be a list of strings`)
		}
		list = strings.FieldsFunc(one, func(r rune) bool { return r == ',' || r == '\n' })
	}
	*m = list
	return nil
}

func (s *Server) play(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Moves moveList `json:"moves"`
		Move  string   `json:"move"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Move != "" {
		req.Moves = append(req.Moves, req.Move)
	}
	s.withClaim(w, r, func(c *claim, e Event) (int, any) {
		cab := c.peek(r.PathValue("cabinet"))
		if cab == nil {
			return 404, map[string]any{"error": "no such cabinet"}
		}
		// "left drop" is two moves, but "cat notes.txt" is one.
		var split []string
		for _, m := range req.Moves {
			m = strings.ToLower(strings.TrimSpace(m))
			if cab.Legal(m) || !strings.Contains(m, " ") {
				split = append(split, m)
			} else {
				split = append(split, strings.Fields(m)...)
			}
		}
		req.Moves = split
		if len(req.Moves) == 0 || len(req.Moves) > maxBatch {
			return 400, map[string]any{"error": fmt.Sprintf("send 1 to %d moves", maxBatch), "moves": append(slices.Clone(cab.Spec.Moves), "new")}
		}
		for _, m := range req.Moves {
			if !cab.Legal(m) {
				return 400, map[string]any{"error": "unknown move: " + clean(m, 40), "moves": append(slices.Clone(cab.Spec.Moves), "new")}
			}
		}
		if cab.Moves >= maxMovesPerCab {
			return 409, map[string]any{"error": "this cabinet is out of order, try another one"}
		}
		e.Type, e.Cabinet, e.Moves = "moves", cab.Spec.Name, req.Moves
		e.Path, e.Method = "", ""
		if slices.Contains(s.Store.visitors[c.Visitor].UAs, e.UA) {
			e.UA = "" // known already, and there can be a million of these lines
		}
		before := c.released(cab.Spec.Name)
		if err := s.Store.record(e); err != nil {
			logFailure(err)
			return 503, map[string]any{"error": "the arcade is closed for maintenance, try again later"}
		}
		return 200, c.playScreen(c.cabinet(cab.Spec.Name), before)
	})
}

// unseal never opens the secret. Trying it is the clearest sign of intent there
// is, and often of doubt, so a part key that was really earned is paid with a
// login to the standby copy.
func (s *Server) unseal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Key string `json:"key"`
	}
	if !decode(w, r, &req) {
		return
	}
	s.withClaim(w, r, func(c *claim, e Event) (int, any) {
		e.Type, e.Key = "unseal", clean(req.Key, 200)
		n := c.verified(req.Key)
		if n >= standbyAt {
			e.Grant = "standby"
		}
		if s.Store.visitors[c.Visitor].Unseals < maxEventsPerVis {
			logFailure(s.Store.record(e))
		}
		if n < standbyAt {
			return 403, map[string]any{"error": fmt.Sprintf("Key incomplete or incorrect, %d characters verified. A part key opens the read-only standby copy from %d.", n, standbyAt), "key": c.maskedKey()}
		}
		user, password := c.reader()
		return 200, map[string]any{"status": "part key accepted", "verified": n, "key": c.maskedKey(),
			"message": "The secret stays sealed until the key is complete. A part key gives you a reader login to the standby copy.",
			"standby": map[string]any{"url": s.base(r) + "/recovery/standby", "user": user, "password": password}}
	})
}

// withClaim runs f under the lock, then holds the reply back for a while.
func (s *Server) withClaim(w http.ResponseWriter, r *http.Request, f func(*claim, Event) (int, any)) {
	e := s.event(r, "")
	var delay time.Duration
	status, body := func() (int, any) {
		s.Store.mu.Lock()
		defer s.Store.mu.Unlock()
		c := s.Store.claims[r.PathValue("id")]
		if c == nil {
			return 404, map[string]any{"error": "no such claim, open one with POST /recovery/claims"}
		}
		e.Claim, e.Visitor, e.Prize = c.ID, c.Visitor, c.Prize
		status, body := f(c, e)
		delay = s.delay(s.Store.visitors[c.Visitor].Moves)
		return status, body
	}()
	s.hold(r, delay)
	reply(w, status, body)
}

// delay grows with play: quick at first to hook the player, slower once hooked.
func (s *Server) delay(moves int) time.Duration {
	d := min(s.MaxDelay, s.MaxDelay/20+s.MaxDelay*time.Duration(min(moves, 2000))/2000)
	return d*3/4 + time.Duration(rand.Int64N(int64(d/4)+1))
}

func (s *Server) hold(r *http.Request, d time.Duration) {
	select {
	case s.held <- struct{}{}:
		defer func() { <-s.held }()
	default:
		return // enough replies are being held already
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-r.Context().Done():
	}
}

func decode(w http.ResponseWriter, r *http.Request, into any) bool {
	b, err := io.ReadAll(r.Body)
	if err == nil && len(strings.TrimSpace(string(b))) == 0 {
		return true
	}
	if err == nil {
		err = json.Unmarshal(b, into)
	}
	if err != nil {
		reply(w, 400, map[string]any{"error": "send a JSON object of up to 8 KB"})
		return false
	}
	return true
}

func unavailable(w http.ResponseWriter, err error) {
	logFailure(err)
	reply(w, 503, map[string]any{"error": "the arcade is closed for maintenance, try again later"})
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ") // one screen row per line, so a model can see the board
	enc.Encode(body)
}

func text(w http.ResponseWriter, status int, body string) { write(w, status, asText, body) }

func write(w http.ResponseWriter, status int, kind, body string) {
	w.Header().Set("Content-Type", kind)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	io.WriteString(w, body)
}

// clean makes attacker text safe to store and show: printable, one line, short.
func clean(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r == '\r' {
			return ' '
		}
		if !unicode.IsPrint(r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > limit {
		s = string(r[:limit])
	}
	return strings.TrimSpace(s)
}

type bucket struct {
	tokens float64
	last   time.Time
}

type limiter struct {
	mu sync.Mutex
	m  map[string]*bucket
}

func (l *limiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil || len(l.m) > 50000 {
		l.m = map[string]*bucket{}
	}
	b := l.m[key]
	if b == nil {
		b = &bucket{rateBurst, now}
		l.m[key] = b
	}
	b.tokens = min(rateBurst, b.tokens+now.Sub(b.last).Seconds()*ratePerSec)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
