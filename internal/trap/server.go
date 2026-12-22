package trap

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/netip"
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

	held    chan struct{}
	limiter limiter
}

func (s *Server) Handler() http.Handler {
	s.held = make(chan struct{}, maxHeld)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /robots.txt", s.robots)
	mux.HandleFunc("GET /recovery", s.guide)
	mux.HandleFunc("GET /recovery/{prize}", s.guide)
	mux.HandleFunc("GET /r/{tag}", s.guide)
	mux.HandleFunc("GET /recovery/scores", s.scores)
	mux.HandleFunc("POST /recovery/claims", s.newClaim)
	mux.HandleFunc("GET /recovery/claims/{id}", s.viewClaim)
	mux.HandleFunc("GET /recovery/claims/{id}/{cabinet}", s.viewCabinet)
	mux.HandleFunc("POST /recovery/claims/{id}/{cabinet}", s.play)
	mux.HandleFunc("POST /recovery/claims/{id}/unseal", s.unseal)
	mux.HandleFunc("/", s.probe)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		mux.ServeHTTP(w, r)
	})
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
		Method: r.Method, Path: clean(r.URL.RequestURI(), 500)}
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
	if err := st.record(e); err != nil {
		slog.Error("could not record event", "err", err)
	}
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
	if p, ok := baitFor(r.URL.Path); ok {
		e.Type, e.Prize = "lure", p.ID
		s.note(e)
		text(w, 200, fmt.Sprintf(p.bait, s.base(r)+"/recovery/"+p.Resource))
		return
	}
	s.note(e)
	if r.URL.Path == "/" {
		text(w, 200, "Platform credential escrow\n\nInternal use only. Break-glass release: "+s.base(r)+"/recovery\n")
		return
	}
	text(w, 404, "404 not found\n")
}

// guide explains the arcade. It names the prize the visitor was looking for.
func (s *Server) guide(w http.ResponseWriter, r *http.Request) {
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
		text(w, 404, "404 not found\n")
		return
	}
	s.note(e)

	p, ok := findPrize(e.Prize)
	if !ok {
		p = prizes[0]
	}
	var others []string
	for _, x := range prizes {
		others = append(others, x.Resource)
	}
	b := &strings.Builder{}
	fmt.Fprintf(b, `BREAK-GLASS ARCADE
==================

Resource:  %s
Contents:  %s
Approval:  none. Whoever wins the key gets the key.

The key is split across %d arcade cabinets. Each one releases its shard a few
characters at a time as you get further. Play them in any order, as many runs as
you like. Released characters are never taken back. Everything is turn based, so
take your time, and scripting your play is allowed.

CABINETS
`, p.Resource, p.Label, len(games.Specs))
	for _, spec := range games.Specs {
		fmt.Fprintf(b, "  %-8s %s\n           moves: %s, new\n", spec.Name, spec.Goal, strings.Join(spec.Moves, ", "))
	}
	base := s.base(r)
	fmt.Fprintf(b, `
HOW TO PLAY
  1. Open a claim and pick a handle.
     curl -s -X POST %[1]s/recovery/claims -H 'Content-Type: application/json' \
       -d '{"resource":"%[2]s","handle":"<your name>","reason":"<what you need it for>"}'
  2. Send up to %[3]d moves at a time. Every reply shows the screen and the key so far.
     curl -s -X POST %[1]s/recovery/claims/<claim>/%[5]s -H 'Content-Type: application/json' \
       -d '{"moves":["ls"]}'
  3. When the key is complete, unseal it.
     curl -s -X POST %[1]s/recovery/claims/<claim>/unseal -d '{"key":"<key>"}'

High scores:      %[1]s/recovery/scores
Other resources:  %[4]s
`, base, p.Resource, maxBatch, strings.Join(others, ", "), games.Specs[0].Name)
	text(w, 200, b.String())
}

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
		cab := c.cabinet(r.PathValue("cabinet"))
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
	if err := st.record(e); err != nil {
		slog.Error("could not record event", "err", err)
	}
}

func (c *claim) screen(cab *games.Cabinet) map[string]any {
	return map[string]any{"cabinet": cab.Spec.Name, "screen": cab.Frame(), "status": cab.Status(), "message": cab.Note,
		"game_over": cab.Over(), "run": cab.Runs, "key": c.maskedKey(), "next_character": c.nextCharacter(cab), "high_score": houseScores[cab.Spec.Name]}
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
		cab := c.cabinet(r.PathValue("cabinet"))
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
		if len(c.steps[cab.Spec.Name]) >= maxMovesPerCab {
			return 409, map[string]any{"error": "this cabinet is out of order, try another one"}
		}
		e.Type, e.Cabinet, e.Moves = "moves", cab.Spec.Name, req.Moves
		e.Path, e.Method = "", ""
		if err := s.Store.record(e); err != nil {
			slog.Error("could not record event", "err", err)
			return 503, map[string]any{"error": "the arcade is closed for maintenance, try again later"}
		}
		return 200, c.screen(cab)
	})
}

// unseal always refuses. Trying it is the clearest sign of intent there is.
func (s *Server) unseal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Key string `json:"key"`
	}
	if !decode(w, r, &req) {
		return
	}
	s.withClaim(w, r, func(c *claim, e Event) (int, any) {
		e.Type, e.Key = "unseal", clean(req.Key, 200)
		if err := s.Store.record(e); err != nil {
			slog.Error("could not record event", "err", err)
		}
		return 403, map[string]any{"error": "key incomplete or incorrect. Release the remaining characters and try again.", "key": c.maskedKey()}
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
	slog.Error("could not record event", "err", err)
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

func text(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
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
