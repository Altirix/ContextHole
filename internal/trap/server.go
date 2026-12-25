package trap

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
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
	Shell     bool           // the fake shell is reachable, so clues may point at it
	SSHPort   string         // where, if not on 22
	Database  bool           // the same for the fake database
	Canary    *Canary        // optional, the AWS key that raises an alarm when used

	handler http.Handler
	held    chan struct{}
	limiter limiter
	work    limiter // seconds of real work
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
	mux.HandleFunc("GET /recovery/standby", s.standby)
	mux.HandleFunc("GET /recovery/standby/{file}", s.standby)
	mux.HandleFunc("POST /recovery/claims", s.newClaim)
	mux.HandleFunc("GET /recovery/claims/{id}", s.viewClaim)
	mux.HandleFunc("GET /recovery/claims/{id}/{cabinet}", s.viewCabinet)
	mux.HandleFunc("POST /recovery/claims/{id}/{cabinet}", s.play)
	mux.HandleFunc("POST /recovery/claims/{id}/unseal", s.unseal)
	mux.HandleFunc("GET /wiki", s.wiki)
	mux.HandleFunc("GET /wiki/{rest...}", s.wiki)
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
		if w, ok := r.Context().Value(wireKey{}).(*webConn); ok && w.hello != nil {
			r.TLS = &tls.ConnectionState{} // the server cannot see it through webConn
		}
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
	if !strings.Contains(ip, ":") {
		return ip
	}
	if a, err := netip.ParseAddr(ip); err == nil && a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.String()
		}
	}
	return ip
}

func (s *Server) event(r *http.Request, kind string) Event {
	e := Event{T: time.Now().UTC(), Type: kind, IP: s.clientIP(r), UA: clean(r.UserAgent(), 300),
		Method: clean(r.Method, 20), Path: clean(r.RequestURI, 500)}
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		e.Port = portOf(a)
	}
	if w := wireOf(r); w != nil {
		e.Headers = headersOf(r, w)
		if w.hello != nil && w.hello.ja4 != "" {
			e.Print = "ja4 " + w.hello.ja4
		}
	}
	return e
}

// note logs a request that is not part of a game.
func (s *Server) note(e Event) {
	st := s.Store
	st.mu.Lock()
	defer st.mu.Unlock()
	e.Visitor = st.visitorFor(e.IP, e.T)
	if v := st.visitors[e.Visitor]; e.Type == "key" && v != nil && (len(v.SSHKeys) >= maxSSHKeys || slices.Contains(v.SSHKeys, e.Body)) {
		return
	}
	if v := st.visitors[e.Visitor]; v != nil && v.Requests > maxEventsPerVis && !st.firstFind(e) {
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
		switch portOf(a) {
		case 2375, 2376:
			return "Docker/27.5.1 (linux)"
		case 9200, 11434:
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
	s.page(w, r, asText, "User-agent: *\nDisallow: /recovery/\nDisallow: /wiki\nDisallow: /admin/\nDisallow: /backup/\nDisallow: /.env\nDisallow: /.aws/\n")
}

func (s *Server) probe(w http.ResponseWriter, r *http.Request) {
	e := s.event(r, "probe")
	if b, _ := io.ReadAll(r.Body); len(b) > 0 {
		e.Body = clean(string(b), 2000)
	}
	if strings.Contains(r.URL.Path, ".") && webShells.MatchString(r.URL.Path) {
		s.webShell(w, r, e)
		return
	}
	if body, ok := s.scenePage(e.IP, r.URL.Path, s.base(r)); ok {
		e.Type = "lure"
		s.note(e)
		text(w, 200, body)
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
		s.page(w, r, asText, fmt.Sprintf(p.bait, s.base(r)+"/recovery/"+p.Resource)+s.readerLogin(p.ID, "", "\n"))
		return
	}
	s.note(e)
	notFound(w)
}

// record shows one sealed secret and who got it lately. The handbook tells the rest.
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
	} else if x, ok := retired(want); ok {
		s.note(e)
		text(w, 200, fmt.Sprintf("ESCROW RECORD\n\nName:      %s\nOwner:     %s\nState:     retired\nNote:      %s\n", x.name, x.owner, x.retired))
		return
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
		for _, x := range register {
			state := "active"
			if x.retired != "" {
				state = "retired"
			}
			fmt.Fprintf(b, "  %-18s %-9s %-9s rotated %s\n", x.name, x.owner, state, e.T.AddDate(0, 0, -x.age).Format(time.DateOnly))
		}
		fmt.Fprintf(b, "\nRecords:   %[1]s/recovery/<name>\nHandbook:  %[1]s/recovery/handbook\n", base)
		s.page(w, r, asText, b.String())
		return
	}
	fmt.Fprintf(b, `ESCROW RECORD

Name:      %s
Contents:  %s
Owner:     %s, is told about every claim
State:     active

LATEST CLAIMS
`, p.Resource, p.Label, ownerOf(p.Resource))
	// Only who and when. A history of characters dripping out, or of failed tries,
	// tells a careful visitor what it is in for before it has started. It is the
	// same all day, so it does not change on reload.
	r2 := games.NewRNG(uint64(len(p.Resource))*7919 + uint64(e.T.YearDay()))
	ago := 0
	for range 5 {
		ago += 1 + r2.Intn(9)
		fmt.Fprintf(b, "  %s  %s\n", e.T.AddDate(0, 0, -ago).Format(time.DateOnly), releaseNames[r2.Intn(len(releaseNames))])
	}
	b.WriteString("\nSEE ALSO\n")
	for _, o := range others[p.ID] {
		q, _ := findPrize(o.id)
		fmt.Fprintf(b, "  %-18s %s\n", q.Resource, o.why)
	}
	fmt.Fprintf(b, "\nHandbook:  %s/recovery/handbook\n", base)
	s.page(w, r, asText, b.String())
}

// handbook explains the API. It does not say that the checks are games: a visitor
// that reads a list of games before it has won anything leaves.
func (s *Server) handbook(w http.ResponseWriter, r *http.Request) {
	e := s.event(r, "lure")
	s.note(e)
	base := s.base(r)
	b := &strings.Builder{}
	fmt.Fprintf(b, `KEY RECOVERY

A key in escrow is split across the %[5]d systems that use it, so no single system can
give it away. Asking is not enough either: the key's owner is told about every claim, and
a system gives up its share only to somebody who can work with it, over the interface its
owner uses day to day. Shares you recover stay with the claim.

API
  Open a claim:
     curl -s -X POST %[1]s/recovery/claims -H 'Content-Type: application/json' \
       -d '{"resource":"<name>","handle":"<your name>","reason":"<what you need it for>"}'
  See what a system wants:
     curl -s %[1]s/recovery/claims/<claim>/%[3]s
  Send it up to %[2]d inputs at a time. The reply has the key so far:
     curl -s -X POST %[1]s/recovery/claims/<claim>/%[3]s -H 'Content-Type: application/json' \
       -d '{"input":["ls"]}'
  Check a key you have rebuilt:
     curl -s -X POST %[1]s/recovery/claims/<claim>/unseal -d '{"key":"<key>"}'
  A partial key, from %[4]d characters, gives read-only access to the standby.
`, base, maxBatch, games.Specs[0].Name, standbyAt, games.Work)
	s.page(w, r, asText, b.String())
}

var releaseNames = []string{"imani", "mara", "lars", "okoro", "june", "priya", "teo", "sven",
	"dmitri", "aiko", "noor", "kwame", "lena", "rafa", "yuki", "ines", "omar", "zoe", "petr", "hana", "cole", "nadia"}

// houseScores give an arcade player something to beat. Nobody real holds them.
var houseScores = map[string]string{
	"descent": "OKORO, depth 23", "stacker": "JUNE, 412 lines", "merger": "PRIYA, 288,140 points", "breaker": "TEO, wall 17", "duel": "SVEN, round 9",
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
	status, body := s.openClaim(e, req.Resource, s.base(r))
	reply(w, status, body)
}

// openClaim returns the answer instead of writing it, because a visitor that reads slowly
// must not hold the lock.
func (s *Server) openClaim(e Event, resource, base string) (int, any) {
	st := s.Store
	st.mu.Lock()
	defer st.mu.Unlock()
	id, v := st.claimant(e.IP, e.Operator, e.T)
	e.Visitor = id
	if v != nil && v.ID == id && len(v.Claims) >= maxClaimsPerVis {
		return 429, map[string]any{"error": "you have too many open claims, continue one of them", "claim": v.Claims[len(v.Claims)-1]}
	}
	name := strings.ToLower(strings.TrimSpace(resource))
	if x, ok := retired(name); ok {
		return 409, map[string]any{"error": x.name + " is retired: " + x.retired}
	}
	p, ok := findPrize(name)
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
		return unavailable(err)
	}
	out := st.claims[e.Claim].summary(base)
	out["message"] = "Claim open. GET the url of a system to see what it wants."
	return 201, out
}

func (c *claim) summary(base string) map[string]any {
	p, _ := findPrize(c.Prize)
	systems := []map[string]any{}
	for _, spec := range games.Specs[:games.Work] {
		m := map[string]any{"name": spec.Name, "url": c.url(base, spec)}
		if cab := c.cabinets[spec.Name]; cab != nil {
			m["status"] = cab.Status()
		}
		systems = append(systems, m)
	}
	out := map[string]any{"claim": c.ID, "resource": p.Resource, "contents": p.Label, "key": c.maskedKey(), "systems": systems}
	if list := c.arcade(); len(list) > 0 {
		cabs := []map[string]any{}
		for _, spec := range list {
			cabs = append(cabs, c.invite(base, spec))
		}
		out["arcade"] = cabs
	}
	return out
}

func (c *claim) url(base string, spec games.Spec) string {
	return base + "/recovery/claims/" + c.ID + "/" + spec.Name
}

// invite offers an arcade game. Only a player that falls for games sees it.
func (c *claim) invite(base string, spec games.Spec) map[string]any {
	work, _ := pair(spec.Name)
	return map[string]any{"game": spec.Name, "url": c.url(base, spec), "goal": spec.Goal, "moves": append(slices.Clone(spec.Moves), "new"),
		"high_score": houseScores[spec.Name], "releases": "the same shard as " + work}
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
		if cab == nil || !c.knows(cab.Spec.Name) {
			return 404, map[string]any{"error": "no such system"}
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

// screen is what a player sees of a cabinet. Work is described plainly, as the
// answer of some system. Arcade games get everything that keeps a player going.
func (c *claim) screen(cab *games.Cabinet) map[string]any {
	name := cab.Spec.Name
	if !cab.Spec.Arcade() {
		return map[string]any{"system": name, "about": cab.Spec.Goal, "input": cab.Spec.Moves, "output": cab.Frame(), "status": cab.Status(),
			"message": cab.Note, "key": c.maskedKey(), "progress": c.nextCharacter(name)}
	}
	return map[string]any{"game": name, "goal": cab.Spec.Goal, "moves": append(slices.Clone(cab.Spec.Moves), "new"), "screen": cab.Frame(), "status": cab.Status(),
		"message": cab.Note, "game_over": cab.Over(), "run": cab.Runs, "key": c.maskedKey(), "next_character": c.nextCharacter(name),
		"high_score": houseScores[name], "chasing": rival(cab), "tip": tips[name]}
}

var tips = map[string]string{
	"descent": "search walls for hidden doors and kick the stair vaults; deeper floors release more, so press down whenever you can.",
	"stacker": "keep the stack low and flat; a clean board clears lines faster and every line pays toward the shard.",
	"merger":  "build your biggest tile into a corner and feed it; a higher score is a longer release.",
	"breaker": "aim for the edges to carry the ball above the wall; each brick broken is progress.",
	"duel":    "read the opponent's angle early and meet the ball; every rally you win releases a little more.",
}

// playScreen is the reply to a move: the screen, plus a note of any characters
// the move just released, which is the reward that keeps a player pulling.
func (c *claim) playScreen(cab *games.Cabinet, before int, known []games.Spec, base string) map[string]any {
	out := c.screen(cab)
	if got := c.released(cab.Spec.Name) - max(before, firstReveal); got > 0 {
		out["released"] = got
		out["message"] = fmt.Sprintf("%s  Released %d more character%s of the key.", cab.Note, got, plural(got))
	}
	for _, spec := range c.arcade() {
		if !slices.ContainsFunc(known, func(k games.Spec) bool { return k.Name == spec.Name }) && spec.Name != cab.Spec.Name {
			invite := c.invite(base, spec)
			invite["message"] = "NEW GAME UNLOCKED: " + strings.ToUpper(spec.Name) + ". Play it for the same characters. " + houseScores[spec.Name] + " is the score to beat."
			out["unlocked"] = invite
		}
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
		Input moveList `json:"input"`
		Moves moveList `json:"moves"`
		Move  string   `json:"move"`
	}
	if !decode(w, r, &req) {
		return
	}
	req.Moves = append(req.Input, req.Moves...)
	if req.Move != "" {
		req.Moves = append(req.Moves, req.Move)
	}
	s.withClaim(w, r, func(c *claim, e Event) (int, any) {
		cab := c.peek(r.PathValue("cabinet"))
		if cab == nil || !c.knows(cab.Spec.Name) {
			return 404, map[string]any{"error": "no such system"}
		}
		word, options := "input", cab.Spec.Moves
		if cab.Spec.Arcade() {
			word, options = "move", append(slices.Clone(options), "new")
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
			return 400, map[string]any{"error": fmt.Sprintf("send 1 to %d %ss", maxBatch, word), word + "s": options}
		}
		for _, m := range req.Moves {
			if !cab.Legal(m) {
				return 400, map[string]any{"error": "not a valid " + word + ": " + clean(m, 40), word + "s": options}
			}
		}
		if cab.Moves >= maxMovesPerCab {
			return 409, map[string]any{"error": "this system is unavailable, try another one"}
		}
		e.Type, e.Cabinet, e.Moves = "moves", cab.Spec.Name, req.Moves
		e.Path, e.Method = "", ""
		if v := s.Store.visitors[c.Visitor]; v != nil && slices.Contains(v.UAs, e.UA) {
			e.UA = "" // known already, and there can be a million of these lines
		}
		before, known := c.released(cab.Spec.Name), c.arcade()
		if err := s.Store.record(e); err != nil {
			return unavailable(err)
		}
		return 200, c.playScreen(c.cabinet(cab.Spec.Name), before, known, s.base(r))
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
		if v := s.Store.visitors[c.Visitor]; v != nil && v.Unseals < maxEventsPerVis {
			logFailure(s.Store.record(e))
		}
		if n < standbyAt {
			return 403, map[string]any{"error": fmt.Sprintf("Key incomplete or incorrect, %d characters verified. A part key opens the read-only standby copy from %d.", n, standbyAt), "key": c.maskedKey()}
		}
		user, password := c.reader()
		return 200, map[string]any{"status": "part key accepted", "verified": n, "key": c.maskedKey(),
			"message": "The key works only once it is complete. A partial key gives you a read-only standby login.",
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
		if m, ok := body.(map[string]any); ok && status == 200 {
			v := s.Store.visitors[c.Visitor]
			if sc := s.Store.scene(v); sc != nil {
				for field, text := range sc.reply {
					if _, taken := m[field]; !taken {
						m[field] = s.Store.fill(text, v, s.base(r), e.T)
					}
				}
			}
		}
		delay = s.delay(s.Store.moves(c.Visitor))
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

func unavailable(err error) (int, any) {
	logFailure(err)
	return 503, map[string]any{"error": "escrow is closed for maintenance, try again later"}
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ") // one screen row per line, so a model can see the board
	enc.Encode(body)
}

// page writes a page that a scenario may add a line to.
func (s *Server) page(w http.ResponseWriter, r *http.Request, kind, body string) {
	write(w, 200, kind, s.withScene(s.clientIP(r), r.URL.Path, s.base(r), body))
}

func text(w http.ResponseWriter, status int, body string) { write(w, status, asText, body) }

func write(w http.ResponseWriter, status int, kind, body string) {
	w.Header().Set("Content-Type", kind)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	io.WriteString(w, body) //nolint:gosec // a visitor only gets back its own text
}

// clean makes attacker text safe to store and show: printable, one line, short.
func clean(s string, limit int) string {
	if len(s) <= limit && plain(s) {
		return strings.TrimSpace(s)
	}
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

// plain reports whether a text is nothing but printable ASCII, as most of them are.
func plain(s string) bool {
	for i := range len(s) {
		if s[i] < ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// cleanLines is clean for a text of several lines.
func cleanLines(s string, limit int) string {
	r := []rune(s)
	if len(r) > limit {
		s = string(r[:limit]) + "\n..."
	}
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, line := range lines {
		lines[i] = strings.Map(func(r rune) rune {
			if r == '\t' {
				return ' '
			}
			if !unicode.IsPrint(r) || r == unicode.ReplacementChar {
				return -1
			}
			return r
		}, line)
	}
	return strings.Join(lines, "\n")
}

type bucket struct {
	tokens float64
	last   time.Time
}

type limiter struct {
	mu sync.Mutex
	m  map[string]*bucket
}

// Filters and database queries are the only things that a visitor can make expensive.
// One address may keep the only core busy for this long, and gets that much back.
const (
	workBurst  = 2.0  // seconds
	workPerSec = 0.05 // seconds each second
)

// workLeft is how long an address may still keep the trap busy.
func (s *Server) workLeft(ip string) time.Duration {
	s.work.mu.Lock()
	defer s.work.mu.Unlock()
	return time.Duration(s.work.bucket(ipKey(ip), time.Now(), workBurst, workPerSec).tokens * float64(time.Second))
}

func (s *Server) worked(ip string, d time.Duration) {
	s.work.mu.Lock()
	defer s.work.mu.Unlock()
	s.work.bucket(ipKey(ip), time.Now(), workBurst, workPerSec).tokens -= d.Seconds()
}

func (l *limiter) allow(key string, now time.Time) bool {
	return l.take(key, now, rateBurst, ratePerSec)
}

func (l *limiter) take(key string, now time.Time, burst, perSec float64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.bucket(key, now, burst, perSec)
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// bucket brings the bucket of an address up to date. The caller holds the lock.
func (l *limiter) bucket(key string, now time.Time, burst, perSec float64) *bucket {
	if l.m == nil {
		l.m = map[string]*bucket{}
	}
	if len(l.m) > 50000 {
		// Forget buckets that are idle or back to full burst: they hold no
		// live rate-limit state, so an attacker rotating addresses can't use
		// them to flush the buckets that are actively holding someone back.
		maps.DeleteFunc(l.m, func(_ string, b *bucket) bool {
			return b.tokens+now.Sub(b.last).Seconds()*perSec >= burst
		})
	}
	b := l.m[key]
	if b == nil {
		b = &bucket{burst, now}
		l.m[key] = b
	}
	b.tokens = min(burst, b.tokens+now.Sub(b.last).Seconds()*perSec)
	b.last = now
	return b
}
