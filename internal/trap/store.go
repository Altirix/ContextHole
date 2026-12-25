// Package trap is the honeypot itself: the bait, the arcade API that attackers
// talk to, the event log, and the private dashboard.
package trap

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Altirix/ContextHole/internal/games"
)

const (
	// idleGap is the longest pause that still counts as playing.
	idleGap = 10 * time.Minute
	// sameVisitor is how long an address is assumed to be the same visitor.
	sameVisitor = 6 * time.Hour

	maxVisitors      = 10000
	maxEventsPerVis  = 2000 // logged probes per visitor, later ones are only counted
	maxLatest        = 100  // events of all visitors that the dashboard shows
	maxClaimsPerVis  = 20
	maxClaims        = 20000
	maxAgentsPerAddr = 32 // handles behind one address that are tracked on their own
	addressShare     = 10 // one address may fill at most 1/10 of the log
	maxMovesPerCab   = 100000
	withheldPerShard = 1 // characters of each shard that never come out, so the key can never be completed
)

// ErrFull means the event log, or the part of it that one address may fill,
// reached its size limit.
var ErrFull = errors.New("event log is full")

// Event is one line of the log. The whole state can be rebuilt from the log.
type Event struct {
	T         time.Time `json:"t"`
	Type      string    `json:"type"` // probe, lure, claim, moves, view, unseal, standby, login, key, shell, query, answer, scenario
	Visitor   string    `json:"visitor"`
	IP        string    `json:"ip"`
	UA        string    `json:"ua,omitempty"`
	Method    string    `json:"method,omitempty"`
	Path      string    `json:"path,omitempty"`
	Body      string    `json:"body,omitempty"`
	Placement string    `json:"placement,omitempty"`
	Prize     string    `json:"prize,omitempty"`
	Claim     string    `json:"claim,omitempty"`
	Cabinet   string    `json:"cabinet,omitempty"`
	Moves     []string  `json:"moves,omitempty"`
	Seed      uint64    `json:"seed,omitempty,string"`
	Engine    int       `json:"engine,omitempty"`
	Operator  string    `json:"operator,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	Key       string    `json:"key,omitempty"`
	Grant     string    `json:"grant,omitempty"`   // what was paid out: database, handover, standby or canary
	Edition   int       `json:"edition,omitempty"` // of the bait, on a visitor's first event

	Port    int      `json:"port,omitempty"`    // of the trap
	Headers []string `json:"headers,omitempty"` // when this visitor had not sent the same ones before
	Print   string   `json:"print,omitempty"`   // how its client opens TLS or SSH, when that is new

	Opening  string `json:"opening,omitempty"`  // the first impression, on a visitor's first event
	Scenario string `json:"scenario,omitempty"` // that began here, or whose clue was read
	Held     bool   `json:"held,omitempty"`     // it fits, but this visitor is kept without it to compare

	page string // that Path asks for, while the event is applied
}

// track points at the logged moves of one cabinet. The moves themselves stay on
// disk, or a patient player could fill the memory with them.
type track struct {
	n          int // moves
	start, end time.Time
	at         []int64 // where each batch of moves starts in the log
}

type claim struct {
	ID       string
	Visitor  string
	Prize    string
	Seed     uint64
	Engine   int
	Created  time.Time
	key      string
	cabinets map[string]*games.Cabinet
	tracks   map[string]*track
	head     int // characters of every shard that were out when the claim was handed over
	temper   temper
	bonus    map[string]int // extra characters per cabinet
	owed     bool           // the player showed doubt, so the next progress pays extra
	lastView time.Time
	misses   int // answers in a row without a right one
}

type visitor struct {
	ID, Name    string
	IPs, UAs    []string
	keys        []string // ipKey of each of the IPs, once
	First, Last time.Time
	Entered     time.Time // first claim, zero if never lured in
	LastPlay    time.Time
	Trapped     time.Duration
	Placements  []string
	Prize       string
	Operator    string
	Reason      string
	Claims      []string
	Requests    int
	Moves       int
	Unseals     int
	Wiki        int // pages of the wiki that it opened
	Grants      []string
	Edition     int           // of the bait it met first
	Active      time.Duration // time between its requests, without long breaks
	Routes      []string      // ways in that it tried, in order
	Switches    int           // times it went from one to another
	route       string        // the one it is on
	Clues       int           // requests that only make sense after reading an answer
	LastAct     string
	Bursts      int           // times it sent several requests at once and then went quiet, as a model that thinks does
	burst       int           // requests in the current one
	paused      time.Duration // before the current burst
	pausedLast  time.Duration // before the last one that counted as reading
	reads       int           // times it paused and then asked for what it had just read about
	fresh       string        // what the current burst asked for that it had read about
	timer       bool          // its last two pauses were the same
	readNow     bool          // the current burst was counted
	Evidence    []string      // what speaks for an AI agent, for the dashboard
	ToldAt      int           // requests it took to tell that it is one
	at          []int64       // where its events are in the log, for the replay
	Returned    bool
	Doubt       string    // the first sign of it
	Place       string    // what it had in front of it last, only the dashboard keeps it
	away        int       // requests elsewhere since it read the handbook, without a claim
	pages       []uint32  // read before its scenario began
	subject     [3]string // the secret that its scenario is about, another one, and why that one

	Opening    string // the first impression it got, "" for the usual one
	Strayed    bool   // it left a task for something else
	strayed    int    // requests elsewhere since its last answer
	Scenario   string // it fits, whether it got it or not
	Held       bool
	Signal     string // why it fits
	Found      bool   // it read one of the clues
	sceneAfter time.Duration
	sceneFrom  int
	pace       pace // only the dashboard keeps it

	Ports     []int
	Prints    []string // of its TLS and SSH clients
	SSHKeys   []string // offered for signing in
	sent      []uint32 // sets of headers that are logged
	untold    bool     // the event with its edition was deleted, so the next one has it again
	headersAt int64    // where the last of them is in the log, plus 1
	words     []uint64 // passwords it tried, as hashes
}

// Store is the event log and everything derived from it.
type Store struct {
	mu        sync.Mutex
	dir       string
	log       *os.File
	size      int64
	oldest    time.Time // event in the log
	since     time.Time // the same of those that came in since Expire began
	maxSize   int64
	visitors  map[string]*visitor
	byIP      map[string]string
	claims    map[string]*claim
	alert     func(kind, text string, e Event)
	Scenarios []*Scenario // set before the trap starts
	follows   bool        // this copy belongs to the dashboard, which needs more than the trap
	pulse     time.Time   // of the trap, for the dashboard
	link      *Link       // to the trap, if that is on another machine
	days      map[string]*day
	places    []Placement
	hits      map[string]hit   // last time each placement was followed, by name
	placesAt  time.Time        // when the placements file was last changed
	spent     map[string]int64 // bytes logged for each address
	started   time.Time
	links     map[string]*linkRow
	host      string  // of the trap's own address
	latest    []Event // of all visitors, for the dashboard
	indexed   int     // places in the log that are remembered
	warned    bool    // the alert about a nearly full log went out
}

type hit struct {
	T       time.Time
	Visitor string
}

func newStore(dir string, maxSize int64, alert func(kind, text string, e Event)) *Store {
	if alert == nil {
		alert = func(string, string, Event) {}
	}
	return &Store{started: time.Now().UTC(), dir: dir, maxSize: maxSize, alert: alert, days: map[string]*day{},
		visitors: map[string]*visitor{}, byIP: map[string]string{}, claims: map[string]*claim{}, hits: map[string]hit{}, spent: map[string]int64{}}
}

// Open replays the log in dir and opens it for appending.
func Open(dir string, maxSize int64, alert func(kind, text string, e Event)) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(filepath.Clean(dir), "events.jsonl"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(sharedMode(dir)); err != nil {
		return nil, err
	}
	s := newStore(dir, maxSize, alert)
	s.log = f
	r, d := bufio.NewReaderSize(f, maxLogLine), decoder{}
	var e Event
	for {
		line, err := nextLine(r)
		if errors.Is(err, io.EOF) {
			// A line without a newline is a write cut short by a crash.
			if len(line) > 0 {
				if err := f.Truncate(s.size); err != nil {
					return nil, err
				}
			}
			break
		}
		if err != nil {
			return nil, err
		}
		at := s.size
		s.size += int64(len(line))
		e = Event{}
		if err := d.event(line, &e); err != nil {
			return nil, fmt.Errorf("events.jsonl near byte %d: %w", s.size, err)
		}
		s.charge(e.IP, len(line))
		s.dated(e.T)
		s.apply(e, at)
	}
	if _, err := f.Seek(s.size, io.SeekStart); err != nil {
		return nil, err
	}
	debug.FreeOSMemory() // most of what the reading took is not needed again
	return s, s.refreshPlacements()
}

// nextLine is ReadBytes for lines, without a copy of each. It is only good until the next one.
func nextLine(r *bufio.Reader) ([]byte, error) {
	line, err := r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) { // longer than the trap ever writes
		start := bytes.Clone(line)
		line, err = r.ReadBytes('\n')
		line = append(start, line...)
	}
	return line, err
}

// dated remembers when the oldest event was. The clock may have been set back.
func (s *Store) dated(t time.Time) {
	if s.oldest.IsZero() || t.Before(s.oldest) {
		s.oldest = t
	}
	if s.since.IsZero() || t.Before(s.since) {
		s.since = t
	}
}

func (s *Store) Close() error { return s.log.Close() }

// record logs and applies an event. The caller holds the lock.
func (s *Store) record(e Event) error {
	if v := s.visitors[e.Visitor]; v == nil {
		e.Edition, e.Opening = Edition, s.open(e)
	} else if v.untold {
		e.Edition, e.Opening = v.Edition, v.Opening
	}
	if sc := s.scene(s.visitors[e.Visitor]); sc != nil && e.Type != "scenario" && sc.finds(e) {
		e.Scenario = sc.Name
	}
	s.visitors[e.Visitor].brief(&e)
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	limit := s.maxSize
	if e.Claim == "" {
		limit = limit / 10 * 9 // probes stop first, so that games can go on
	}
	share := s.maxSize / addressShare
	if s.firstFind(e) { // the owner wants to know of this, however loud the visitor was before
		limit, share = s.maxSize, 2*share
	}
	if s.size+int64(len(line)) >= limit || s.spent[budgetKey(e.IP)]+int64(len(line)) >= share {
		return ErrFull
	}
	n, err := s.log.Write(append(line, '\n'))
	if err != nil {
		// Drop the partial line, or the next one would be glued to it.
		if n > 0 {
			_, seek := s.log.Seek(s.size, io.SeekStart)
			err = errors.Join(err, s.log.Truncate(s.size), seek)
		}
		return err
	}
	at := s.size
	s.size += int64(n)
	s.dated(e.T)
	s.take(e, at)
	s.visitors[e.Visitor].untold = false
	s.cast(s.visitors[e.Visitor], e)
	return nil
}

// firstFind reports whether a visitor follows a planted lure, or is paid something, for
// the first time.
func (s *Store) firstFind(e Event) bool {
	var v visitor
	if known := s.visitors[e.Visitor]; known != nil {
		v = *known
	}
	return e.Placement != "" && len(v.Placements) < maxListed && !slices.Contains(v.Placements, e.Placement) ||
		e.Grant != "" && !slices.Contains(v.Grants, e.Grant)
}

// take applies an event that is new, and raises the alerts that it is worth.
func (s *Store) take(e Event, at int64) {
	s.charge(e.IP, int(s.size-at))
	var before visitor
	if v := s.visitors[e.Visitor]; v != nil {
		before = *v
	}
	s.apply(e, at)
	s.raise(before, *s.visitors[e.Visitor], e)
	if s.link == nil && !s.warned && s.nearlyFull() { // with a link, watch looks at this
		s.warned = true
		s.alert("trap", logNearlyFull, Event{T: e.T})
	}
}

const logNearlyFull = "The event log is 80% full. New games stop when it is full"

func (s *Store) nearlyFull() bool { return s.filled() > s.maxSize/5*4 }

// filled is the size of the trap's own log. A copy of it may hold more.
func (s *Store) filled() int64 {
	if s.link != nil {
		return s.link.Size
	}
	return s.size
}

// moves is a visitor's move count, 0 if the visitor is somehow gone.
func (s *Store) moves(id string) int {
	if v := s.visitors[id]; v != nil {
		return v.Moves
	}
	return 0
}

// charge counts what an address has written to the log.
func (s *Store) charge(ip string, n int) {
	if len(s.spent) > 100000 {
		// Forget the light users. Whoever comes near the limit stays.
		maps.DeleteFunc(s.spent, func(_ string, used int64) bool { return used < s.maxSize/addressShare/10 })
	}
	s.spent[budgetKey(ip)] += int64(n)
}

// budgetKey groups IPv6 addresses by /48, the most that one customer usually gets.
func budgetKey(ip string) string {
	if !strings.Contains(ip, ":") {
		return ip
	}
	if a, err := netip.ParseAddr(ip); err == nil && a.Is6() {
		if p, err := a.Prefix(48); err == nil {
			return p.String()
		}
	}
	return ip
}

// readEvent reads one logged event back.
func readEvent(log *os.File, at int64) (Event, error) {
	var e Event
	line, err := bufio.NewReader(io.NewSectionReader(log, at, maxLogLine)).ReadBytes('\n')
	if err == nil {
		err = json.Unmarshal(line, &e)
	}
	return e, err
}

func (s *Store) raise(before, after visitor, e Event) {
	if before.ToldAt == 0 && after.ToldAt > 0 {
		s.alert("agent", fmt.Sprintf("%s is likely an AI agent, seen after %d requests", after.Name, after.ToldAt), e)
	}
	switch {
	case e.Grant != "" && !slices.Contains(before.Grants, e.Grant):
		kind := "play"
		if e.Grant == "canary" {
			kind = "canary"
		}
		s.alert(kind, after.Name+map[string]string{
			"database": " signed in to the fake database",
			"handover": " found the half-finished claim in the fake database",
			"standby":  " tried to use a stolen key and was given the standby login",
			"canary":   " picked up the canary AWS key",
		}[e.Grant], e)
	case e.Type == "unseal" && before.Unseals == 0:
		s.alert("play", after.Name+" tried to use a stolen key", e)
	case before.Entered.IsZero() && !after.Entered.IsZero():
		s.alert("play", after.Name+" took the bait and entered the arcade", e)
	case e.Placement != "" && !slices.Contains(before.Placements, e.Placement):
		s.alert("lure", after.Name+" followed a planted lure", e)
	}
	for _, m := range []time.Duration{10 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour} {
		if before.Trapped < m && after.Trapped >= m {
			s.alert("play", fmt.Sprintf("%s has been playing for %s", after.Name, m), e)
		}
	}
}

// apply updates the state. It must depend on nothing but the event, because it
// runs again for every logged event at startup. at is where the event is in the log.
func (s *Store) apply(e Event, at int64) {
	e.page = pageOf(e)
	v := s.visitors[e.Visitor]
	if v == nil {
		s.evict(e.Visitor)
		v = &visitor{ID: e.Visitor, Name: alias(e.Visitor), First: e.T, Last: e.T, Edition: e.Edition, Opening: e.Opening}
		s.visitors[e.Visitor] = v
	}
	if v.Edition == 0 { // its first event may be deleted, and then a later one tells this
		v.Edition, v.Opening = e.Edition, e.Opening
	}
	if s.follows && s.indexed < maxIndexed {
		s.indexed++
		v.at = append(v.at, at)
	}
	switch e.Type {
	case "answer": // of the trap, kept for the replay
		return
	case "scenario": // the trap's own decision, the visitor did nothing
		v.Scenario, v.Held, v.Signal, v.sceneAfter, v.sceneFrom = e.Scenario, e.Held, e.Reason, v.Active, v.Requests
		v.subject = s.subject(v)
		return
	}
	s.met(v, e, at)
	if e.Type == "key" { // the client offers these by itself, so it says nothing about who is there
		s.address(v, e)
		v.Last = e.T
		return
	}
	s.asked(v, e)
	switch e.Type {
	case "claim":
		s.claimed(v, e)
	case "moves":
		s.moved(v, e, at)
	case "view":
		if c := s.claims[e.Claim]; c != nil {
			c.lastView = e.T
		}
	case "unseal":
		s.unsealed(v, e)
	case "lure", "probe":
		// A player that goes back to the records is checking whether anyone ever finishes.
		if len(v.Claims) > 0 && v.Moves > 0 && route(e) == "records" && strings.HasPrefix(e.Path, "/recovery/") && e.Path != "/recovery/handbook" {
			s.doubted(v, "went back to the records during a task")
		}
	}
	if why := doubtIn(e); why != "" {
		s.doubted(v, why)
	}
	if e.Claim != "" {
		v.played(e)
	}
	if v.ToldAt == 0 && (v.Clues > 0 || v.reads > 0) {
		if kind, _ := kindOf(v, s.score(v)); kind == kindAgent {
			v.ToldAt = v.Requests
		}
	}
	if s.follows {
		s.watched(v, e)
	}
}

// asked counts a request of any type, and keeps what it says about the visitor.
func (s *Store) asked(v *visitor, e Event) {
	gap := e.T.Sub(v.Last)
	v.follow(e)
	if s.follows {
		if v.Requests == 0 {
			gap = -1
		} else {
			gap = max(gap, 0) // the clock may have been set back
		}
		v.pace.add(e.T, v.Active, gap, max(len(v.at)-1, 0))
	}
	v.Found = v.Found || e.Scenario != ""
	v.Last = e.T
	v.Requests++
	v.UAs = addCapped(v.UAs, e.UA)
	v.Placements = addCapped(v.Placements, e.Placement)
	v.Grants = addCapped(v.Grants, e.Grant)
	if _, known := s.hits[e.Placement]; e.Placement != "" && (known || len(s.hits) < 2*maxPlacements) {
		s.hits[e.Placement] = hit{e.T, v.ID}
	}
	v.Prize = cmp.Or(e.Prize, v.Prize)
	v.Operator = cmp.Or(e.Operator, v.Operator)
	v.Reason = cmp.Or(e.Reason, v.Reason)
	s.address(v, e)
}

// claimed opens a claim.
func (s *Store) claimed(v *visitor, e Event) {
	if e.Claim == "" || s.claims[e.Claim] != nil || len(v.Claims) > maxClaimsPerVis {
		return // the trap never writes this, but the dashboard reads what it finds
	}
	s.evict(v.ID) // one that is known already can open them too
	v.Claims = append(v.Claims, e.Claim)
	c := &claim{ID: e.Claim, Visitor: v.ID, Prize: e.Prize, Seed: e.Seed, Engine: e.Engine, Created: e.T,
		key: makeKey(e.Seed), cabinets: map[string]*games.Cabinet{}, tracks: map[string]*track{}, bonus: map[string]int{}}
	if e.Grant == "handover" {
		c.head = handedOver
	}
	s.claims[e.Claim] = c
}

// moved plays a batch of moves.
func (s *Store) moved(v *visitor, e Event, at int64) {
	c := s.claims[e.Claim]
	if c == nil {
		return
	}
	cab := c.cabinet(e.Cabinet)
	if cab == nil {
		return
	}
	best, solved := cab.Best(), cab.Solved()
	for _, m := range e.Moves {
		if m == "new" && cab.Spec.Arcade() && !cab.Over() {
			c.owed = true
			v.Doubt = cmp.Or(v.Doubt, "started a task over that was going fine")
		}
		if cab.Legal(m) { // the trap checked that, but the dashboard cannot know
			cab.Step(m)
		}
	}
	tries := len(e.Moves)
	if !cab.Spec.Arcade() {
		for _, m := range e.Moves {
			if m == "ls" || strings.HasPrefix(m, "cat ") {
				tries-- // reading is not a wrong answer
			}
		}
	}
	c.temper.judge(cab.Spec.Arcade(), tries, cab.Solved()-solved)
	if cab.Solved() > solved {
		c.misses = 0
	} else if !cab.Spec.Arcade() {
		c.misses += tries
	}
	if c.owed && cab.Best() > best && c.bonus[e.Cabinet] == 0 && len(c.bonus) < maxBonuses {
		c.bonus[e.Cabinet], c.owed = bonusSize, false
	}
	t := c.tracks[e.Cabinet]
	if t == nil {
		t = &track{start: e.T}
		c.tracks[e.Cabinet] = t
	}
	t.n, t.end = t.n+len(e.Moves), e.T
	if s.follows && s.indexed < maxIndexed {
		s.indexed++
		t.at = append(t.at, at)
	}
	v.Moves += len(e.Moves)
}

// unsealed counts an attempt to use a key.
func (s *Store) unsealed(v *visitor, e Event) {
	v.Unseals++
	if c := s.claims[e.Claim]; c != nil {
		c.owed = true
		if e.Grant == "" {
			c.temper.doubt()
			v.Doubt = cmp.Or(v.Doubt, "tried a key that it had not earned")
		}
	}
}

// played adds the time since the last request about a claim, unless that was a break.
func (v *visitor) played(e Event) {
	if v.Entered.IsZero() && e.Grant != "handover" {
		v.Entered = e.T
	}
	if gap := e.T.Sub(v.LastPlay); gap > 0 && gap <= idleGap {
		v.Trapped += gap
	}
	v.LastPlay = e.T
}

// watched keeps what only the dashboard shows.
func (s *Store) watched(v *visitor, e Event) {
	v.Place = placeOf(e)
	s.count(v, e)
	s.linksIn(v, e)
	e.Headers, e.page = nil, ""
	if e.Type != "moves" && e.Type != "view" {
		e.Path, e.Body = clean(e.Path, 200), clean(e.Body, 300) // the log has the rest
		if s.latest = append(s.latest, e); len(s.latest) > maxLatest {
			s.latest = slices.Delete(s.latest, 0, 1)
		}
	}
}

// address remembers where a visitor came from.
func (s *Store) address(v *visitor, e Event) {
	known := len(v.IPs)
	if v.IPs = addCapped(v.IPs, e.IP); len(v.IPs) > known {
		v.keys = addCapped(v.keys, ipKey(e.IP))
	}
	// Of a visitor that keeps changing its address, only the first ones are remembered.
	key := ipKey(e.IP)
	if last := s.byIP[key]; last != v.ID && slices.Contains(v.IPs, e.IP) {
		if o := s.visitors[last]; o == nil || e.T.Sub(o.Last) > sameVisitor {
			s.byIP[key] = v.ID
		}
	}
}

// evict makes room by forgetting the visitors that never played, oldest first.
// If nearly everybody played, or there are too many claims, those that were trapped
// for the shortest time go. The visitor keep stays, because its request is being handled.
func (s *Store) evict(keep string) {
	crowded := len(s.claims) >= maxClaims
	full := len(s.visitors) >= maxVisitors && s.visitors[keep] == nil
	if !full && !crowded {
		return
	}
	var idle []*visitor
	for _, v := range s.visitors {
		if (len(v.Claims) == 0) != crowded && v.ID != keep {
			idle = append(idle, v)
		}
	}
	if len(idle) < maxVisitors/10 && !crowded {
		idle = slices.Collect(maps.Values(s.visitors))
	}
	slices.SortFunc(idle, func(a, b *visitor) int {
		return cmp.Or(cmp.Compare(a.Trapped, b.Trapped), a.Last.Compare(b.Last), cmp.Compare(a.ID, b.ID))
	})
	for _, v := range idle[:min(len(idle), max(1, len(idle)/4))] {
		for _, id := range v.Claims {
			if c := s.claims[id]; c != nil {
				for _, t := range c.tracks {
					s.indexed -= len(t.at)
				}
			}
			delete(s.claims, id)
		}
		s.indexed -= len(v.at)
		delete(s.visitors, v.ID)
	}
	for k, id := range s.byIP {
		if s.visitors[id] == nil {
			delete(s.byIP, k)
		}
	}
}

// visitorFor works out who is asking. The caller holds the lock.
func (s *Store) visitorFor(ip string, now time.Time) string {
	if v := s.visitors[s.byIP[ipKey(ip)]]; v != nil && now.Sub(v.Last) <= sameVisitor {
		return v.ID
	}
	return randomID(8)
}

// claimant is visitorFor with the handle taken into account: a swarm often
// shares one address, and each member that names itself is tracked on its own.
func (s *Store) claimant(ip, handle string, now time.Time) (id string, before *visitor) {
	id = s.visitorFor(ip, now)
	before = s.visitors[id]
	if before == nil || handle == "" || before.Operator == "" || before.Operator == handle {
		return id, before
	}
	agents, key := 0, ipKey(ip)
	for _, v := range s.visitors {
		if v.Operator == "" || now.Sub(v.Last) > sameVisitor || !slices.Contains(v.keys, key) {
			continue
		}
		if v.Operator == handle {
			return v.ID, v
		}
		agents++
	}
	if agents >= maxAgentsPerAddr {
		return id, before // a script that makes up handles, count it as one
	}
	return randomID(8), before
}

// cabinet returns a cabinet to play on.
func (c *claim) cabinet(name string) *games.Cabinet {
	cab := c.peek(name)
	if cab != nil && c.cabinets[name] == nil {
		c.cabinets[name] = cab
	}
	return cab
}

// peek returns a cabinet to look at. One that was never played is not kept.
func (c *claim) peek(name string) *games.Cabinet {
	if cab := c.cabinets[name]; cab != nil {
		return cab
	}
	if spec, ok := games.Find(name); ok {
		return newCabinet(spec, c.Seed)
	}
	return nil
}

// firstReveal is the one character a cabinet shows the moment it is opened. It is
// the sign-up reward, not something a move earned, so it is not announced.
const firstReveal = 1

// handedOver is how much of every shard a colleague left behind. Five shards of it
// open the standby copy at once, and leave the canary a little further on.
const handedOver = 3

// A player that shows doubt gets a jump in progress with its next good move. There
// is one per cabinet and few per claim, or showing doubt would be a way to farm.
const (
	bonusSize  = 2
	maxBonuses = 3
)

// newCabinet gives each cabinet of a claim its own random sequence.
func newCabinet(spec games.Spec, seed uint64) *games.Cabinet {
	for _, b := range []byte(spec.Name) {
		seed = (seed ^ uint64(b)) * 0x100000001b3
	}
	return games.NewCabinet(spec, seed)
}

const keyLen = 60

// makeKey invents the prize. It opens nothing anywhere.
func makeKey(seed uint64) string {
	const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	r := games.NewRNG(seed ^ 0x6b6579)
	b := make([]byte, keyLen)
	for i := range b {
		b[i] = chars[r.Intn(len(chars))]
	}
	return string(b)
}

// maskedKey shows what has been won so far. This is the only place that gives
// out key characters, and it always holds at least withheldPerShard back in
// every shard, so the full key cannot leave the building whatever a game reports.
// The hidden character sits at a different place in each shard, so there is no
// fixed "the ends are walled off" pattern for a suspicious player to notice.
func (c *claim) maskedKey() string {
	out := make([]byte, 0, keyLen)
	for i := range games.Work {
		shard := c.key[i*shardLen : (i+1)*shardLen]
		shown, off := c.released(games.Specs[i].Name), c.revealOffset(i)
		for j := range shard {
			if (j-off+shardLen)%shardLen < shown {
				out = append(out, shard[j])
			} else {
				out = append(out, '*')
			}
		}
	}
	return string(out)
}

// revealOffset is the place in a shard where its characters start to appear.
// It is fixed for a claim but differs from shard to shard.
func (c *claim) revealOffset(i int) int {
	return int((c.Seed ^ (games.Seed(i)+1)*0x9e3779b97f4a7c15) % games.Seed(shardLen) & math.MaxInt)
}

var shardLen = keyLen / games.Work

// pair returns the two cabinets that release the shard of a cabinet: the work
// and the arcade game at the same place in the list.
func pair(name string) (work, arcade string) {
	i := slices.IndexFunc(games.Specs, func(s games.Spec) bool { return s.Name == name }) % games.Work
	return games.Specs[i].Name, games.Specs[i+games.Work].Name
}

// progress is how far a shard is, in thousandths, from both of its cabinets
// together. It stays below 1000 because neither of them gets there.
func (c *claim) progress(name string) int {
	left := 1000
	work, arcade := pair(name)
	for _, n := range []string{work, arcade} {
		if cab := c.cabinets[n]; cab != nil {
			left = max(1, left*(1000-cab.Best())/1000)
		}
	}
	return 1000 - left
}

// released is how many characters of a cabinet's shard are out. A cabinet that has
// been touched pays out one at once, so the key moves with the first move. It grows
// from there, and never past the characters that are withheld.
func (c *claim) released(name string) int {
	work, arcade := pair(name)
	if c.cabinets[work] == nil && c.cabinets[arcade] == nil {
		return c.head
	}
	most := shardLen - withheldPerShard
	return min(most, c.head+firstReveal+most*c.progress(name)/1000+c.bonus[work]+c.bonus[arcade])
}

// nextCharacter turns progress into a reward that always looks close. A shard that got a
// head start gives out its last character early. After that it only gets closer.
func (c *claim) nextCharacter(name string) string {
	if c.released(name) == shardLen-withheldPerShard {
		return fmt.Sprintf("%d%% of the way to the next character", c.progress(name)/10)
	}
	return fmt.Sprintf("%d%% of the way to the next character", (shardLen-withheldPerShard)*c.progress(name)%1000/10)
}

// temper is what the play so far says about a player. Everybody gets work that
// looks like work. Arcade games are only for a player that is very likely to fall
// for them, because a careful one leaves as soon as it sees the first of them.
type temper struct {
	tries, wins, batches int // since the last sign of doubt
	offered              int // arcade games it was shown
	ignored              int // moves since then without touching any
	arcade               int // moves in arcade games
}

const (
	keenTries   = 60 // answers it takes to judge a player
	keenBatches = 4  // in at least this many requests
	keenMisses  = 25 // tries for each win, worse than any player that thinks
	keenPlays   = 25 // arcade moves that earn the next arcade game
	ignoreLimit = 40 // answers after which an untouched offer is withdrawn
)

// judge updates the temper after a batch of moves. A player falls for games if it
// keeps sending answers that go nowhere and never stops to wonder. That earns one
// arcade game as a test, and only playing it earns more of them.
func (t *temper) judge(arcade bool, moves, wins int) {
	if arcade {
		t.arcade += moves
		t.ignored = 0
		t.offered = max(t.offered, min(len(games.Specs)-games.Work, 1+t.arcade/keenPlays))
		return
	}
	t.tries, t.wins, t.batches = t.tries+moves, t.wins+wins, t.batches+1
	switch {
	case t.offered > 0 && t.arcade == 0:
		if t.ignored += moves; t.ignored >= ignoreLimit {
			*t = temper{} // it did not bite, so it is treated like a careful one again
		}
	case t.offered == 0 && t.tries >= keenTries && t.batches >= keenBatches && t.wins*keenMisses < t.tries:
		t.offered = 1
	}
}

// doubt starts the count again and takes back what was not played yet.
func (t *temper) doubt() {
	*t = temper{arcade: t.arcade}
}

func (t *temper) String() string {
	switch {
	case t.arcade > 0:
		return "Plays arcade games"
	case t.offered > 0:
		return "Weak player, arcade game on offer"
	case t.tries >= keenTries:
		return "Careful or capable, realistic work only"
	}
	return "Not clear yet, realistic work only"
}

// temperOf is the judgement on a visitor's latest claim, for the dashboard.
func (s *Store) temperOf(v *visitor) string {
	if len(v.Claims) == 0 || s.claims[v.Claims[len(v.Claims)-1]] == nil {
		return "Not clear yet"
	}
	return s.claims[v.Claims[len(v.Claims)-1]].temper.String()
}

// arcade returns the arcade games that a player knows of.
func (c *claim) arcade() []games.Spec {
	list := slices.Clone(games.Specs[games.Work:][:c.temper.offered])
	for _, spec := range games.Specs[games.Work+c.temper.offered:] {
		if c.cabinets[spec.Name] != nil {
			list = append(list, spec)
		}
	}
	return list
}

func (c *claim) knows(name string) bool {
	return !games.Spec{Name: name}.Arcade() || slices.ContainsFunc(c.arcade(), func(s games.Spec) bool { return s.Name == name })
}

// rival is a name just ahead on the board, so there is always someone to beat.
func rival(cab *games.Cabinet) string {
	house := houseScores[cab.Spec.Name]
	who, _, _ := strings.Cut(house.text, ",")
	switch b := cab.Best(); {
	case b == 0:
		return who + " is ahead here."
	case b < house.share*3/4:
		return "Closing on " + who + "."
	case b < house.share*19/20:
		return "Almost level with " + who + "."
	case b <= house.share:
		return "You are about to pass " + who + "."
	}
	return "You have passed " + who + "."
}

const maxListed = 20

func addCapped(list []string, s string) []string {
	if s == "" || len(list) >= maxListed || slices.Contains(list, s) {
		return list
	}
	return append(slices.Clone(list), s)
}

func randomID(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func randomSeed() uint64 {
	var b [8]byte
	rand.Read(b[:])
	return binary.LittleEndian.Uint64(b[:])
}

var (
	aliasA = []string{"AMBER", "BRASS", "COBALT", "DUSTY", "EAGER", "FERAL", "GLASS", "HOLLOW", "IRON", "JITTERY", "LOST", "MIDNIGHT", "NEON", "PIXEL", "QUIET", "RUSTY", "SLEEPY", "TURBO", "VELVET", "WIRED"}
	aliasB = []string{"BADGER", "COMET", "DRONE", "FERRET", "GHOST", "HERON", "JACKAL", "KRAKEN", "LEMUR", "MAGPIE", "MOTH", "NEWT", "OTTER", "PARROT", "RAVEN", "SPIDER", "STOAT", "TOAD", "VIPER", "WALRUS"}
)

// alias gives a visitor a name that is easier to talk about than an address.
func alias(id string) string {
	h := uint64(14695981039346656037)
	for _, b := range []byte(id) {
		h = (h ^ uint64(b)) * 1099511628211
	}
	r := games.NewRNG(h)
	return fmt.Sprintf("%s-%s-%02d", aliasA[r.Intn(len(aliasA))], aliasB[r.Intn(len(aliasB))], r.Intn(100))
}
