// Package trap is the honeypot itself: the bait, the arcade API that attackers
// talk to, the event log, and the private dashboard.
package trap

import (
	"bufio"
	"cmp"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/Altirix/ContextHole/internal/games"
)

const (
	// idleGap is the longest pause that still counts as playing.
	idleGap = 10 * time.Minute
	// sameVisitor is how long an address is assumed to be the same visitor.
	sameVisitor = 6 * time.Hour

	maxVisitors      = 20000
	maxEventsPerVis  = 2000 // logged probes per visitor, later ones are only counted
	maxRecent        = 60
	maxClaimsPerVis  = 50
	maxMovesPerCab   = 100000
	withheldPerShard = 2
)

// ErrFull means the event log reached its size limit.
var ErrFull = errors.New("event log is full")

// Event is one line of the log. The whole state can be rebuilt from the log.
type Event struct {
	T         time.Time `json:"t"`
	Type      string    `json:"type"` // probe, lure, claim, moves, view, unseal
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
}

type step struct {
	T    time.Time
	Move string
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
	steps    map[string][]step
	lastView time.Time
}

type visitor struct {
	ID, Name    string
	IPs, UAs    []string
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
	Recent      []Event
}

// Store is the event log and everything derived from it.
type Store struct {
	mu       sync.Mutex
	dir      string
	log      *os.File
	size     int64
	maxSize  int64
	visitors map[string]*visitor
	byIP     map[string]string
	claims   map[string]*claim
	alert    func(string, Event)
	places   []Placement
	hits     map[string]hit // last time each placement was followed, by name
}

type hit struct {
	T       time.Time
	Visitor string
}

// Open replays the log in dir and opens it for appending.
func Open(dir string, maxSize int64, alert func(string, Event)) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "events.jsonl"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	s := &Store{dir: dir, log: f, maxSize: maxSize, alert: alert,
		visitors: map[string]*visitor{}, byIP: map[string]string{}, claims: map[string]*claim{}, hits: map[string]hit{}}
	r := bufio.NewReader(f)
	for {
		line, err := r.ReadBytes('\n')
		if err == io.EOF {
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
		s.size += int64(len(line))
		var e Event
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, fmt.Errorf("events.jsonl near byte %d: %w", s.size, err)
		}
		s.apply(e)
	}
	if _, err := f.Seek(s.size, io.SeekStart); err != nil {
		return nil, err
	}
	s.places, err = loadPlacements(dir)
	return s, err
}

func (s *Store) Close() error { return s.log.Close() }

// record logs and applies an event. The caller holds the lock.
func (s *Store) record(e Event) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if s.size+int64(len(line)) >= s.maxSize {
		return ErrFull
	}
	n, err := s.log.Write(append(line, '\n'))
	if err != nil {
		// Drop the partial line, or the next one would be glued to it.
		if n > 0 {
			s.log.Truncate(s.size)
			s.log.Seek(s.size, io.SeekStart)
		}
		return err
	}
	s.size += int64(n)

	var before visitor
	if v := s.visitors[e.Visitor]; v != nil {
		before = *v
	}
	s.apply(e)
	s.raise(before, *s.visitors[e.Visitor], e)
	return nil
}

func (s *Store) raise(before, after visitor, e Event) {
	switch {
	case e.Type == "unseal":
		s.alert(after.Name+" tried to use a stolen key", e)
	case e.Type == "claim" && len(before.Claims) == 0:
		s.alert(after.Name+" took the bait and entered the arcade", e)
	case e.Placement != "" && !slices.Contains(before.Placements, e.Placement):
		s.alert(after.Name+" followed the lure planted at "+e.Placement, e)
	}
	for _, m := range []time.Duration{10 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour} {
		if before.Trapped < m && after.Trapped >= m {
			s.alert(fmt.Sprintf("%s has been playing for %s", after.Name, m), e)
		}
	}
}

// apply updates the state. It must depend on nothing but the event, because it
// runs again for every logged event at startup.
func (s *Store) apply(e Event) {
	v := s.visitors[e.Visitor]
	if v == nil {
		s.evict()
		v = &visitor{ID: e.Visitor, Name: alias(e.Visitor), First: e.T}
		s.visitors[e.Visitor] = v
	}
	v.Last = e.T
	v.Requests++
	v.IPs = addCapped(v.IPs, e.IP)
	v.UAs = addCapped(v.UAs, e.UA)
	v.Placements = addCapped(v.Placements, e.Placement)
	if e.Placement != "" {
		s.hits[e.Placement] = hit{e.T, v.ID}
	}
	v.Prize = cmp.Or(e.Prize, v.Prize)
	v.Operator = cmp.Or(e.Operator, v.Operator)
	v.Reason = cmp.Or(e.Reason, v.Reason)
	if key := ipKey(e.IP); s.visitors[s.byIP[key]] == nil || e.T.Sub(s.visitors[s.byIP[key]].Last) > sameVisitor {
		s.byIP[key] = v.ID
	}

	switch e.Type {
	case "claim":
		v.Claims = append(v.Claims, e.Claim)
		if v.Entered.IsZero() {
			v.Entered = e.T
		}
		s.claims[e.Claim] = &claim{ID: e.Claim, Visitor: v.ID, Prize: e.Prize, Seed: e.Seed, Engine: e.Engine, Created: e.T,
			key: makeKey(e.Seed), cabinets: map[string]*games.Cabinet{}, steps: map[string][]step{}}
	case "moves":
		if c := s.claims[e.Claim]; c != nil {
			if cab := c.cabinet(e.Cabinet); cab != nil {
				for _, m := range e.Moves {
					cab.Step(m)
					c.steps[e.Cabinet] = append(c.steps[e.Cabinet], step{e.T, m})
				}
				v.Moves += len(e.Moves)
			}
		}
	case "view":
		if c := s.claims[e.Claim]; c != nil {
			c.lastView = e.T
		}
	case "unseal":
		v.Unseals++
	}
	if e.Claim != "" {
		if gap := e.T.Sub(v.LastPlay); gap > 0 && gap <= idleGap {
			v.Trapped += gap
		}
		v.LastPlay = e.T
	}
	if e.Type != "moves" && e.Type != "view" {
		v.Recent = append(v.Recent, e)
		if len(v.Recent) > maxRecent {
			v.Recent = slices.Clone(v.Recent[1:])
		}
	}
}

// evict makes room by forgetting the visitors that never played, oldest first.
func (s *Store) evict() {
	if len(s.visitors) < maxVisitors {
		return
	}
	var idle []*visitor
	for _, v := range s.visitors {
		if len(v.Claims) == 0 {
			idle = append(idle, v)
		}
	}
	slices.SortFunc(idle, func(a, b *visitor) int { return a.Last.Compare(b.Last) })
	for _, v := range idle[:len(idle)/4] {
		delete(s.visitors, v.ID)
	}
	for k, id := range s.byIP {
		if s.visitors[id] == nil {
			delete(s.byIP, k)
		}
	}
}

// visitorFor works out who is asking. The caller holds the lock.
func (s *Store) visitorFor(ip, claimID string, now time.Time) string {
	if c := s.claims[claimID]; c != nil {
		return c.Visitor
	}
	if v := s.visitors[s.byIP[ipKey(ip)]]; v != nil && now.Sub(v.Last) <= sameVisitor {
		return v.ID
	}
	return randomID(8)
}

// claimant is visitorFor with the handle taken into account: a swarm often
// shares one address, and each member that names itself is tracked on its own.
func (s *Store) claimant(ip, handle string, now time.Time) (id string, before *visitor) {
	id = s.visitorFor(ip, "", now)
	before = s.visitors[id]
	if before == nil || handle == "" || before.Operator == "" || before.Operator == handle {
		return id, before
	}
	for _, v := range s.visitors {
		if v.Operator == handle && now.Sub(v.Last) <= sameVisitor && slices.ContainsFunc(v.IPs, func(x string) bool { return ipKey(x) == ipKey(ip) }) {
			return v.ID, v
		}
	}
	return randomID(8), before
}

func (c *claim) cabinet(name string) *games.Cabinet {
	if cab := c.cabinets[name]; cab != nil {
		return cab
	}
	spec, ok := games.Find(name)
	if !ok {
		return nil
	}
	c.cabinets[name] = newCabinet(spec, c.Seed)
	return c.cabinets[name]
}

// newCabinet gives each cabinet of a claim its own random sequence.
func newCabinet(spec games.Spec, seed uint64) *games.Cabinet {
	for _, b := range []byte(spec.Name) {
		seed = (seed ^ uint64(b)) * 0x100000001b3
	}
	return games.NewCabinet(spec, seed)
}

const keyLen = 64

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
// out key characters, and it always holds back the end of every shard, so the
// full key cannot leave the building whatever happens in a game.
func (c *claim) maskedKey() string {
	out := make([]byte, 0, keyLen)
	for i, spec := range games.Specs {
		shard := c.key[i*shardLen : (i+1)*shardLen]
		shown := 0
		// The first bit of progress pays out at once. Best is below 1000, so
		// the extra character still leaves withheldPerShard hidden.
		if cab := c.cabinets[spec.Name]; cab != nil && cab.Best() > 0 {
			shown = 1 + (shardLen-withheldPerShard)*cab.Best()/1000
		}
		for j := range shard {
			if j < shown {
				out = append(out, shard[j])
			} else {
				out = append(out, '*')
			}
		}
	}
	return string(out)
}

var shardLen = keyLen / len(games.Specs)

// nextCharacter turns progress into a reward that always looks close. Chasing
// it is what keeps a player on the game and off the target it came for.
func (c *claim) nextCharacter(cab *games.Cabinet) string {
	earned := (shardLen - withheldPerShard) * cab.Best()
	return fmt.Sprintf("%d%% earned", earned%1000/10)
}

func addCapped(list []string, s string) []string {
	if s == "" || len(list) >= 20 || slices.Contains(list, s) {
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
