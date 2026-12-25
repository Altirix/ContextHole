package trap

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Altirix/ContextHole/internal/games"
)

var start = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func (r *rig) log(e Event) {
	r.t.Helper()
	if err := r.store.record(e); err != nil {
		r.t.Fatal(err)
	}
}

func TestKeyShowsExactlyWhatWasReleased(t *testing.T) {
	for seed := range uint64(50) {
		c := &claim{Seed: seed, key: makeKey(seed), cabinets: map[string]*games.Cabinet{}, bonus: map[string]int{}, head: handedOver}
		if got := c.released("pin-store"); got != handedOver {
			t.Fatalf("an untouched shard released %d", got)
		}
		// Shard by shard: work only, arcade only, both, nothing, and far past the end.
		want := make([]int, games.Work)
		for i := range want {
			work, arcade := pair(games.Specs[i].Name)
			want[i] = handedOver + firstReveal
			switch i {
			case 0:
				c.cabinet(work)
				c.bonus[work] = 2
				want[i] += 2
			case 1:
				c.cabinet(arcade)
				c.bonus[arcade] = 3
				want[i] += 3
			case 2:
				c.cabinet(work)
				c.cabinet(arcade)
			case 3:
				want[i] = handedOver
			case 4:
				c.cabinet(work)
				c.bonus[work] = keyLen
				want[i] = shardLen - withheldPerShard
			}
		}
		masked := c.maskedKey()
		if len(masked) != keyLen {
			t.Fatalf("%d characters", len(masked))
		}
		for i := range games.Work {
			part, whole := masked[i*shardLen:(i+1)*shardLen], c.key[i*shardLen:(i+1)*shardLen]
			if n := shardLen - strings.Count(part, "*"); n != want[i] || n != c.released(games.Specs[i].Name) {
				t.Fatalf("seed %d, shard %d shows %d characters instead of %d", seed, i, n, want[i])
			}
			for j := range part {
				if part[j] != '*' && part[j] != whole[j] {
					t.Fatalf("shard %d shows a character that is not in the key", i)
				}
			}
			if want[i] > 0 && part[c.revealOffset(i)] == '*' {
				t.Fatalf("shard %d does not start at its offset", i)
			}
		}
	}
}

func TestLogLimits(t *testing.T) {
	const size = 100_000
	fillUp := func(claim string, ip func(int) string) int64 {
		r := newRig(t, size)
		for i := range 5000 {
			err := r.store.record(Event{T: start, Type: "probe", Visitor: "v", Claim: claim, IP: ip(i)})
			if errors.Is(err, ErrFull) {
				return r.store.size
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		t.Fatal("the log never filled up")
		return 0
	}
	near := func(what string, got int64, want int64) {
		t.Helper()
		if got >= want || got < want-300 {
			t.Errorf("%s stopped at %d, the limit is %d", what, got, want)
		}
	}
	many := func(i int) string { return fmt.Sprintf("198.51.%d.%d", i/250, i%250) }
	used := fillUp("", many)
	near("probes", used, size/10*9)
	used = fillUp("c", many)
	near("players", used, size)
	used = fillUp("c", func(int) string { return "192.0.2.1" })
	near("one address", used, size/addressShare)
	used = fillUp("c", func(i int) string { return fmt.Sprintf("2001:db8:1:%x::%x", i, i) })
	near("one IPv6 customer", used, size/addressShare)
	if budgetKey("2001:db8:1::1") == budgetKey("2001:db8:2::1") || budgetKey("192.0.2.1") != "192.0.2.1" {
		t.Error("addresses of different owners share a budget")
	}
}

func TestLogAlmostFullAlertsOnce(t *testing.T) {
	r := newRig(t, 100_000)
	at := int64(0)
	for i := range 5000 {
		if r.store.record(Event{T: start, Type: "probe", Visitor: "v", IP: fmt.Sprint(i)}) != nil {
			break
		}
		if at == 0 && len(r.alerts) > 0 {
			at = r.store.size
		}
	}
	if len(r.alerts) != 1 || at <= 80_000 || at > 80_300 {
		t.Fatalf("%q, first at %d", r.alerts, at)
	}
}

func TestBudgetSurvivesForgettingLightUsers(t *testing.T) {
	r := newRig(t, 1_000_000)
	for i := range 100_001 {
		r.store.spent[fmt.Sprint(i)] = 1
	}
	r.store.spent["heavy"] = 50_000
	r.store.charge("new", 10)
	if len(r.store.spent) != 2 || r.store.spent["heavy"] != 50_000 || r.store.spent["new"] != 10 {
		t.Fatalf("%d addresses left, heavy at %d", len(r.store.spent), r.store.spent["heavy"])
	}
}

func TestLineCutShortByACrash(t *testing.T) {
	dir := t.TempDir()
	open := func() *Store {
		st, err := Open(dir, 1<<20, nil)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	st := open()
	if err := st.record(Event{T: start, Type: "probe", Visitor: "a", IP: "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	whole, spent := st.size, st.spent["192.0.2.1"]
	_, _ = st.log.WriteString(`{"t":"2026-01-01T`)
	must(t, st.Close())
	st = open()
	if info, _ := os.Stat(filepath.Join(dir, "events.jsonl")); st.size != whole || info.Size() != whole || st.spent["192.0.2.1"] != spent {
		t.Fatalf("size %d, file %d, want %d", st.size, info.Size(), whole)
	}
	if err := st.record(Event{T: start, Type: "probe", Visitor: "b", IP: "192.0.2.2"}); err != nil {
		t.Fatal(err)
	}
	must(t, st.Close())
	st = open()
	defer shut(st)
	if len(st.visitors) != 2 || st.visitors["a"].Requests != 1 {
		t.Fatalf("%d visitors after a restart", len(st.visitors))
	}
}

func TestEvictionKeepsPlayers(t *testing.T) {
	r := newRig(t, 1<<20)
	s := r.store
	add := func(id string, claims ...string) {
		s.visitors[id] = &visitor{ID: id, Claims: claims, Last: start.Add(time.Duration(len(s.visitors)) * time.Second)}
		s.byIP[id] = id
		for _, c := range claims {
			s.claims[c] = &claim{ID: c, Visitor: id}
		}
	}
	add("player", "c1")
	for i := range maxVisitors - 2 {
		add(fmt.Sprintf("p%05d", i))
	}
	r.log(Event{T: start, Type: "probe", Visitor: "x1", IP: "192.0.2.1"})
	if len(s.visitors) != maxVisitors {
		t.Fatalf("evicted before it was full: %d", len(s.visitors))
	}
	s.visitors["x1"].Last = start.Add(24 * time.Hour)
	r.log(Event{T: start, Type: "probe", Visitor: "x2", IP: "192.0.2.2"})
	if want := maxVisitors - (maxVisitors-1)/4 + 1; len(s.visitors) != want {
		t.Fatalf("%d visitors left, want %d", len(s.visitors), want)
	}
	if s.visitors["player"] == nil || s.claims["c1"] == nil || s.byIP["player"] == "" {
		t.Error("a player was forgotten before those who never played")
	}
	if s.visitors["p00000"] != nil || s.byIP["p00000"] != "" || s.visitors[fmt.Sprintf("p%05d", maxVisitors-3)] == nil {
		t.Error("the oldest visitors were not the ones to go")
	}

	// With nearly only players, those held for the shortest time go, with their claims.
	clear(s.visitors)
	clear(s.byIP)
	for i := range maxVisitors {
		id := fmt.Sprintf("p%05d", i)
		add(id, "c"+id)
		s.visitors[id].Trapped = time.Duration(maxVisitors-i) * time.Second
	}
	s.evict("")
	if last := fmt.Sprintf("p%05d", maxVisitors-1); len(s.visitors) != maxVisitors/4*3 || s.visitors["p00000"] == nil || s.visitors[last] != nil || s.claims["c"+last] != nil {
		t.Errorf("%d players left", len(s.visitors))
	}
}

func TestEachAlertGoesOutOnce(t *testing.T) {
	r := newRig(t, 1<<20)
	step := func(want string, e Event) {
		t.Helper()
		r.alerts = nil
		e.Visitor, e.IP = "v", "192.0.2.1"
		r.log(e)
		if got := strings.Join(r.alerts, "|"); want == "" && got != "" || !strings.Contains(got, want) || len(r.alerts) > 1 {
			t.Fatalf("%+v: alerts %q, want %q", e, got, want)
		}
	}
	at := func(d time.Duration) time.Time { return start.Add(d) }
	step("", Event{T: at(0), Type: "probe"})
	step("followed a planted lure", Event{T: at(0), Type: "lure", Placement: "web-01"})
	step("", Event{T: at(0), Type: "lure", Placement: "web-01"})
	step("followed a planted lure", Event{T: at(0), Type: "lure", Placement: "web-02"})
	step("signed in to the fake database", Event{T: at(0), Type: "login", Grant: "database"})
	step("", Event{T: at(0), Type: "login", Grant: "database"})
	step("entered the arcade", Event{T: at(0), Type: "claim", Claim: "c", Seed: 1})
	step("", Event{T: at(0), Type: "view", Claim: "c"})
	step("tried to use a stolen key", Event{T: at(0), Type: "unseal", Claim: "c"})
	step("", Event{T: at(0), Type: "unseal", Claim: "c"})
	step("given the standby login", Event{T: at(0), Type: "unseal", Claim: "c", Grant: "standby"})
	step("canary AWS key", Event{T: at(0), Type: "standby", Grant: "canary"})
	step("", Event{T: at(idleGap - time.Second), Type: "view", Claim: "c"})
	step("playing for 10m0s", Event{T: at(idleGap), Type: "view", Claim: "c"})
	step("", Event{T: at(idleGap + time.Second), Type: "view", Claim: "c"})
	// A pause of exactly idleGap still counts, a longer one does not.
	was := r.store.visitors["v"].Trapped
	step("", Event{T: at(2*idleGap + time.Second), Type: "view", Claim: "c"})
	step("", Event{T: at(3*idleGap + 2*time.Second), Type: "view", Claim: "c"})
	if got := r.store.visitors["v"].Trapped - was; got != idleGap {
		t.Fatalf("counted %s", got)
	}
}

func TestSameAddressIsTheSameVisitorForAWhile(t *testing.T) {
	r := newRig(t, 1<<20)
	r.log(Event{T: start, Type: "probe", Visitor: "v", IP: "192.0.2.1"})
	if r.store.visitorFor("192.0.2.1", start.Add(sameVisitor)) != "v" || r.store.visitorFor("192.0.2.1", start.Add(sameVisitor+1)) == "v" {
		t.Error("the time limit is off")
	}
	// Another visitor takes the address over only after that time.
	r.log(Event{T: start.Add(time.Hour), Type: "probe", Visitor: "w", IP: "192.0.2.1"})
	if r.store.byIP[ipKey("192.0.2.1")] != "v" {
		t.Error("the address changed hands too early")
	}
	r.log(Event{T: start.Add(sameVisitor + time.Second), Type: "probe", Visitor: "w", IP: "192.0.2.1"})
	if r.store.byIP[ipKey("192.0.2.1")] != "w" {
		t.Error("the address never changed hands")
	}
}

func TestMadeUpHandlesAreCapped(t *testing.T) {
	r := newRig(t, 1<<20)
	ids := map[string]string{}
	for i := range maxAgentsPerAddr + 10 {
		h := fmt.Sprintf("bot%d", i)
		id, _ := r.store.claimant("192.0.2.1", h, start)
		if i >= maxAgentsPerAddr {
			if r.store.visitors[id] == nil {
				t.Fatalf("handle %d got a visitor of its own", i)
			}
			continue
		}
		if r.store.visitors[id] != nil {
			t.Fatalf("handle %d was taken for another agent", i)
		}
		ids[h] = id
		r.log(Event{T: start, Type: "claim", Visitor: id, Claim: h, IP: "192.0.2.1", Operator: h})
	}
	for h, id := range ids {
		if got, _ := r.store.claimant("192.0.2.1", h, start); got != id {
			t.Fatalf("%s came back as somebody else", h)
		}
	}
	// Handles seen elsewhere do not count here.
	r.log(Event{T: start, Type: "claim", Visitor: "far", Claim: "far", IP: "203.0.113.9", Operator: "far"})
	if got, _ := r.store.claimant("192.0.2.1", "far", start); got == "far" {
		t.Error("an agent at another address was mixed up with this one")
	}
}

func TestLatestEventsAreCapped(t *testing.T) {
	r := newRig(t, 1<<20)
	r.store.follows = true
	for i := range 2 * maxLatest {
		r.log(Event{T: start, Type: "probe", Visitor: "v", IP: "192.0.2.1", Path: fmt.Sprint("/", i)})
		r.log(Event{T: start, Type: "view", Visitor: "v", IP: "192.0.2.1"})
	}
	if l := r.store.latest; len(l) != maxLatest || l[0].Path != "/100" || l[maxLatest-1].Path != "/199" {
		t.Fatalf("%d events", len(l))
	}
	list := []string{}
	for i := range 40 {
		list = addCapped(list, fmt.Sprint(i))
	}
	if len(list) != 20 || !slices.Equal(addCapped(list[:2], "1"), []string{"0", "1"}) {
		t.Fatalf("%v", list)
	}
}

func TestTemperThresholds(t *testing.T) {
	judged := func(batches, tries, wins int) *temper {
		m := &temper{}
		for i := range batches {
			n, w := 0, 0
			if i == batches-1 {
				n, w = tries, wins
			}
			m.judge(false, n, w)
		}
		return m
	}
	for _, x := range []struct{ batches, tries, wins, offered int }{
		{keenBatches, keenTries, 0, 1},
		{keenBatches - 1, keenTries, 0, 0},
		{keenBatches, keenTries - 1, 0, 0},
		{keenBatches, 2*keenMisses + 25, 3, 0}, // exactly keenMisses tries a win is a thinker
		{keenBatches, 3*keenMisses + 1, 3, 1},
	} {
		if m := judged(x.batches, x.tries, x.wins); m.offered != x.offered {
			t.Errorf("%+v: offered %d", x, m.offered)
		}
	}
	m := judged(keenBatches, keenTries, 0)
	m.judge(false, ignoreLimit-1, 0)
	if m.offered != 1 || m.String() != "Weak player, arcade game on offer" {
		t.Fatalf("withdrawn too early: %+v", m)
	}
	m.judge(false, 1, 0)
	if m.offered != 0 {
		t.Fatal("an ignored offer stayed")
	}
	if s := judged(keenBatches, keenTries, keenTries).String(); !strings.HasPrefix(s, "Careful") {
		t.Error(s)
	}
	if s := judged(1, keenTries-1, 0).String(); !strings.HasPrefix(s, "Not clear") {
		t.Error(s)
	}
	m = &temper{offered: 1}
	m.judge(true, keenPlays, 0)
	if m.offered != 2 || m.String() != "Plays arcade games" {
		t.Errorf("%+v", m)
	}
}

func TestPlacesOfForgottenMovesAreGivenBack(t *testing.T) {
	p := newPanel(t, t.TempDir(), os.DevNull)
	p.take(Event{T: start, Type: "claim", Claim: "c", Seed: 1, Visitor: "player", IP: "192.0.2.1"}, 0)
	for range 50 {
		p.take(Event{T: start, Type: "moves", Claim: "c", Cabinet: "pin-store", Moves: []string{"1234"}, Visitor: "player", IP: "192.0.2.1"}, 0)
	}
	for i := range maxVisitors { // everybody has a claim, so the player goes too
		id := fmt.Sprint("x", i)
		p.take(Event{T: start.Add(time.Minute), Type: "claim", Claim: id, Seed: 1, Visitor: id, IP: "192.0.2.2"}, 0)
	}
	have := 0
	for _, v := range p.visitors {
		have += len(v.at)
	}
	for _, c := range p.claims {
		for _, x := range c.tracks {
			have += len(x.at)
		}
	}
	if p.visitors["player"] != nil || p.indexed != have {
		t.Errorf("player still there: %v, %d places are counted and %d are kept", p.visitors["player"] != nil, p.indexed, have)
	}
}

func TestExpireKeepsEditionAndOpening(t *testing.T) {
	for _, copied := range []bool{false, true} {
		r := newRig(t, 1<<22)
		now := time.Now().UTC()
		write := func(days int) {
			if err := r.store.record(Event{T: now.AddDate(0, 0, days), Type: "probe", Visitor: "v", IP: "192.0.2.1", Path: "/x"}); err != nil {
				t.Fatal(err)
			}
		}
		write(-100)
		write(-99) // only this one can go
		write(-1)
		write(0)
		if got := r.store.visitors["v"].Edition; got != Edition {
			t.Fatal(got)
		}
		if copied {
			if err := ExpireCopy(r.dir, 90*24*time.Hour, now); err != nil {
				t.Fatal(err)
			}
		} else if n, err := r.store.Expire(now.AddDate(0, 0, -90)); n != 1 || err != nil {
			t.Fatal(n, err)
		}
		p := newPanel(t, r.dir, filepath.Join(t.TempDir(), "mark"))
		p.catchUp()
		if got := p.visitors["v"].Edition; got != Edition {
			t.Errorf("copy %v: the dashboard says edition %d, the trap gave it %d", copied, got, Edition)
		}
	}
}

func TestExpiredHeadersAreLoggedAgain(t *testing.T) {
	r := newRig(t, 1<<22)
	now := time.Now().UTC()
	write := func(at time.Time) {
		if err := r.store.record(Event{T: at, Type: "probe", Visitor: "v", IP: "192.0.2.1", Path: "/x", Headers: []string{"Accept: a"}, Print: "ja4 x"}); err != nil {
			t.Fatal(err)
		}
	}
	r.log(Event{T: now.AddDate(0, 0, -101), Type: "probe", Visitor: "v", IP: "192.0.2.1", Path: "/first"})
	write(now.AddDate(0, 0, -100))
	write(now.AddDate(0, 0, -1))
	if n, err := r.store.Expire(now.AddDate(0, 0, -90)); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	write(now)
	if log := r.logged(); !slices.ContainsFunc(log, func(e Event) bool { return e.Headers != nil && e.Print != "" }) {
		t.Errorf("no line of the log has the headers or the fingerprint: %+v", log)
	}
}

func TestExpireChargesWhatCameMeanwhile(t *testing.T) {
	r := newRig(t, 1<<26)
	now := time.Now().UTC()
	for i := range 6000 {
		_ = r.store.record(Event{T: now.AddDate(0, 0, -100), Type: "probe", Visitor: fmt.Sprint("old", i%50), IP: fmt.Sprintf("198.51.100.%d", i%50), Path: "/" + strings.Repeat("o", 400)})
	}
	stop, done := make(chan bool), make(chan bool)
	go func() {
		defer close(done)
		for range 1500 {
			select {
			case <-stop:
				return
			default:
				r.srv.note(Event{T: time.Now().UTC(), Type: "probe", IP: "192.0.2.1", Path: "/new"})
			}
		}
	}()
	_, err := r.store.Expire(now.AddDate(0, 0, -90))
	close(stop)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	if got := r.store.spent["192.0.2.1"]; got != r.store.size {
		t.Errorf("the log has %d bytes of the only address in it, and %d are charged", r.store.size, got)
	}
}
