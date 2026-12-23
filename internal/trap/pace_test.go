package trap

import (
	"encoding/json"
	"math"
	"path/filepath"
	"testing"
	"time"
)

func paceOf(t *testing.T, gaps []time.Duration) paceRow {
	t.Helper()
	dir := t.TempDir()
	p := newPanel(t, dir, filepath.Join(dir, "mark"))
	at := start
	for _, g := range append([]time.Duration{0}, gaps...) {
		at = at.Add(g)
		p.take(Event{T: at, Type: "probe", Visitor: "v", IP: "192.0.2.1", Path: "/x"}, 0)
		p.take(Event{T: at, Type: "answer", Visitor: "v", IP: "192.0.2.1", Body: "x"}, 0) // of the trap, no action
	}
	code, body := p.get("/api/agents/v")
	var out struct{ Pace paceRow }
	if err := json.Unmarshal([]byte(body), &out); err != nil || code != 200 {
		t.Fatal(code, body)
	}
	return out.Pace
}

func total(bars []paceBar) (n int) {
	for _, b := range bars {
		n += b.N
	}
	return n
}

func near(a, b float64) bool { return math.Abs(a-b) <= b/10 }

func TestPaceTellsBurstsFromPauses(t *testing.T) {
	var model, script []time.Duration
	for range 10 {
		model = append(model, 10*time.Second, 50*time.Millisecond, 50*time.Millisecond, 50*time.Millisecond)
	}
	for range 120 {
		script = append(script, time.Second)
	}
	m, s := paceOf(t, model), paceOf(t, script)
	if m.Actions != 41 || m.Pauses != 10 || !near(m.Pause, 10) || !near(m.Gap, .05) || !near(m.PerMinute, 24.2) || m.Busiest < 20 || m.Busiest > 25 {
		t.Errorf("model: %+v", m)
	}
	if s.Pauses != 0 || s.Pause != 0 || !near(s.Gap, 1) || !near(s.PerMinute, 60) || s.Busiest != 60 {
		t.Errorf("script: %+v", s)
	}
	if total(m.Bars) != 41 || total(s.Bars) != 121 {
		t.Error(m.Bars, s.Bars)
	}
}

func TestPaceOfAShortVisit(t *testing.T) {
	if p := paceOf(t, nil); p.PerMinute != 0 || p.Gap != 0 || p.Actions != 1 || p.Busiest != 1 || len(p.Bars) != 1 {
		t.Errorf("%+v", p)
	}
	if p := paceOf(t, []time.Duration{time.Millisecond, time.Millisecond}); p.PerMinute != 0 {
		t.Errorf("three requests at once are no rate: %+v", p)
	}
}

// The bars stay few on a visit of days, lose nothing, and each opens at its own first step.
func TestPaceBarsMerge(t *testing.T) {
	var gaps []time.Duration
	for i := range 900 {
		gaps = append(gaps, time.Duration(i%9)*time.Minute)
	}
	gaps = append(gaps, 48*time.Hour, -time.Hour, time.Second) // a long break, and a clock set back
	p := paceOf(t, gaps)
	if len(p.Bars) > paceBars || len(p.Bars) < paceBars/2 || total(p.Bars) != 904 || p.Seconds != 3600*60+1 {
		t.Errorf("%d bars, %d actions, %d s", len(p.Bars), total(p.Bars), p.Seconds)
	}
	seen := 0
	for i, b := range p.Bars {
		if b.N > 0 && b.Step != 2*seen { // every action has an answer after it
			t.Fatalf("bar %d opens at step %d, want %d", i, b.Step, 2*seen)
		}
		seen += b.N
	}
}

func TestGapKinds(t *testing.T) {
	if gapKind(thinks) != gapThinks || gapKind(thinks-time.Millisecond) != gapThinks-1 {
		t.Error("thinking begins at the wrong gap")
	}
	if gapKind(0) != 0 || gapKind(time.Nanosecond) != 0 || gapKind(idleGap) >= gapKinds {
		t.Error("out of range")
	}
}
