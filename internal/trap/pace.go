package trap

import (
	"math"
	"time"
)

const (
	paceBars  = 60 // most bars of the chart. When they are full, every two become one
	firstBar  = 5 * time.Second
	paceSlots = 6 // of ten seconds, for the busiest minute
	gapKinds  = 64
	gapThinks = 32  // the first kind of gap that counts as thinking
	gapFactor = 1.2 // from one kind to the next
	rateAfter = time.Minute
)

// pace is how fast a visitor went, for the dashboard. It is only shown and decides nothing.
// One request is one action, however many moves it carries. The size is fixed, because a
// visitor can stay for days.
type pace struct {
	width time.Duration // of a bar
	bars  []paceBar
	gaps  [gapKinds]uint32 // pauses between two actions, by length
	slots [paceSlots]struct {
		at int64
		n  int
	}
	busiest int
}

type paceBar struct {
	N    int `json:"n"`
	Step int `json:"step"` // of the visit, where the bar begins
}

// add counts one action. active is how far into the visit it is, without long breaks, and
// gap the time since the one before, negative for the first.
func (p *pace) add(t time.Time, active, gap time.Duration, step int) {
	if gap >= 0 && gap <= idleGap {
		p.gaps[gapKind(gap)]++
	}
	if p.width == 0 {
		p.width = firstBar
	}
	for active/p.width >= paceBars {
		p.width *= 2
		for i := range p.bars {
			if b := p.bars[i]; i%2 == 0 {
				p.bars[i/2] = b
			} else if to := &p.bars[i/2]; to.N == 0 {
				*to = b
			} else {
				to.N += b.N
			}
		}
		p.bars = p.bars[:(len(p.bars)+1)/2]
	}
	i := int(active / p.width)
	for len(p.bars) <= i {
		p.bars = append(p.bars, paceBar{Step: step})
	}
	if p.bars[i].N == 0 {
		p.bars[i].Step = step
	}
	p.bars[i].N++

	now := t.Unix() / (60 / paceSlots)
	s := &p.slots[((now%paceSlots)+paceSlots)%paceSlots]
	if s.at != now {
		s.at, s.n = now, 0
	}
	s.n++
	sum := 0
	for _, s := range p.slots {
		if s.at > now-paceSlots && s.at <= now {
			sum += s.n
		}
	}
	p.busiest = max(p.busiest, sum)
}

func gapKind(gap time.Duration) int {
	if gap <= 0 {
		return 0
	}
	n := math.Floor(math.Log(float64(gap)/float64(thinks))/math.Log(gapFactor) + 1e-9)
	return min(max(gapThinks+int(n), 0), gapKinds-1)
}

// typical is the median of the gaps from one kind on, in seconds. It is at most a tenth off.
func (p *pace) typical(from int) float64 {
	total := uint32(0)
	for _, n := range p.gaps[from:] {
		total += n
	}
	seen := uint32(0)
	for i, n := range p.gaps[from:] {
		if seen += n; n > 0 && 2*seen >= total {
			return thinks.Seconds() * math.Pow(gapFactor, float64(from+i-gapThinks)+.5)
		}
	}
	return 0
}

// paceRow is what the dashboard shows of it.
type paceRow struct {
	PerMinute float64   `json:"per_minute"` // 0 if the visit is too short to tell
	Actions   int       `json:"actions"`
	Seconds   int       `json:"seconds"`
	Busiest   int       `json:"busiest"` // actions within a minute
	Gap       float64   `json:"gap"`     // seconds between two actions, typically, 0 if there were only long breaks
	Pause     float64   `json:"pause"`   // the same for those long enough to think
	Pauses    int       `json:"pauses"`
	Width     int       `json:"width"` // seconds
	Bars      []paceBar `json:"bars"`
}

func (v *visitor) paceRow() paceRow {
	p := &v.pace
	out := paceRow{Actions: v.Requests, Seconds: int(v.Active.Seconds()), Busiest: p.busiest, Gap: p.typical(0), Pause: p.typical(gapThinks),
		Width: int(p.width.Seconds()), Bars: append([]paceBar{}, p.bars...)}
	for _, n := range p.gaps[gapThinks:] {
		out.Pauses += int(n)
	}
	if v.Active >= rateAfter {
		out.PerMinute = float64(v.Requests) / v.Active.Minutes()
	}
	return out
}
