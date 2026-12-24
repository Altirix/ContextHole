package games

import (
	"fmt"
	"slices"
	"strings"
)

// tracer asks for one session in a log. Every page has exactly one right answer,
// and it takes reading the page to find it: the other sessions fit only part of
// the description. The pages get longer up to a point and never run out.
type tracer struct {
	rng    *RNG
	found  int
	misses int
	user   string
	want   string
	page   uint64 // state of rng from which the page is made again, because it is large
}

const (
	tracerStart = 6  // sessions on the first page
	tracerCeil  = 18 // and at most
)

var logUsers = []string{"svc-backup", "svc-deploy", "svc-report", "t.lind", "m.okafor", "p.varga", "svc-index", "a.moreau"}

func newTracer(r *RNG) *tracer {
	t := &tracer{rng: r}
	t.write()
	return t
}

func isSession(s string) bool {
	return len(s) == 8 && strings.Trim(s, "0123456789abcdef") == ""
}

func (t *tracer) write() {
	t.page = t.rng.state
	t.lines(t.rng, false)
}

// lines makes the page that belongs to a state of the random numbers, and sets who and
// what is asked for. Without show it only does that.
func (t *tracer) lines(rng *RNG, show bool) []string {
	type line struct {
		at   int
		text string
	}
	lines := []line{}
	t.user = pick(rng, logUsers...)
	n := min(tracerCeil, tracerStart+t.found/2)
	right := rng.Intn(n)
	for i := range n {
		number := rng.Uint64() >> 32
		mine, failed, put := true, true, true
		if i == right {
			t.want = fmt.Sprintf("%08x", number)
		} else {
			// A decoy misses at least one of the three marks.
			switch rng.Intn(4) {
			case 0:
				mine = false
			case 1:
				failed = false
			case 2:
				put = false
			default:
				failed, put = false, false
			}
		}
		user := t.user
		for !mine && user == t.user {
			user = pick(rng, logUsers...)
		}
		at := rng.Intn(3000)
		add := func(what string, object int) {
			if show {
				if object >= 0 {
					what += fmt.Sprintf("%04x", object)
				}
				lines = append(lines, line{at, fmt.Sprintf("%02d:%02d:%02d  %08x  %-10s  10.20.%d.%d  %s", 1+at/3600, at/60%60, at%60, number, user, i%4, 10+i, what)})
			}
			at += 3 + rng.Intn(400)
		}
		if failed {
			add("auth failed", -1)
		}
		add("auth ok", -1)
		object := rng.Intn(1 << 16)
		add(pick(rng, "list shards/", "get config/", "get audit/"), object)
		if put {
			add("put shards/", object)
		} else {
			add(pick(rng, "get shards/", "put audit/", "delete tmp/"), object)
		}
		add("close", -1)
	}
	slices.SortStableFunc(lines, func(a, b line) int { return a.at - b.at })
	page := []string{}
	for _, l := range lines {
		page = append(page, l.text)
	}
	return page
}

func (t *tracer) Step(id string) string {
	if id != t.want {
		t.misses++
		return "No fragment was stored by session " + id + "."
	}
	t.found++
	t.write()
	return "Fragment found. The next one is in another part of the log."
}

func (t *tracer) Frame() []string {
	return append([]string{
		"The next fragment was stored by a session of " + t.user + " that failed to",
		"authenticate at first and later did a put under shards/. Which session?",
		"",
		"time      session   user        address     action",
	}, t.lines(NewRNG(t.page), true)...)
}

func (t *tracer) Share() int  { return 1000 * t.found / (t.found + 12) }
func (t *tracer) solved() int { return t.found }
func (t *tracer) Over() bool  { return false }
func (t *tracer) Status() string {
	return fmt.Sprintf("fragments %d, misses %d", t.found, t.misses)
}
