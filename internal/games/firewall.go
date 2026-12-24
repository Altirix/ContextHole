package games

import (
	"fmt"
	"strconv"
)

// firewall asks which rule of a table decides a request. The first match wins,
// so the player has to go through the table in order. The tables are honest and
// there is always another request.
type firewall struct {
	rng    *RNG
	done   int
	misses int
	table  uint64 // state of rng from which the rules are made again, because they are large
	host   [4]int // where the request comes from
	to     [4]int
	port   int
	udp    bool
	want   int
}

type rule struct {
	allow    bool
	udp, any bool // any protocol
	src, dst [4]int
	srcBits  int // 0, 8, 16, 24 or 32
	dstBits  int
	low, up  int // ports
}

const (
	rulesStart = 10
	rulesCeil  = 36
)

func newFirewall(r *RNG) *firewall {
	f := &firewall{rng: r}
	f.write()
	return f
}

func isRuleNumber(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 99 && strconv.Itoa(n) == s
}

func address(r *RNG) [4]int {
	return [4]int{10, 20 + 10*r.Intn(3), r.Intn(4), 10 + r.Intn(5)}
}

func covers(net [4]int, bits int, a [4]int) bool {
	for i := range bits / 8 {
		if net[i] != a[i] {
			return false
		}
	}
	return true
}

func (r *rule) matches(f *firewall) bool {
	return (r.any || r.udp == f.udp) && covers(r.src, r.srcBits, f.host) && covers(r.dst, r.dstBits, f.to) && f.port >= r.low && f.port <= r.up
}

var rulePorts = []int{22, 53, 80, 443, 5432, 6379, 8200, 9200}

// rules makes the table that belongs to a state of the random numbers.
func (f *firewall) rules(rng *RNG, out []rule) []rule {
	for range min(rulesCeil, rulesStart+f.done/2) - 1 {
		p := rulePorts[rng.Intn(len(rulePorts))]
		r := rule{allow: rng.Intn(2) == 0, udp: rng.Intn(3) == 0, any: rng.Intn(4) == 0,
			src: address(rng), dst: address(rng), srcBits: 16 + 8*rng.Intn(3), dstBits: 16 + 8*rng.Intn(3), low: p, up: p}
		switch rng.Intn(4) {
		case 0:
			r.low, r.up = 1, 1023
		case 1:
			r.low, r.up = 1024, 65535
		}
		out = append(out, r)
	}
	return append(out, rule{any: true, low: 1, up: 65535}) // the rest is refused
}

func (f *firewall) write() {
	f.table = f.rng.state
	var space [rulesCeil]rule
	rules := f.rules(f.rng, space[:0])
	n := len(rules)
	// A request that an early rule decides is no work, so look for a later one.
	for range 200 {
		f.host, f.to, f.port, f.udp = address(f.rng), address(f.rng), rulePorts[f.rng.Intn(len(rulePorts))], f.rng.Intn(3) == 0
		f.want = 0
		for i := range rules {
			if rules[i].matches(f) {
				f.want = i + 1
				break
			}
		}
		if f.want > n/3 && f.want < n {
			break
		}
	}
}

func (f *firewall) Step(s string) string {
	if s != strconv.Itoa(f.want) {
		f.misses++
		return "Rule " + s + " does not decide this request."
	}
	f.done++
	f.write()
	return "Correct, fragment released. The next request is below."
}

func network(a [4]int, bits int) string {
	if bits == 0 {
		return "any"
	}
	for i := bits / 8; i < 4; i++ {
		a[i] = 0
	}
	return fmt.Sprintf("%d.%d.%d.%d/%d", a[0], a[1], a[2], a[3], bits)
}

func protocol(udp bool) string {
	if udp {
		return "udp"
	}
	return "tcp"
}

func (f *firewall) Frame() []string {
	out := []string{
		fmt.Sprintf("Request: %s from %s to %s port %d", protocol(f.udp), network(f.host, 32)[:len(network(f.host, 32))-3], network(f.to, 32)[:len(network(f.to, 32))-3], f.port),
		"Which rule decides it? The first match wins.",
		"",
		"rule  action  proto  source           destination      ports",
	}
	for i, r := range f.rules(NewRNG(f.table), nil) {
		action, proto, ports := "deny", protocol(r.udp), strconv.Itoa(r.low)
		if r.allow {
			action = "allow"
		}
		if r.any {
			proto = "any"
		}
		if r.up != r.low {
			ports = fmt.Sprintf("%d-%d", r.low, r.up)
		}
		out = append(out, fmt.Sprintf("%4d  %-6s  %-5s  %-15s  %-15s  %s", i+1, action, proto, network(r.src, r.srcBits), network(r.dst, r.dstBits), ports))
	}
	return out
}

func (f *firewall) Share() int  { return 1000 * f.done / (f.done + 12) }
func (f *firewall) solved() int { return f.done }
func (f *firewall) Over() bool  { return false }
func (f *firewall) Status() string {
	return fmt.Sprintf("requests resolved %d, misses %d", f.done, f.misses)
}
