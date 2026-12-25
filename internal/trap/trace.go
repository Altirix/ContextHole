package trap

import (
	"cmp"
	"fmt"
	"hash/fnv"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// What else is known of a visitor, and what ties two of them together. The trap uses none
// of it: detection and scenarios go by what a visitor does.

func hash32(s string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s))
	return h.Sum32()
}

// brief leaves out of an event what the log already has for this visitor, or the headers
// would be most of the log.
func (v *visitor) brief(e *Event) {
	if v == nil {
		return
	}
	if len(e.Headers) > 0 && (len(v.sent) >= maxSent || slices.Contains(v.sent, hash32(strings.Join(e.Headers, "\n")))) {
		e.Headers = nil
	}
	if len(v.Prints) >= maxListed || slices.Contains(v.Prints, e.Print) {
		e.Print = ""
	}
	if e.Type == "moves" && slices.Contains(v.Ports, e.Port) {
		e.Port = 0 // there can be a million of these lines
	}
}

// met remembers what an event says about the client.
func (s *Store) met(v *visitor, e Event, at int64) {
	if e.Port != 0 && len(v.Ports) < maxListed && !slices.Contains(v.Ports, e.Port) {
		v.Ports = append(slices.Clone(v.Ports), e.Port)
	}
	v.Prints = addCapped(v.Prints, e.Print)
	if e.Type == "key" {
		v.SSHKeys = addCapped(v.SSHKeys, e.Body)
	}
	if len(e.Headers) > 0 && len(v.sent) < maxSent {
		v.sent = append(v.sent[:len(v.sent):len(v.sent)], hash32(strings.Join(e.Headers, "\n")))
		v.headersAt = at + 1
	}
	if s.follows && e.Type == "login" && len(e.Body) >= rarePassword && len(v.words) < maxListed && !knownPassword(e.Body) {
		h := fnv.New64a()
		_, _ = h.Write([]byte(e.Body))
		if n := h.Sum64(); !slices.Contains(v.words, n) {
			v.words = append(v.words, n)
		}
	}
}

const (
	rarePassword = 8  // characters, shorter ones are on every list
	fewVisitors  = 3  // a password or a client that more than these share says nothing
	maxAlike     = 20 // visitors shown
)

// knownPassword reports whether the bait or a list of weak ones has it.
func knownPassword(p string) bool {
	return p == databaseBait || slices.ContainsFunc(weak, func(w string) bool { _, known, _ := strings.Cut(w, ":"); return known == p })
}

type alikeRow struct {
	ID   string   `json:"id"`
	Name string   `json:"name"`
	Why  []string `json:"why"`
}

// alike lists the visitors that may be the same one. It is a hint for the owner, and
// nothing is ever merged because of it.
func (s *Store) alike(v *visitor) []alikeRow {
	others := func(shares func(o *visitor) bool) (out []*visitor) {
		for _, o := range s.visitors {
			if o != v && shares(o) {
				out = append(out, o)
			}
		}
		return
	}
	found := map[*visitor][]string{}
	note := func(who []*visitor, most int, why string) {
		for _, o := range who[:min(len(who), 1000)] {
			if len(who) < most && !slices.Contains(found[o], why) {
				found[o] = append(found[o], why)
			}
		}
	}
	for _, k := range v.SSHKeys {
		note(others(func(o *visitor) bool { return slices.Contains(o.SSHKeys, k) }), maxVisitors, "offered the same SSH key")
	}
	for _, k := range v.keys {
		note(others(func(o *visitor) bool { return slices.Contains(o.keys, k) }), maxVisitors, "came from the same address")
	}
	for _, w := range v.words {
		note(others(func(o *visitor) bool { return slices.Contains(o.words, w) }), fewVisitors, "tried the same unusual password")
	}
	for _, p := range v.Prints {
		note(others(func(o *visitor) bool { return slices.Contains(o.Prints, p) }), fewVisitors, "has the same rare "+map[bool]string{true: "SSH", false: "TLS"}[strings.HasPrefix(p, "hassh")]+" client")
	}
	out := []alikeRow{}
	for o, why := range found {
		out = append(out, alikeRow{o.ID, o.Name, why})
	}
	slices.SortFunc(out, func(a, b alikeRow) int {
		return cmp.Or(cmp.Compare(len(b.Why), len(a.Why)), cmp.Compare(a.Why[0], b.Why[0]), cmp.Compare(a.ID, b.ID))
	})
	return out[:min(len(out), maxAlike)]
}

// linkRow is an address outside the trap that visitors wanted something from. Nothing
// ever opens one: the trap cannot, and the dashboard shows it as text.
type linkRow struct {
	URL      string    `json:"url"`
	Times    int       `json:"times"`
	Visitors int       `json:"visitors"` // changes of visitor, so one that comes back in between counts again
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Agent    string    `json:"agent"` // the last one
	Name     string    `json:"agent_name"`
}

const (
	maxLinks   = 5000
	shownLinks = 500
	linksEach  = 10 // of one event
)

var (
	linkRE = regexp.MustCompile("(?i)\\b(?:https?|ftps?|tftp|ldaps?|rmi|wss?)://[^\\s'\"<>|;`$(){}\\\\,]{3,300}")
	devRE  = regexp.MustCompile(`/dev/(?:tcp|udp)/([A-Za-z0-9.-]{1,200})/([0-9]{1,5})`)
	bareRE = regexp.MustCompile(`(?i)\b(?:wget|curl|tftp|ftpget|ftp|nc|ncat|telnet|ssh|scp)\b[^|;&\n]*?[\s@]((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?:[:\s]([0-9]{1,5}))?(/[^\s'"<>|;&]{0,200})?`)
)

// findLinks takes the outside addresses out of what a visitor sent.
func findLinks(text, own string) []string {
	out := []string{}
	add := func(link, host string) {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if a, err := netip.ParseAddr(host); err == nil {
			if a = a.Unmap(); a.IsPrivate() || a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() {
				return
			}
		} else if !strings.Contains(host, ".") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local") {
			return
		}
		if host != own && len(out) < linksEach && !slices.Contains(out, link) {
			out = append(out, link)
		}
	}
	for _, m := range linkRE.FindAllString(text, linksEach*3) {
		if m = strings.TrimRight(m, ".:&?!"); !strings.Contains(m, "[") { // which an IPv6 address has
			m = strings.TrimRight(m, ".:&?!]")
		}
		if u, err := url.Parse(m); err == nil && u.Host != "" {
			u.User = nil
			add(clean(u.String(), 300), u.Hostname())
		}
	}
	for _, m := range devRE.FindAllStringSubmatch(text, linksEach) {
		add(m[1]+":"+m[2], m[1])
	}
	for _, m := range bareRE.FindAllStringSubmatch(linkRE.ReplaceAllString(text, ""), linksEach) {
		link := m[1]
		if m[2] != "" {
			link += ":" + m[2]
		}
		add(clean(link+m[3], 300), m[1])
	}
	return out
}

// linksIn counts the links in what was typed, sent or asked for.
func (s *Store) linksIn(v *visitor, e Event) {
	switch e.Type {
	case "shell", "query", "probe", "lure", "standby":
	default:
		return
	}
	text := e.Body
	if e.Type != "shell" && e.Type != "query" { // there the path is a user name
		text = e.Path + "\n" + text
	}
	if strings.Contains(text, "%") {
		if plain, err := url.QueryUnescape(strings.ReplaceAll(text, "+", "%2B")); err == nil {
			text = plain
		}
	}
	for _, link := range findLinks(text, s.host) {
		l := s.links[link]
		if l == nil {
			if s.links == nil {
				s.links = map[string]*linkRow{}
			}
			if len(s.links) >= maxLinks {
				s.dropLinks()
			}
			l = &linkRow{URL: link, First: e.T}
			s.links[link] = l
		}
		if l.Times++; l.Agent != v.ID {
			l.Visitors++
		}
		l.Last, l.Agent, l.Name = e.T, v.ID, v.Name
	}
}

// dropLinks forgets the quarter that was not seen for the longest time.
func (s *Store) dropLinks() {
	for _, l := range s.newestLinks()[maxLinks*3/4:] {
		delete(s.links, l.URL)
	}
}

func (s *Store) newestLinks() []linkRow {
	out := []linkRow{}
	for _, l := range s.links {
		out = append(out, *l)
	}
	slices.SortFunc(out, func(a, b linkRow) int { return cmp.Or(b.Last.Compare(a.Last), cmp.Compare(a.URL, b.URL)) })
	return out
}

func (d *Dashboard) links(w http.ResponseWriter, _ *http.Request) {
	d.Store.mu.Lock()
	all := d.Store.newestLinks()
	d.Store.mu.Unlock()
	reply(w, 200, map[string]any{"total": len(all), "links": all[:min(len(all), shownLinks)]})
}

// SetPublic tells the dashboard which address is the trap's own, or its links would be
// in the list of those that visitors brought.
func (s *Store) SetPublic(address string) error {
	if address == "" {
		return nil
	}
	u, err := url.Parse(address)
	if err != nil {
		return fmt.Errorf("CH_PUBLIC_URL: %w", err)
	}
	s.host = strings.ToLower(u.Hostname())
	return nil
}
