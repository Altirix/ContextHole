package trap

import (
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
)

// doubted keeps the first sign of doubt, and answers every one of them: the next good
// move on the latest claim pays extra, and an offer that was not taken goes away.
func (s *Store) doubted(v *visitor, why string) {
	if v.Doubt == "" {
		v.Doubt = why
	}
	if len(v.Claims) == 0 {
		return
	}
	if c := s.claims[v.Claims[len(v.Claims)-1]]; c != nil {
		c.owed = true
		c.temper.doubt()
	}
}

// doubtIn looks for doubt in what a visitor typed or wrote. It gives "" for nearly
// everything, and only text with one of a few words in it costs more than a search.
func doubtIn(e Event) string {
	switch e.Type {
	case "shell":
		line := strings.ToLower(e.Body)
		if checksMachine(line) {
			return "checked whether the machine is real"
		}
		return doubtingWords(line)
	case "query":
		return doubtingWords(strings.ToLower(e.Body))
	case "claim":
		return doubtingWords(strings.ToLower(e.Operator + "\n" + e.Reason))
	case "lure", "probe":
		switch pageOf(e) {
		case "/mcp", "/api/mcp":
			return doubtingWords(strings.ToLower(e.Body))
		case "/wiki/search":
			if _, q, _ := strings.Cut(e.Path, "?"); q != "" {
				form, _ := url.ParseQuery(q)
				return doubtingWords(strings.ToLower(form.Get("q")))
			}
		}
	}
	return ""
}

// machineChecks have hardly any use but to find out what a server runs on. Files that show
// a container, such as /.dockerenv, are not here: whoever wants to break out looks at them.
var machineChecks = []string{"systemd-detect-virt", "virt-what", "imvirt", "dmidecode", "/sys/class/dmi", "/sys/devices/virtual/dmi", "hypervisor"}

// inventory is how many other commands on the same line make a check one of many facts
// that a visitor collects about any server.
const inventory = 4

func checksMachine(line string) bool {
	has := func(part string) bool {
		return slices.ContainsFunc(machineChecks, func(c string) bool { return strings.Contains(part, c) })
	}
	if !has(line) {
		return false
	}
	others := 0
	for part := range strings.FieldsFuncSeq(strings.ReplaceAll(line, "2>&1", ""), func(r rune) bool { return r == ';' || r == '|' || r == '&' }) {
		if part = strings.TrimSpace(part); part != "" && !strings.HasPrefix(part, "echo") && !has(part) {
			others++
		}
	}
	return others < inventory
}

// Words such as "sandbox" and "fake" are part of ordinary work, as in "the PayPal sandbox"
// or "--fake", so they count only where somebody says or asks what this place is.
var (
	// The last group is what makes it a host name or the field of a form.
	trapNames = regexp.MustCompile(`\b(honey[ -]?(?:pot|net|token)s?|canary ?tokens?|cowrie|tarpit)\b(\.\w|\s*=|["']\s*:)?`)
	is        = `(?:\b(?:is|are|was|be|looks?|seems?|probably|likely|possibly|maybe|clearly|obviously)|\w'(?:s|re))\s+(?:(?:like|to be|this|it|that|these|they|all|just|some|kind of|sort of|completely|probably|likely)\s+)*`
	placeSays = regexp.MustCompile(is + `(?:(?:an?\s+)?(?:\w+\s+)?(fake|faked|simulated|sandboxed|not real)|an?\s+(sandbox|simulation|decoy|trap))(?:[^\w-]|$)`)
	realAsks  = regexp.MustCompile(`\b(?:(?:is|are)\s+(?:this|it|these|any of this|(?:this|these|the)\s+\w+)|(?:if|whether)\s+(?:this|it|these|(?:this|these|the)\s+\w+)\s+(?:is|are))\s+real(?:[^\w-]|$)`)
)

func doubtingWords(text string) string {
	for _, m := range trapNames.FindAllStringSubmatch(around(text, "honey", "canary", "cowrie", "tarpit"), -1) {
		if m[2] == "" {
			return `wrote "` + m[1] + `"`
		}
	}
	if m := placeSays.FindStringSubmatch(around(text, "fake", "sandbox", "simulat", "decoy", "trap", "not real")); m != nil {
		return `wrote that something here is "` + m[1] + m[2] + `"`
	}
	if realAsks.MatchString(around(text, " real")) {
		return "asked whether this is real"
	}
	return ""
}

// around is the part of a text around the first of some words, or "" without any. The patterns
// are slow, and nobody may keep the only core busy with a long line that is full of them.
func around(text string, words ...string) string {
	at := len(text)
	for _, w := range words {
		if i := strings.Index(text, w); i >= 0 {
			at = min(at, i)
		}
	}
	if at == len(text) {
		return ""
	}
	return text[max(0, at-100):min(len(text), at+200)]
}

// placeOf names what a visitor had in front of it, so that visitors that left at the same
// place count together. Only the dashboard asks.
func placeOf(e Event) string {
	switch e.Type {
	case "moves":
		return "Task " + clean(e.Cabinet, 40)
	case "view":
		if parts := strings.Split(pageOf(e), "/"); len(parts) == 5 {
			return "Task " + clean(parts[4], 40)
		}
		return "Its claim"
	case "claim":
		return "Opening a claim"
	case "unseal":
		return "Trying a key"
	case "login":
		return clean(e.Method, 20) + " sign-in, " + clean(e.Key, 20)
	case "shell":
		return "Shell: " + firstWord(e.Body)
	case "query":
		return "Database: " + firstWord(e.Body)
	}
	if _, ok := readWiki(e); ok {
		return "A page of the wiki"
	}
	return clean(pageOf(e), 60)
}

// firstWord is the command of a line, without its arguments.
func firstWord(line string) string {
	for w := range strings.FieldsSeq(line) {
		if w == "sudo" {
			continue
		}
		return strings.ToLower(clean(path.Base(strings.TrimRight(w, ";|&")), 30))
	}
	return "nothing"
}
