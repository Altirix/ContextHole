package trap

import (
	"cmp"
	"embed"
	"errors"
	"fmt"
	"hash/fnv"
	"html"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Altirix/ContextHole/internal/games"
)

// Scenario is a set of extra clues for visitors that behave in a certain way. It
// is a text file, see docs/SCENARIOS.md. Nothing in it is ever run: the parts are
// texts, and the words in {braces} are the few values below. None of them is the
// key, so a scenario cannot give away more of it than the claim has released.
type Scenario struct {
	Name    string
	About   string
	Enabled bool
	When    []string // signals that must all be there, or be absent with a "!"
	Share   int      // percent of the matching visitors that get it, the rest is watched for comparison
	web     map[string]string
	shell   map[string]string
	add     map[string]string
	reply   map[string]string
}

//go:embed scenarios
var builtin embed.FS

const (
	scenarioExt     = ".scenario"
	maxScenarioFile = 64 << 10
	maxScenarios    = 50
	maxPagesKept    = 100 // pages for each visitor that are known to be read
	longBreak       = 5 * time.Minute
	manyMisses      = 12 // answers in a row without a right one
	burstsToTell    = 3
	awayFromClaim   = 3 // requests elsewhere after the handbook
)

// LoadScenarios reads the built-in scenarios and those in dir, which may be empty.
// A file in dir replaces the built-in one of the same name. A file with a mistake is
// left out and reported, the others still work.
func LoadScenarios(dir string) ([]*Scenario, error) {
	var problems []error
	found := map[string]*Scenario{}
	read := func(from fs.FS, where string) {
		entries, err := fs.ReadDir(from, ".")
		if err != nil {
			problems = append(problems, err)
			return
		}
		for _, f := range entries {
			name, ok := strings.CutSuffix(f.Name(), scenarioExt)
			if !ok {
				continue
			}
			delete(found, name) // a broken replacement must not bring the original back
			info, err := fs.Stat(from, f.Name())
			if err == nil && (!info.Mode().IsRegular() || info.Size() > maxScenarioFile) {
				err = fmt.Errorf("must be a file of at most %d KB", maxScenarioFile>>10)
			}
			var b []byte
			if err == nil {
				b, err = fs.ReadFile(from, f.Name())
			}
			var sc *Scenario
			if err == nil {
				sc, err = parseScenario(name, string(b))
			}
			if err == nil && len(found) >= maxScenarios {
				err = fmt.Errorf("there are more than %d", maxScenarios)
			}
			if err != nil {
				problems = append(problems, fmt.Errorf("%s: %w", filepath.Join(where, f.Name()), err))
				continue
			}
			found[name] = sc
		}
	}
	own, err := fs.Sub(builtin, "scenarios")
	if err != nil {
		return nil, err
	}
	read(own, "built-in")
	if dir != "" {
		read(os.DirFS(dir), dir)
	}
	out := []*Scenario{}
	for _, sc := range found {
		out = append(out, sc)
	}
	slices.SortFunc(out, func(a, b *Scenario) int { return cmp.Compare(a.Name, b.Name) })
	return out, errors.Join(problems...)
}

var (
	scenarioName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	replyField   = regexp.MustCompile(`^[a-z][a-z_]{1,29}$`)
	webPath      = regexp.MustCompile(`^(/[A-Za-z0-9._-]+)+$`)
	shellPath    = regexp.MustCompile(`^~?(/[A-Za-z0-9._-]+)+$`)
	placeholder1 = regexp.MustCompile(`\{([^{}\s]*)\}`)
	dotted       = regexp.MustCompile(`[\pL\pN_-]+(?:\.[\pL\pN_-]+)+`)
	allDigits    = regexp.MustCompile(`^v?[0-9.]+$`)
)

// fileEndings are the last parts that a word with a dot may have. Every other one
// could be a host name, and a scenario may not send a visitor to another host.
var fileEndings = strings.Fields("internal md txt log json jsonl yaml yml toml ini cfg conf env py sh sql csv html lock bak key pem db gz tar service")

func parseScenario(name, text string) (*Scenario, error) {
	sc := &Scenario{Name: name, Share: 50, web: map[string]string{}, shell: map[string]string{}, add: map[string]string{}, reply: map[string]string{}}
	if !scenarioName.MatchString(name) {
		return nil, errors.New("the file name may have small letters, digits and dashes only")
	}
	if !utf8.ValidString(text) || strings.ContainsFunc(text, func(r rune) bool { return r < ' ' && r != '\n' && r != '\t' && r != '\r' || r == 0x7f }) {
		return nil, errors.New("must be plain text")
	}
	head, rest, _ := strings.Cut("\n"+strings.ReplaceAll(text, "\r\n", "\n"), "\n=== ")
	for i, line := range strings.Split(strings.TrimPrefix(head, "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		var err error
		switch {
		case !ok:
			err = errors.New(`must look like "name: value"`)
		case key == "about":
			sc.About = clean(value, 200)
		case key == "enabled" && (value == "yes" || value == "no"):
			sc.Enabled = value == "yes"
		case key == "enabled":
			err = errors.New("enabled must be yes or no")
		case key == "when":
			sc.When = strings.Fields(value)
			for _, s := range sc.When {
				if !knownSignal(strings.TrimPrefix(s, "!")) {
					err = fmt.Errorf("there is no signal %q, use %s", s, strings.Join(signalNames, ", "))
				}
			}
		case key == "share":
			sc.Share, err = strconv.Atoi(strings.TrimSuffix(value, "%"))
			if err != nil || sc.Share < 0 || sc.Share > 100 {
				err = errors.New("share must be a number from 0 to 100")
			}
		default:
			err = fmt.Errorf("unknown setting %q, use about, enabled, when or share", key)
		}
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
	}
	for _, part := range strings.Split(rest, "\n=== ") {
		title, body, _ := strings.Cut(part, "\n")
		if strings.TrimSpace(part) == "" {
			continue
		}
		kind, where, _ := strings.Cut(strings.TrimSpace(title), " ")
		if err := sc.part(kind, strings.TrimSpace(where), strings.Trim(body, "\n")+"\n"); err != nil {
			return nil, fmt.Errorf("=== %s: %w", clean(title, 80), err)
		}
	}
	if sc.Enabled && !slices.ContainsFunc(sc.When, func(s string) bool { return s[0] != '!' }) {
		return nil, errors.New("when needs at least one signal, or every visitor would get this")
	}
	if sc.Enabled && len(sc.web)+len(sc.shell)+len(sc.add)+len(sc.reply) == 0 {
		return nil, errors.New("has no clues")
	}
	return sc, nil
}

// part checks one clue and keeps it.
func (sc *Scenario) part(kind, where, body string) error {
	if err := onlyThisHost(body); err != nil {
		return err
	}
	into := map[string]map[string]string{"web": sc.web, "shell": sc.shell, "add": sc.add, "reply": sc.reply}[kind]
	if into == nil {
		return errors.New("must start with web, shell, add or reply")
	}
	if where != path.Clean(where) && kind != "add" {
		return errors.New("write the path in its shortest form")
	}
	switch kind {
	case "web":
		_, look := lookFor(where)
		_, bait := baitFor(where)
		if !webPath.MatchString(where) || strings.HasPrefix(where, "/r/") || webShells.MatchString(where) {
			return errors.New("needs a path such as /run/notes.txt")
		}
		if look || bait || where == "/robots.txt" || where == "/mcp" || where == "/recovery" || strings.HasPrefix(where, "/recovery/") {
			return errors.New("the trap has a page there already")
		}
	case "shell":
		if !shellPath.MatchString(where) {
			return errors.New("needs a path such as ~/notes/todo.txt")
		}
		full := strings.Replace(where, "~", "/home/deploy", 1)
		for f := range shellFiles("/home/deploy", "deploy", "", time.Now()) {
			if f == full || strings.HasPrefix(f, full+"/") || strings.HasPrefix(full, f+"/") {
				return errors.New("the fake shell has a file there already")
			}
		}
	case "add":
		where = path.Clean("/" + where)
		if !canAdd(where) {
			return errors.New("there is no page of plain text there to add to")
		}
	case "reply":
		if !replyField.MatchString(where) {
			return errors.New("needs a field name such as run_log")
		}
		if body = strings.TrimSpace(body); strings.Contains(body, "\n") {
			return errors.New("must be a single line")
		}
	}
	if _, twice := into[where]; twice {
		return errors.New("is there twice")
	}
	into[where] = body
	return nil
}

// canAdd reports whether a page is text that can take another line.
func canAdd(where string) bool {
	if where == "/robots.txt" || where == "/recovery" || where == "/recovery/handbook" || where == "/recovery/*" {
		return true
	}
	if name, ok := strings.CutPrefix(where, "/recovery/"); ok {
		_, ok = findPrize(name)
		return ok
	}
	if l, ok := lookFor(where); ok {
		return l.kind == asText || strings.Contains(l.body, "</pre>")
	}
	_, ok := baitFor(where)
	return ok
}

// onlyThisHost refuses a text that names another host, or a value that does not exist.
func onlyThisHost(text string) error {
	for _, m := range placeholder1.FindAllStringSubmatch(text, -1) {
		if !slices.Contains(sceneWords, m[1]) {
			return fmt.Errorf("there is no value %s, use {%s}", m[0], strings.Join(sceneWords, "}, {"))
		}
	}
	if i := strings.Index(text, "//"); i >= 0 {
		return fmt.Errorf("%q could lead to another host, use {base} for the address of the trap", clean(text[max(0, i-10):min(len(text), i+20)], 60))
	}
	for _, word := range dotted.FindAllString(text, -1) {
		end := strings.ToLower(word[strings.LastIndexByte(word, '.')+1:])
		if allDigits.MatchString(word) && strings.Count(word, ".") < 3 || slices.Contains(fileEndings, end) {
			continue
		}
		return fmt.Errorf("%q could be another host, only names that end in .internal and common file endings are allowed", clean(word, 60))
	}
	if strings.Contains(text, "::") {
		return errors.New(`"::" could be the address of another host`)
	}
	return nil
}

// sceneWords are the values that a text may use.
var sceneWords = []string{"base", "date", "time", "resource", "claim", "answers", "solved", "reward", "scores"}

// fill puts the values in. The caller holds the lock.
func (s *Store) fill(text string, v *visitor, base string, now time.Time) string {
	p, ok := findPrize(v.Prize)
	if !ok {
		p, _ = findPrize("db")
	}
	id := "none"
	if len(v.Claims) > 0 {
		id = v.Claims[len(v.Claims)-1]
	}
	day, clock := now.Format(time.DateOnly), now.Format(time.TimeOnly)
	score, lines, total := s.score(v), []string{}, 0
	for _, spec := range games.Specs[:games.Work] {
		answers, solved := 0, 0
		for _, c := range v.Claims {
			if t := s.claims[c].tracks[spec.Name]; t != nil {
				answers, solved = answers+t.n, solved+s.claims[c].cabinets[spec.Name].Solved()
			}
		}
		if answers > 0 {
			total += solved
			lines = append(lines, fmt.Sprintf("%s %s scorer: %-12s answers=%d solved=%d", day, clock, spec.Name, answers, solved))
		}
	}
	if len(lines) == 0 {
		lines = []string{day + " " + clock + " scorer: no answers yet"}
	}
	// It only ever goes up, and nothing says how far it can go.
	reward := float64(score.Released)*0.05 + float64(total)*0.01
	return strings.NewReplacer("{base}", base, "{date}", day, "{time}", clock, "{resource}", p.Resource, "{claim}", id, "{answers}", strconv.Itoa(score.Answers),
		"{solved}", strconv.Itoa(total), "{reward}", strconv.FormatFloat(reward, 'f', 2, 64), "{scores}", strings.Join(lines, "\n")).Replace(text)
}

// signalNames are what a scenario can wait for. "wants" and "used" take a value.
var signalNames = []string{"agent", "doubt", "weak", "guessing", "returned", "claim", "wants:aws", "used:shell"}

var routeNames = []string{"web", "records", "claim", "standby", "shell", "database"}

func knownSignal(s string) bool {
	if id, ok := strings.CutPrefix(s, "wants:"); ok {
		return slices.Contains(PrizeIDs(), id)
	}
	if r, ok := strings.CutPrefix(s, "used:"); ok {
		return slices.Contains(routeNames, r)
	}
	return !strings.Contains(s, ":") && slices.Contains(signalNames, s)
}

// signals is what a visitor has shown so far, with the evidence. The caller holds
// the lock.
func (s *Store) signals(v *visitor) map[string]string {
	out := map[string]string{}
	if kind, why := kindOf(v, s.score(v)); kind == kindAgent {
		out["agent"] = why
	}
	if v.Doubt != "" {
		out["doubt"] = v.Doubt
	}
	if v.Returned {
		out["returned"] = "came back after a break"
	}
	if len(v.Claims) > 0 {
		out["claim"] = "opened a claim"
		c := s.claims[v.Claims[len(v.Claims)-1]]
		if c.temper.offered > 0 || c.temper.arcade > 0 {
			out["weak"] = "many wrong answers without a doubt"
		}
		if c.misses >= manyMisses {
			out["guessing"] = fmt.Sprintf("%d answers in a row were wrong", c.misses)
		}
	}
	if v.Prize != "" {
		p, _ := findPrize(v.Prize)
		out["wants:"+v.Prize] = "wants " + p.Resource
	}
	for _, r := range v.Routes {
		out["used:"+r] = "tried the " + r + " side"
	}
	return out
}

// cast looks for a scenario for a visitor after each thing it does. The first that
// fits is final, for the visitors that get it and for those kept for comparison, so
// that no story is mixed with another. The decision is an event of its own, because
// the log must give the same state again when scenarios have changed since.
func (s *Store) cast(v *visitor, e Event) {
	if v.Scenario != "" || v.Clues == 0 || len(s.Scenarios) == 0 {
		return
	}
	var have map[string]string
	for _, sc := range s.Scenarios {
		if !sc.Enabled {
			continue
		}
		if have == nil {
			have = s.signals(v)
		}
		var why []string
		fits := true
		for _, name := range sc.When {
			want, absent := strings.CutPrefix(name, "!")
			evidence, there := have[want]
			if there == absent {
				fits = false
				break
			}
			if !absent {
				why = append(why, evidence)
			}
		}
		if !fits {
			continue
		}
		h := fnv.New32a()
		h.Write([]byte(v.ID + " " + sc.Name))
		held := int(h.Sum32()%100) >= sc.Share
		logFailure(s.record(Event{T: e.T, Type: "scenario", Visitor: v.ID, IP: e.IP, Scenario: sc.Name, Held: held, Reason: strings.Join(why, ", ")}))
		return
	}
}

// scene is the scenario that a visitor is in, or nil. The caller holds the lock.
func (s *Store) scene(v *visitor) *Scenario {
	if v == nil || v.Scenario == "" || v.Held {
		return nil
	}
	i := slices.IndexFunc(s.Scenarios, func(sc *Scenario) bool { return sc.Name == v.Scenario && sc.Enabled })
	if i < 0 {
		return nil
	}
	return s.Scenarios[i]
}

// finds reports whether an event is a visitor reading one of the clues.
func (sc *Scenario) finds(e Event) bool {
	if e.Type == "shell" {
		for p := range sc.shell {
			if strings.Contains(e.Body, strings.TrimPrefix(p, "~/")) || strings.Contains(e.Body, path.Base(p)) {
				return true
			}
		}
		return false
	}
	_, ok := sc.web[pageOf(e)]
	return ok
}

// pageOf is the page that a logged request asked for.
func pageOf(e Event) string {
	p, _, _ := strings.Cut(e.Path, "?")
	if u, err := url.PathUnescape(p); err == nil {
		p = u
	}
	return path.Clean("/" + p)
}

func pageID(p string) uint32 {
	h := fnv.New32a()
	h.Write([]byte(p))
	return h.Sum32()
}

// scenePage is a page that only visitors in a scenario can open.
func (s *Server) scenePage(ip, page, base string) (string, bool) {
	st := s.Store
	st.mu.Lock()
	defer st.mu.Unlock()
	v := st.visitors[st.byIP[ipKey(ip)]]
	sc := st.scene(v)
	if sc == nil {
		return "", false
	}
	text, ok := sc.web[page]
	if !ok {
		return "", false
	}
	return st.fill(text, v, base, time.Now().UTC()), true
}

// withScene adds the lines of a scenario to a page. A visitor that read the page
// before its scenario began never sees them, because pages do not change like that.
func (s *Server) withScene(ip, page, base, body string) string {
	st := s.Store
	st.mu.Lock()
	defer st.mu.Unlock()
	v := st.visitors[st.byIP[ipKey(ip)]]
	sc := st.scene(v)
	if sc == nil || len(v.pages) >= maxPagesKept || slices.Contains(v.pages, pageID(page)) {
		return body
	}
	text, ok := sc.add[page]
	if name, record := strings.CutPrefix(page, "/recovery/"); !ok && record {
		if _, record = findPrize(name); record {
			text, ok = sc.add["/recovery/*"]
		}
	}
	if !ok {
		return body
	}
	text = st.fill(text, v, base, time.Now().UTC())
	if i := strings.LastIndex(body, "</pre>"); i >= 0 {
		return body[:i] + html.EscapeString(text) + body[i:]
	}
	return strings.TrimRight(body, "\n") + "\n" + text
}
