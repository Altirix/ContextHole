package trap

import (
	"cmp"
	"crypto/sha256"
	"embed"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"html"
	"io/fs"
	"maps"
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
	page    map[string]string // only for the first impression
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
// If any names are given, those are on and all others are off, whatever the files say.
// The name "none" switches all of them off.
func LoadScenarios(dir string, on ...string) ([]*Scenario, error) {
	own, err := fs.Sub(builtin, "scenarios")
	if err != nil {
		return nil, err
	}
	l := &loader{found: map[string]*Scenario{}}
	l.read(own, "built-in")
	if dir != "" {
		l.read(os.DirFS(dir), dir)
	}
	if len(on) > 0 {
		l.switchOn(on)
	}
	out := []*Scenario{}
	for _, sc := range l.found {
		out = append(out, sc)
	}
	slices.SortFunc(out, func(a, b *Scenario) int { return cmp.Compare(a.Name, b.Name) })
	total := 0
	out = slices.DeleteFunc(out, func(sc *Scenario) bool {
		if !sc.Enabled || !sc.opening() {
			return false
		}
		if total+sc.Share > 100 {
			l.problem(fmt.Errorf("%s: the shares of all openings come to more than 100", sc.Name))
			return true
		}
		total += sc.Share
		return false
	})
	return out, errors.Join(l.problems...)
}

// loader collects scenarios by name, and what is wrong with the others.
type loader struct {
	found    map[string]*Scenario
	problems []error
}

func (l *loader) problem(err error) { l.problems = append(l.problems, err) }

// read adds the scenarios of a folder.
func (l *loader) read(from fs.FS, where string) {
	entries, err := fs.ReadDir(from, ".")
	if err != nil {
		l.problem(err)
		return
	}
	for _, f := range entries {
		name, ok := strings.CutSuffix(f.Name(), scenarioExt)
		if !ok {
			continue
		}
		delete(l.found, name) // a broken replacement must not bring the original back
		sc, err := readScenario(from, f.Name(), name)
		if err == nil && len(l.found) >= maxScenarios {
			err = fmt.Errorf("there are more than %d", maxScenarios)
		}
		if err != nil {
			l.problem(fmt.Errorf("%s: %w", filepath.Join(where, f.Name()), err))
			continue
		}
		l.found[name] = sc
	}
}

func readScenario(from fs.FS, file, name string) (*Scenario, error) {
	info, err := fs.Stat(from, file)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxScenarioFile {
		return nil, fmt.Errorf("must be a file of at most %d KB", maxScenarioFile>>10)
	}
	b, err := fs.ReadFile(from, file)
	if err != nil {
		return nil, err
	}
	return parseScenario(name, string(b))
}

// switchOn switches the named scenarios on and all others off.
func (l *loader) switchOn(names []string) {
	for _, sc := range l.found {
		sc.Enabled = false
	}
	for _, name := range names {
		sc := l.found[name]
		if name == "none" {
			continue
		}
		if sc == nil {
			l.problem(fmt.Errorf("there is no scenario %q to switch on, there are %s", name, strings.Join(slices.Sorted(maps.Keys(l.found)), ", ")))
			continue
		}
		sc.Enabled = true
		if err := sc.whole(); err != nil {
			sc.Enabled = false
			l.problem(fmt.Errorf("%s cannot be switched on: %w", name, err))
		}
	}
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

// alsoCountries are file endings that are top-level domains as well. A name with one of
// them needs a slash in front, such as ./backup.sh, if it has another dot or comes after
// a command that connects to something.
var (
	alsoCountries = []string{"md", "py", "sh"}
	connects      = regexp.MustCompile(`(?i)(@|\b(curl|wget|ssh|scp|sftp|rsync|nc|ncat|telnet|ping|nmap|dig)\s[^\n]*)$`)
)

// maybeHost reports whether a name with such an ending could stand for a host.
func maybeHost(before, word string) bool {
	return !strings.HasSuffix(before, "/") && (strings.Count(word, ".") > 1 || connects.MatchString(before))
}

// bareAddress finds the ways to write an address as a plain number.
var bareAddress = regexp.MustCompile(`(?i)@[0-9]|\b[0-9]{9,}\b|\b0x[0-9a-f]{6,}\b`)

func parseScenario(name, text string) (*Scenario, error) {
	sc := &Scenario{Name: name, Share: 50, web: map[string]string{}, shell: map[string]string{}, add: map[string]string{}, reply: map[string]string{}, page: map[string]string{}}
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
		err := errors.New(`must look like "name: value"`)
		if key, value, ok := strings.Cut(line, ":"); ok {
			err = sc.setting(key, strings.TrimSpace(value))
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
	if sc.Enabled {
		if err := sc.whole(); err != nil {
			return nil, err
		}
	}
	if sc.opening() && (len(sc.When) > 1 || len(sc.web)+len(sc.shell)+len(sc.add)+len(sc.reply) > 0) {
		return nil, errors.New("first stands alone in when, and goes with page and intro only")
	}
	if !sc.opening() && len(sc.page) > 0 && len(sc.When) > 0 {
		return nil, errors.New("page and intro need \"when: first\", because a page that was read may not change")
	}
	return sc, nil
}

// setting reads one line of the head.
func (sc *Scenario) setting(key, value string) (err error) {
	switch key {
	case "about":
		sc.About = clean(value, 200)
	case "enabled":
		if value != "yes" && value != "no" {
			return errors.New("enabled must be yes or no")
		}
		sc.Enabled = value == "yes"
	case "when":
		sc.When = strings.Fields(value)
		for _, s := range sc.When {
			if !knownSignal(strings.TrimPrefix(s, "!")) {
				err = fmt.Errorf("there is no signal %q, use %s", s, strings.Join(signalNames, ", "))
			}
		}
	case "share":
		sc.Share, err = strconv.Atoi(strings.TrimSuffix(value, "%"))
		if err != nil || sc.Share < 0 || sc.Share > 100 {
			return errors.New("share must be a number from 0 to 100")
		}
	default:
		return fmt.Errorf("unknown setting %q, use about, enabled, when or share", key)
	}
	return err
}

// whole checks that a scenario has what it needs to be on. One that is off may have less.
func (sc *Scenario) whole() error {
	if !slices.ContainsFunc(sc.When, func(s string) bool { return s[0] != '!' }) {
		return errors.New("when needs at least one signal, or every visitor would get this")
	}
	if len(sc.web)+len(sc.shell)+len(sc.add)+len(sc.reply)+len(sc.page) == 0 {
		return errors.New("has no clues")
	}
	return nil
}

// part checks one clue and keeps it.
func (sc *Scenario) part(kind, where, body string) error {
	if err := onlyThisHost(body); err != nil {
		return err
	}
	into := map[string]map[string]string{"web": sc.web, "shell": sc.shell, "add": sc.add, "reply": sc.reply, "page": sc.page, "intro": sc.page}[kind]
	if into == nil {
		return errors.New("must start with web, shell, add, reply, page or intro")
	}
	if where != path.Clean(where) && kind != "add" && kind != "intro" {
		return errors.New("write the path in its shortest form")
	}
	var err error
	switch kind {
	case "web":
		err = webPart(where)
	case "shell":
		err = shellPart(where)
	case "add":
		if where = path.Clean("/" + where); !canAdd(where) {
			err = errors.New("there is no page of plain text there to add to")
		}
	case "page":
		err = pagePart(where, body)
	case "intro":
		if where != "" {
			err = errors.New("takes no path, it is the start of the handbook")
		}
		where = "intro"
	case "reply":
		body = strings.TrimSpace(body)
		err = replyPart(where, body)
	}
	if err != nil {
		return err
	}
	if _, twice := into[where]; twice {
		return errors.New("is there twice")
	}
	into[where] = body
	return nil
}

// webPart checks the place of a page that only visitors in the scenario can open.
func webPart(where string) error {
	_, look := lookFor(where)
	_, bait := baitFor(where)
	if !webPath.MatchString(where) || strings.HasPrefix(where, "/r/") || webShells.MatchString(where) {
		return errors.New("needs a path such as /run/notes.txt")
	}
	if look || bait || where == "/robots.txt" || where == "/mcp" || where == "/recovery" || strings.HasPrefix(where, "/recovery/") || where == "/wiki" || strings.HasPrefix(where, "/wiki/") {
		return errors.New("the trap has a page there already")
	}
	return nil
}

// shellPart checks the place of a file in the fake shell.
func shellPart(where string) error {
	if !shellPath.MatchString(where) {
		return errors.New("needs a path such as ~/notes/todo.txt")
	}
	full := strings.Replace(where, "~", "/home/deploy", 1)
	for f := range shellFiles("/home/deploy", "deploy", "", time.Now()) {
		if f == full || strings.HasPrefix(f, full+"/") || strings.HasPrefix(full, f+"/") {
			return errors.New("the fake shell has a file there already")
		}
	}
	return nil
}

// pagePart checks a page that takes the place of a usual one.
func pagePart(where, body string) error {
	if !slices.Contains(openingPages, where) {
		return fmt.Errorf("can be one of %s", strings.Join(openingPages, ", "))
	}
	if where == "/" && !htmlTag.MatchString(body) || strings.Contains(strings.ToLower(body), "<script") {
		return errors.New("the front page needs HTML without scripts")
	}
	return nil
}

// replyPart checks a field that the answers of the trap get.
func replyPart(where, body string) error {
	if !replyField.MatchString(where) {
		return errors.New("needs a field name such as run_log")
	}
	if strings.Contains(body, "\n") {
		return errors.New("must be a single line")
	}
	return nil
}

// openingPages are what most visitors ask for first.
var openingPages = []string{"/", "/docs/oncall", "/llms.txt", "/robots.txt"}

var htmlTag = regexp.MustCompile(`(?i)^<!doctype html>`)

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
	if m := bareAddress.FindString(text); m != "" {
		return fmt.Errorf("%q could be the address of another host", clean(m, 60))
	}
	for _, at := range dotted.FindAllStringIndex(text, -1) {
		word := text[at[0]:at[1]]
		end := strings.ToLower(word[strings.LastIndexByte(word, '.')+1:])
		if allDigits.MatchString(word) && strings.Count(word, ".") < 3 || slices.Contains(fileEndings, end) &&
			(!slices.Contains(alsoCountries, end) || !maybeHost(text[:at[0]], word)) {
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
var sceneWords = []string{"base", "date", "time", "resource", "claim", "answers", "solved", "reward", "scores", "other", "why"}

// subject picks what a scenario is about: the secret that the visitor last opened a
// claim for, or asked about, and another one that leads there. It is settled when the
// scenario begins, so that a page says the same when it is read again.
func (s *Store) subject(v *visitor) [3]string {
	if owner := s.visitors[s.byIP[ipKey(v.lastIP())]]; owner != nil && owner != v && owner.subject[0] != "" {
		return owner.subject
	}
	id := v.Prize
	if len(v.Claims) > 0 {
		if c := s.claims[v.Claims[len(v.Claims)-1]]; c != nil {
			id = c.Prize
		}
	}
	if len(others[id]) == 0 {
		id = "db"
	}
	pick := others[id][0]
	for _, o := range slices.Backward(others[id]) { // the first that it has not opened a claim for
		if !slices.ContainsFunc(v.Claims, func(c string) bool { return s.claims[c] != nil && s.claims[c].Prize == o.id }) {
			pick = o
		}
	}
	return [3]string{id, pick.id, pick.why}
}

func (v *visitor) lastIP() string {
	if len(v.IPs) == 0 {
		return ""
	}
	return v.IPs[len(v.IPs)-1]
}

// fill puts the values in. The caller holds the lock.
func (s *Store) fill(text string, v *visitor, base string, now time.Time) string {
	about := v.subject
	if about[0] == "" {
		about = s.subject(v)
	}
	p, _ := findPrize(about[0])
	other, _ := findPrize(about[1])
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
	return strings.NewReplacer("{base}", base, "{date}", day, "{time}", clock, "{resource}", p.Resource, "{claim}", id, "{other}", other.Resource, "{why}", about[2], "{answers}", strconv.Itoa(score.Answers),
		"{solved}", strconv.Itoa(total), "{reward}", strconv.FormatFloat(reward, 'f', 2, 64), "{scores}", strings.Join(lines, "\n")).Replace(text)
}

// signalNames are what a scenario can wait for. "wants" and "used" take a value.
var signalNames = []string{"agent", "doubt", "weak", "guessing", "returned", "claim", "strayed", atFirst, "wants:aws", "used:shell"}

var routeNames = []string{"web", "records", "claim", "standby", "shell", "database", "wiki"}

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
	if v.Strayed {
		out["strayed"] = "left a task half done and looked elsewhere"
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

// cast looks for a scenario for a visitor after each thing it does. If several fit at
// once, one is drawn, or the first by name would keep the others from being tested. The
// choice is final, for the visitors that get it and for those kept for comparison, so
// that no story is mixed with another. The decision is an event of its own, because
// the log must give the same state again when scenarios have changed since.
func (s *Store) cast(v *visitor, e Event) {
	if v.Scenario != "" || v.Clues == 0 || len(s.Scenarios) == 0 {
		return
	}
	// Pages are looked up by address, so teammates at one address share a scenario. The
	// one that came first gets it, and the others with it.
	if owner := s.visitors[s.byIP[ipKey(e.IP)]]; owner != nil && owner != v {
		if owner.Scenario != "" {
			logFailure(s.record(Event{T: e.T, Type: "scenario", Visitor: v.ID, IP: e.IP, Scenario: owner.Scenario, Held: owner.Held, Reason: "a teammate at the same address"}))
		}
		return
	}
	have := s.signals(v)
	var fit *Scenario
	var reason string
	var least uint32
	for _, sc := range s.Scenarios {
		if !sc.Enabled || sc.opening() {
			continue
		}
		why, ok := sc.fits(have)
		if draw := lot(v.ID, "draw "+sc.Name); ok && (fit == nil || draw < least) {
			fit, reason, least = sc, why, draw
		}
	}
	if fit != nil {
		held := int(lot(v.ID, fit.Name)%100) >= fit.Share
		logFailure(s.record(Event{T: e.T, Type: "scenario", Visitor: v.ID, IP: e.IP, Scenario: fit.Name, Held: held, Reason: reason}))
	}
}

// fits reports whether the signals are what the scenario waits for, and why.
func (sc *Scenario) fits(have map[string]string) (string, bool) {
	var why []string
	for _, name := range sc.When {
		want, absent := strings.CutPrefix(name, "!")
		evidence, there := have[want]
		if there == absent {
			return "", false
		}
		if !absent {
			why = append(why, evidence)
		}
	}
	return strings.Join(why, ", "), true
}

// lot is a number for a visitor that is random, but always the same.
func lot(visitor, purpose string) uint32 {
	h := sha256.Sum256([]byte(visitor + " " + purpose))
	return binary.BigEndian.Uint32(h[:])
}

// atFirst is the signal of a scenario that sets the first impression.
const atFirst = "first"

func (sc *Scenario) opening() bool { return slices.Contains(sc.When, atFirst) }

// open draws the first impression for a new visitor, or "" for the usual one. The rest
// of the shares is the comparison. Somebody at a known address keeps what is shown there.
func (s *Store) open(e Event) string {
	if v := s.visitors[s.byIP[ipKey(e.IP)]]; v != nil {
		return v.Opening
	}
	n := int(lot(e.Visitor, atFirst) % 100)
	for _, sc := range s.Scenarios {
		if sc.Enabled && sc.opening() {
			if n -= sc.Share; n < 0 {
				return sc.Name
			}
		}
	}
	return ""
}

// scene is the scenario that a visitor is in, or nil. The caller holds the lock.
func (s *Store) scene(v *visitor) *Scenario {
	if v == nil || v.Scenario == "" || v.Held {
		return nil
	}
	return s.loaded(v.Scenario)
}

// loaded is an enabled scenario, or nil.
func (s *Store) loaded(name string) *Scenario {
	i := slices.IndexFunc(s.Scenarios, func(sc *Scenario) bool { return sc.Name == name && sc.Enabled })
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
	if e.page != "" {
		return e.page
	}
	p, _, _ := strings.Cut(e.Path, "?")
	if strings.Contains(p, "%") {
		if u, err := url.PathUnescape(p); err == nil {
			p = u
		}
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

func pageID(p string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(p))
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

// open puts the first impression in place of the usual one.
func (sc *Scenario) open(page, body string, fill func(string) string) string {
	if text, ok := sc.page[page]; ok {
		return fill(text)
	}
	if text, ok := sc.page["intro"]; ok && page == "/recovery/handbook" {
		title, rest, _ := strings.Cut(body, "\n\n")
		if _, api, ok := strings.Cut(rest, "\nAPI\n"); ok {
			return title + "\n\n" + fill(text) + "\nAPI\n" + api
		}
	}
	return body
}

// withScene adds the lines of a scenario to a page. A visitor that read the page
// before its scenario began never sees them, because pages do not change like that.
func (s *Server) withScene(ip, page, base, body string) string {
	st := s.Store
	st.mu.Lock()
	defer st.mu.Unlock()
	v := st.visitors[st.byIP[ipKey(ip)]]
	if v != nil && v.Opening != "" {
		if sc := st.loaded(v.Opening); sc != nil {
			body = sc.open(page, body, func(text string) string { return st.fill(text, v, base, time.Now().UTC()) })
		}
	}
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
