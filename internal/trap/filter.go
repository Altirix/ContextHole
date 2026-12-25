package trap

import (
	"cmp"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
)

// source is one input of a filter: a file, or what came through the pipe.
type source struct{ name, text string }

// given is what a filter was told: its flags, the options that have a value, and the rest.
type given struct {
	flags  string
	values map[byte][]string
	rest   []string
}

// The options of a filter that a value belongs to, in it or behind it, and their long names.
var (
	filterValues = map[string]string{"grep": "eABCm", "egrep": "eABCm", "head": "nc", "tail": "nc", "sort": "kt", "uniq": "fsw", "base64": "w"}
	filterNames  = map[string]string{"lines": "n", "bytes": "c", "regexp": "e", "after-context": "A", "before-context": "B", "context": "C",
		"max-count": "m", "key": "k", "field-separator": "t", "wrap": "w"}
)

func newGiven(name string, args []string) given {
	g, valued := given{values: map[byte][]string{}}, filterValues[name]
	for i := 0; i < len(args); i++ {
		a := args[i]
		if len(a) < 2 || a[0] != '-' {
			g.rest = append(g.rest, a)
			continue
		}
		letters, value, has := a[1:], "", false
		if long, ok := strings.CutPrefix(a, "--"); ok {
			long, value, has = strings.Cut(long, "=")
			letters = filterNames[long]
			if letters == "" || !strings.Contains(valued, letters) {
				letters = longOptions[long]
			}
		} else if _, err := strconv.Atoi(letters); err == nil && valued != "" { // head -5
			letters, value, has = map[bool]string{true: "n", false: "C"}[strings.Contains(valued, "n")], letters, true
		}
		for j := range min(len(letters), 100) {
			c := letters[j]
			if strings.IndexByte(valued, c) < 0 {
				g.flags += string(c)
				continue
			}
			if !has {
				value = letters[j+1:]
			}
			if !has && value == "" && i+1 < len(args) {
				i++
				value = args[i]
			}
			g.values[c] = append(g.values[c], value)
			break
		}
	}
	g.flags = g.flags[:min(len(g.flags), 100)]
	return g
}

// last is the value of an option, or "" without it. The last one counts.
func (g given) last(option byte) string {
	if v := g.values[option]; len(v) > 0 {
		return v[len(v)-1]
	}
	return ""
}

// number is the same for a number, which is 0 without it.
func (g given) number(option byte) int { return max(0, leading(g.last(option))) }

// filter runs the commands that turn text into text.
func (sh *shell) filter(name string, args []string, stdin string) (string, bool, bool) {
	g := newGiven(name, args)
	switch name {
	case "grep", "egrep":
		return sh.search(name, g, stdin)
	case "awk", "sed", "cut", "tr":
		return sh.reshape(name, args, stdin)
	case "tee":
		for _, f := range g.rest {
			if message := sh.save(f, stdin, strings.Contains(g.flags, "a")); message != "" {
				sh.fail("tee" + strings.TrimPrefix(message, sh.name))
			}
		}
		return stdin, sh.errs == "", false
	}
	in, ok := sh.read(name, g.rest, stdin, false)
	var all strings.Builder
	for _, s := range in {
		all.WriteString(s.text)
	}
	text := all.String()
	switch name {
	case "head", "tail":
		part, problem := g.part(name, text)
		if problem != "" {
			return sh.fail(problem)
		}
		text = part
	case "sort", "uniq":
		text = g.ordered(name, slices.Collect(strings.Lines(text)))
	case "wc":
		text = tallies(g.flags, in, text)
	case "base64":
		if !strings.Contains(g.flags, "d") {
			return wrapped(text, g.last('w')), ok, false
		}
		b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text), ""))
		if err != nil {
			return sh.fail("base64: invalid input\n")
		}
		text = string(b)
	}
	return text, ok, false
}

// part is what head or tail shows. A count may be -3 for all but three, and for tail +3 for
// everything from the third on.
func (g given) part(name, text string) (part, problem string) {
	unit, count := "lines", firstOf(g.last('n'), "10")
	pieces := strings.SplitAfter(strings.TrimSuffix(text, "\n"), "\n")
	if c := g.last('c'); c != "" {
		unit, count = "bytes", c
	}
	number, times := strings.TrimLeft(count, "+-"), 1
	if k := strings.TrimRight(number, "kK"); k != number {
		number, times = k, 1024
	}
	n, err := strconv.Atoi(number)
	if err != nil || n < 0 || n > 1<<30 {
		return "", name + ": invalid number of " + unit + ": '" + clean(count, 40) + "'\n"
	}
	n *= times
	size := len(text)
	if unit == "lines" {
		size = len(pieces)
	}
	from, to := 0, min(n, size)
	switch {
	case name == "head" && count[0] == '-':
		to = max(0, size-n)
	case name == "tail" && count[0] == '+':
		from, to = min(max(n-1, 0), size), size
	case name == "tail":
		from, to = max(0, size-n), size
	}
	if unit == "bytes" {
		return text[from:to], ""
	}
	part = strings.Join(pieces[from:to], "")
	if to == size && from < to && strings.HasSuffix(text, "\n") {
		part += "\n"
	}
	return part, ""
}

// search is grep, from its arguments on.
func (sh *shell) search(name string, g given, stdin string) (string, bool, bool) {
	if len(g.values['e']) == 0 {
		if len(g.rest) == 0 {
			return sh.fail("Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n")
		}
		g.values['e'], g.rest = g.rest[:1], g.rest[1:]
	}
	deep := strings.ContainsAny(g.flags, "rR")
	if deep && len(g.rest) == 0 {
		g.rest = []string{"."}
	}
	in, ok := sh.read(name, g.rest, stdin, deep)
	text, found := sh.grep(g, name == "egrep", deep || len(g.rest) > 1, in)
	return text, found && ok, false
}

// ordered is sort and uniq.
func (g given) ordered(name string, lines []string) string {
	flags := g.flags
	if last := len(lines) - 1; last >= 0 && !strings.HasSuffix(lines[last], "\n") {
		lines[last] += "\n"
	}
	if name == "sort" {
		if by := g.last('k'); by != "" { // as in 2nr
			flags += strings.TrimLeft(by, "0123456789,.")
		}
		slices.SortStableFunc(lines, func(a, b string) int {
			x, y := g.key(a), g.key(b)
			if strings.Contains(flags, "n") {
				if c := cmp.Compare(leading(x), leading(y)); c != 0 {
					return c
				}
			}
			return cmp.Or(strings.Compare(x, y), strings.Compare(a, b))
		})
		if strings.Contains(flags, "r") {
			slices.Reverse(lines)
		}
	}
	if name == "uniq" && strings.Contains(flags, "c") {
		return counted(lines)
	}
	if name == "uniq" || strings.Contains(flags, "u") {
		lines = slices.Compact(lines)
	}
	return strings.Join(lines, "")
}

// key is the part of a line that sort -k looks at, which goes on to the end of the line.
func (g given) key(line string) string {
	n := g.number('k')
	if n == 0 {
		return line
	}
	sep := g.last('t')
	for range min(n-1, len(line)) {
		if sep == "" {
			line = strings.TrimLeft(line, " \t")
			end := strings.IndexAny(line, " \t")
			if end < 0 {
				return ""
			}
			line = line[end:]
		} else {
			_, line, _ = strings.Cut(line, sep)
		}
	}
	return line
}

// wrapped is text in base64, in lines of 76 characters or of another width. 0 is one line.
func wrapped(text, width string) string {
	text = base64.StdEncoding.EncodeToString([]byte(text))
	n, err := strconv.Atoi(firstOf(width, "76"))
	if err != nil || n < 0 {
		n = 76
	}
	if n == 0 {
		return text
	}
	var out strings.Builder
	for len(text) > n {
		out.WriteString(text[:n] + "\n")
		text = text[n:]
	}
	return out.String() + text + "\n"
}

// read collects the files that a filter names, or else what came through the pipe.
func (sh *shell) read(name string, files []string, stdin string, deep bool) (in []source, ok bool) {
	if len(files) == 0 {
		return []source{{"", stdin}}, true
	}
	ok = true
	size := 0
	add := func(name, text string) {
		if size += len(name) + len(text) + 50; size <= 2*maxOutput {
			in = append(in, source{name, text})
		}
	}
	for _, r := range files {
		if size > 2*maxOutput || sh.late() {
			break // looking through the same folder again and again
		}
		p := sh.path(r)
		text, file := sh.files[p]
		switch {
		case r == "-":
			add("(standard input)", stdin)
		case file:
			add(r, text)
		case deep && sh.isDir(p):
			found, _, _ := sh.find([]string{r})
			for f := range strings.Lines(found) {
				f = strings.TrimSpace(f)
				add(f, sh.files[f])
			}
		case sh.isDir(p):
			sh.fail(name + ": " + r + ": Is a directory\n")
			ok = false
		case p == "/etc/shadow":
			sh.fail(name + ": " + r + ": Permission denied\n")
			ok = false
		case name == "head" || name == "tail":
			sh.fail(name + ": cannot open '" + r + "' for reading: No such file or directory\n")
			ok = false
		default:
			sh.fail(name + ": " + r + ": No such file or directory\n")
			ok = false
		}
	}
	return in, ok
}

func (sh *shell) grep(g given, extended, named bool, in []source) (string, bool) {
	var match []func(string) bool
	for _, p := range g.values['e'][:min(len(g.values['e']), 10)] {
		match = append(match, matcher(p, g.flags, extended || strings.Contains(g.flags, "E")))
	}
	out := &strings.Builder{}
	found := false
	for _, s := range in {
		lines := slices.Collect(strings.Lines(s.text))
		hits := []int{}
		for i, l := range lines {
			if sh.late() {
				return "", false
			}
			l = strings.TrimSuffix(l, "\n")
			if slices.ContainsFunc(match, func(m func(string) bool) bool { return m(l) }) != strings.Contains(g.flags, "v") {
				if hits = append(hits, i); g.last('m') != "" && len(hits) >= g.number('m') {
					break
				}
			}
		}
		found = found || len(hits) > 0
		label := named && !strings.Contains(g.flags, "h")
		switch {
		case strings.Contains(g.flags, "q"):
		case strings.Contains(g.flags, "l"):
			if len(hits) > 0 {
				out.WriteString(s.name + "\n")
			}
		case strings.Contains(g.flags, "c"):
			if label {
				out.WriteString(s.name + ":")
			}
			fmt.Fprintf(out, "%d\n", len(hits))
		default:
			g.show(out, s.name, lines, hits, label)
		}
	}
	return out.String(), found
}

// show prints the lines that were hit, with those around them that -A, -B and -C ask for.
func (g given) show(out *strings.Builder, name string, lines []string, hits []int, label bool) {
	around := g.number('C')
	before, after := max(g.number('B'), around), max(g.number('A'), around)
	next := 0 // the first line that is not printed yet
	for _, h := range hits {
		from := max(h-before, next)
		if before+after > 0 && out.Len() > 0 && (next == 0 || from > next) {
			out.WriteString("--\n")
		}
		for i := from; i <= min(h+after, len(lines)-1) && out.Len() <= maxOutput; i++ {
			mark := "-"
			if _, hit := slices.BinarySearch(hits, i); hit {
				mark = ":"
			}
			if label {
				out.WriteString(name + mark)
			}
			if strings.Contains(g.flags, "n") {
				out.WriteString(strconv.Itoa(i+1) + mark)
			}
			out.WriteString(strings.TrimSuffix(lines[i], "\n") + "\n")
		}
		next = max(next, min(h+after, len(lines)-1)+1)
	}
}

// maxPattern is how many steps a pattern may have. Each character of the input can cost
// that many, and a short pattern such as (.?){1000} has thousands.
const maxPattern = 500

// compile is regexp.Compile for the pattern of a visitor.
func compile(pattern string) (*regexp.Regexp, error) {
	tree, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil, err
	}
	if steps(tree) > maxPattern {
		return nil, errors.New("regular expression is too big")
	}
	return regexp.Compile(pattern)
}

// steps is about how long a pattern is when its repetitions are written out.
func steps(re *syntax.Regexp) int {
	n := max(1, len(re.Rune)/4)
	for _, sub := range re.Sub {
		n += steps(sub)
	}
	if re.Op == syntax.OpRepeat {
		n *= max(re.Min, re.Max, 1)
	}
	return min(n, 1<<20)
}

// matcher compiles a grep pattern. Go's engine runs in linear time, so a visitor
// cannot make it slow. What it does not understand is searched for as it stands.
func matcher(pattern, flags string, extended bool) func(string) bool {
	re := regexp.QuoteMeta(pattern)
	if !strings.Contains(flags, "F") && len(pattern) <= 512 {
		re = pattern
		if !extended {
			// Basic patterns have the backslash the other way round: \\| is "or", | is itself.
			var b strings.Builder
			for i := 0; i < len(pattern); i++ {
				switch c := pattern[i]; {
				case c == '\\' && i+1 < len(pattern):
					i++
					if strings.IndexByte("|(){}+?", pattern[i]) < 0 {
						b.WriteByte('\\')
					}
					b.WriteByte(pattern[i])
				case strings.IndexByte("|(){}+?", c) >= 0:
					b.WriteByte('\\')
					b.WriteByte(c)
				default:
					b.WriteByte(c)
				}
			}
			re = b.String()
		}
	}
	if strings.Contains(flags, "w") {
		re = `\b(?:` + re + `)\b`
	}
	if strings.Contains(flags, "i") {
		re = "(?i)" + re
	}
	c, err := compile(re)
	if err != nil {
		return func(l string) bool { return strings.Contains(l, pattern) }
	}
	return func(l string) bool { return c.MatchString(l[:min(len(l), maxLine)]) } // a long line is slow
}

// recipe is what the arguments of awk, sed, cut or tr ask for.
type recipe struct {
	sep, fields string
	quiet       bool
	flags       string // of tr
	rest        []string
}

func newRecipe(name string, args []string) *recipe {
	c := &recipe{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		value := func(flag string) (string, bool) {
			v, ok := strings.CutPrefix(a, flag)
			if ok && v == "" && i+1 < len(args) {
				i++
				v = args[i]
			}
			return v, ok
		}
		if name == "cut" || name == "awk" {
			if v, ok := value(map[string]string{"cut": "-d", "awk": "-F"}[name]); ok {
				c.sep = v
				continue
			}
			if v, ok := value("-f"); ok && name == "cut" {
				c.fields = v
				continue
			}
		}
		switch {
		case a == "-n":
			c.quiet = true
		case name == "tr" && len(a) > 1 && a[0] == '-':
			c.flags += a[1:min(len(a), 10)]
		case len(a) > 1 && a[0] == '-':
		default:
			c.rest = append(c.rest, a)
		}
	}
	return c
}

// take removes the first n arguments, or as many as there are.
func (c *recipe) take(n int) (out []string) {
	out = c.rest[:min(n, len(c.rest))]
	c.rest = c.rest[len(out):]
	return
}

// editor turns line n of the input into what is printed, if anything.
type editor func(n int, l string) (string, bool)

// reshape is the part of awk, sed, cut and tr that is used for looking around.
func (sh *shell) reshape(name string, args []string, stdin string) (string, bool, bool) {
	c := newRecipe(name, args)
	var line editor
	problem := ""
	switch name {
	case "cut":
		line, problem = c.cut()
	case "awk":
		line, problem = c.awk()
	case "sed":
		line, problem = c.sed()
	case "tr":
		sets := c.take(2)
		if len(sets) == 0 || len(sets) == 1 && !strings.ContainsAny(c.flags, "ds") {
			return sh.fail("tr: missing operand\nTry 'tr --help' for more information.\n")
		}
		return translate(sets, c.flags, stdin), true, false
	}
	if problem != "" {
		return sh.fail(problem)
	}
	in, ok := sh.read(name, c.rest, stdin, false)
	var out strings.Builder
	n := 0
	for _, s := range in {
		for l := range strings.Lines(s.text) {
			if n++; sh.late() || out.Len() > maxOutput {
				break
			}
			if text, show := line(n, strings.TrimSuffix(l, "\n")); show {
				out.WriteString(text + "\n")
			}
		}
	}
	return out.String(), ok, false
}

func (c *recipe) cut() (line editor, problem string) {
	want, ok := ranges(c.fields)
	if !ok {
		return nil, "cut: you must specify a list of bytes, characters, or fields\nTry 'cut --help' for more information.\n"
	}
	sep := c.sep
	if sep == "" {
		sep = "\t"
	}
	return func(_ int, l string) (string, bool) {
		var out []string
		parts := strings.Split(l, sep)
		if len(parts) == 1 {
			return l, true
		}
		for i, f := range parts {
			if want(i + 1) {
				out = append(out, f)
			}
		}
		return strings.Join(out, sep), true
	}, ""
}

func (c *recipe) awk() (line editor, problem string) {
	program := c.take(1)
	if len(program) == 0 {
		return nil, "Usage: awk [-F fs][-v var=value][prog | -f progfile][file ...]\n"
	}
	m := awkPrint.FindStringSubmatch(program[0][:min(len(program[0]), maxLine)])
	if m == nil {
		return nil, "awk: line 1: syntax error at or near " + clean(program[0], 40) + "\n"
	}
	match := func(string) bool { return true }
	if m[1] != "" {
		match = matcher(strings.Trim(m[1], "/"), "", true)
	}
	wanted := strings.Split(m[2], ",")
	return func(_ int, l string) (string, bool) {
		if !match(l) {
			return "", false
		}
		parts := strings.Fields(l)
		if c.sep != "" {
			parts = strings.Split(l, c.sep)
		}
		var out []string
		size := 0
		for _, f := range wanted {
			if size > maxOutput { // printing a long line again and again fills the memory
				break
			}
			text := ""
			for _, one := range awkField.FindAllString(firstOf(strings.TrimSpace(f), "$0"), -1) {
				if len(text) <= maxOutput {
					text += field(one, l, parts) // without a comma they are joined
				}
			}
			out = append(out, text)
			size += len(out[len(out)-1]) + 1
		}
		return strings.Join(out, " "), true
	}, ""
}

// field is what awk knows as $0, $1 or $NF.
func field(f, l string, parts []string) string {
	switch f {
	case "$0":
		return l
	case "$NF":
		return append([]string{""}, parts...)[len(parts)]
	}
	if n, _ := strconv.Atoi(f[1:]); n > 0 && n <= len(parts) {
		return parts[n-1]
	}
	return ""
}

func (c *recipe) sed() (line editor, problem string) {
	program := c.take(1)
	if len(program) == 0 {
		return nil, "Usage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...\n"
	}
	want, ok := ranges(strings.ReplaceAll(strings.TrimSuffix(program[0], "p"), ",", "-"))
	if !c.quiet || !ok || !strings.HasSuffix(program[0], "p") {
		return func(_ int, l string) (string, bool) { return l, true }, "" // close enough for a pipe
	}
	return func(n int, l string) (string, bool) { return l, want(n) }, ""
}

// translate is tr. Of its flags it knows d to delete, s to squeeze and c for all other
// characters. Without d and s it needs two sets.
func translate(sets []string, flags, text string) string {
	first, last := charset(sets[0]), charset(sets[len(sets)-1])
	remove, squeeze, others := strings.Contains(flags, "d"), strings.Contains(flags, "s"), strings.ContainsAny(flags, "cC")
	place, squeezed := map[rune]int{}, map[rune]bool{}
	for i, r := range first {
		if _, twice := place[r]; !twice {
			place[r] = i
		}
	}
	for _, r := range last {
		squeezed[r] = true
	}
	before := rune(-1)
	return strings.Map(func(r rune) rune {
		i, in := place[r]
		if in != others {
			if remove {
				return -1
			}
			if others {
				i = len(last) // all of them become the last one
			}
			if len(sets) == 2 && len(last) > 0 {
				r = last[min(i, len(last)-1)]
			}
		}
		if again := squeeze && r == before && squeezed[r] != (others && len(sets) == 1); again {
			return -1
		}
		before = r
		return r
	}, text)
}

var awkField = regexp.MustCompile(`\$(?:[0-9]{1,3}|NF)`)

var awkPrint = regexp.MustCompile(`^\s*(/[^/]*/)?\s*\{\s*print\s*((?:\$(?:[0-9]{1,3}|NF)\s*,?\s*)*)\}\s*$`)

// ranges reads a list such as 1,3-5,7- and says whether a number is in it.
func ranges(list string) (func(int) bool, bool) {
	var all [][2]int
	for _, part := range strings.SplitN(list, ",", 100) {
		a, b, span := strings.Cut(part, "-")
		if part == "" || part == "-" {
			return nil, false
		}
		from, to := 1, 1<<30
		var err, err2 error
		if a != "" {
			from, err = strconv.Atoi(a)
		}
		if !span {
			to = from
		} else if b != "" {
			to, err2 = strconv.Atoi(b)
		}
		if err != nil || err2 != nil || from < 1 {
			return nil, false
		}
		all = append(all, [2]int{from, to})
	}
	return func(n int) bool {
		return slices.ContainsFunc(all, func(r [2]int) bool { return n >= r[0] && n <= r[1] })
	}, true
}

// charset spells out a-z for tr.
func charset(s string) []rune {
	r := []rune(unescape(strings.NewReplacer("[:lower:]", "a-z", "[:upper:]", "A-Z", "[:digit:]", "0-9").Replace(s)))
	var out []rune
	for i := 0; i < len(r); i++ {
		if i+2 < len(r) && r[i+1] == '-' && r[i] <= r[i+2] && r[i+2]-r[i] < 128 {
			for c := r[i]; c <= r[i+2]; c++ {
				out = append(out, c)
			}
			i += 2
			continue
		}
		out = append(out, r[i])
	}
	return out
}

func counted(lines []string) string {
	var out strings.Builder
	for i := 0; i < len(lines); {
		n := 1
		for i+n < len(lines) && lines[i+n] == lines[i] {
			n++
		}
		fmt.Fprintf(&out, "%7d %s", n, lines[i])
		i += n
	}
	return out.String()
}

// tallies is what wc prints about its inputs, of which all is the whole text.
func tallies(flags string, in []source, all string) string {
	width := len(strconv.Itoa(len(all)))
	if in == nil || in[0].name == "" {
		width = 7
	}
	text := ""
	for _, s := range in {
		text += tally(flags, s, width)
	}
	if len(in) > 1 {
		text += tally(flags, source{"total", all}, width)
	}
	return text
}

// tally is a line of wc.
func tally(flags string, s source, width int) string {
	var out []string
	add := func(flag string, n int) {
		if strings.Contains(flags, flag) || !strings.ContainsAny(flags, "lwc") {
			out = append(out, strconv.Itoa(n))
		}
	}
	add("l", strings.Count(s.text, "\n"))
	add("w", len(strings.Fields(s.text)))
	add("c", len(s.text))
	if len(out) > 1 || s.name == "total" {
		for i := range out {
			out[i] = fmt.Sprintf("%*s", width, out[i])
		}
	}
	if s.name != "" {
		out = append(out, s.name)
	}
	return strings.Join(out, " ") + "\n"
}

func leading(s string) int {
	s = strings.TrimSpace(s)
	end := strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' })
	if end < 0 {
		end = len(s)
	}
	n, _ := strconv.Atoi(s[:min(end, 15)])
	return n
}

func unescape(s string) string {
	return strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\t`, "\t", `\r`, "\r", `\0`, "\x00", `\e`, "\x1b", `\033`, "\x1b", `\x1b`, "\x1b").Replace(s)
}

// format is printf with %s, %d and %%. It uses the format again while there are
// arguments left, as the real one does.
func format(f string, args []string) string {
	f = unescape(f)
	var out strings.Builder
	for {
		used := false
		for i := 0; i < len(f); i++ {
			if f[i] != '%' || i+1 == len(f) {
				out.WriteByte(f[i])
				continue
			}
			i++
			switch f[i] {
			case '%':
				out.WriteByte('%')
			case 's', 'd', 'b':
				value := ""
				if f[i] == 'd' {
					value = "0"
				}
				if len(args) > 0 {
					value, args, used = args[0], args[1:], true
				}
				out.WriteString(value)
			default:
				out.WriteString(f[i-1 : i+1])
			}
		}
		if len(args) == 0 || !used || out.Len() > maxOutput {
			return out.String()
		}
	}
}
