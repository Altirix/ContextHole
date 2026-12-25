package trap

import (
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

// filter runs the commands that turn text into text.
func (sh *shell) filter(name string, args []string, stdin string) (string, bool, bool) {
	flags, rest := options(args)
	count := 10
	switch name {
	case "grep", "egrep":
		return sh.search(name, args, stdin)
	case "head", "tail":
		count, rest = countOf(args, rest, count)
	case "awk", "sed", "cut", "tr":
		return sh.reshape(name, args, stdin)
	case "tee":
		for _, f := range rest {
			if message := sh.save(f, stdin, strings.Contains(flags, "a")); message != "" {
				sh.fail("tee" + strings.TrimPrefix(message, sh.name))
			}
		}
		return stdin, sh.errs == "", false
	}
	in, ok := sh.read(name, rest, stdin, false)
	var all strings.Builder
	for _, s := range in {
		all.WriteString(s.text)
	}
	text := all.String()
	lines := slices.Collect(strings.Lines(text))
	switch name {
	case "head":
		text = strings.Join(lines[:min(count, len(lines))], "")
	case "tail":
		text = strings.Join(lines[max(0, len(lines)-count):], "")
	case "sort", "uniq":
		text = ordered(name, flags, lines)
	case "wc":
		text = tallies(flags, in, text)
	case "base64":
		if !strings.Contains(flags, "d") {
			return wrapped(text), ok, false
		}
		b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text), ""))
		if err != nil {
			return sh.fail("base64: invalid input\n")
		}
		text = string(b)
	}
	return text, ok, false
}

// search is grep, from its arguments on.
func (sh *shell) search(name string, args []string, stdin string) (string, bool, bool) {
	flags, rest := options(args)
	pattern := ""
	if i := slices.Index(args, "-e"); i >= 0 && i+1 < len(args) {
		pattern = args[i+1]
		rest = slices.DeleteFunc(rest, func(r string) bool { return r == pattern })
	} else if len(rest) == 0 {
		return sh.fail("Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n")
	} else {
		pattern, rest = rest[0], rest[1:]
	}
	deep := strings.ContainsAny(flags, "rR")
	if deep && len(rest) == 0 {
		rest = []string{"."}
	}
	in, ok := sh.read(name, rest, stdin, deep)
	text, found := sh.grep(pattern, flags, name == "egrep", deep || len(rest) > 1, in)
	return text, found && ok, false
}

// countOf finds how many lines head or tail should show, and takes that number out of rest.
func countOf(args, rest []string, count int) (int, []string) {
	for i, a := range args {
		if n, err := strconv.Atoi(strings.TrimLeft(a, "-nc")); err == nil && n >= 0 {
			count = n
			if i > 0 && args[i-1] == "-n" {
				rest = slices.DeleteFunc(rest, func(r string) bool { return r == a })
			}
		}
	}
	return count, rest
}

// ordered is sort and uniq.
func ordered(name, flags string, lines []string) string {
	if last := len(lines) - 1; last >= 0 && !strings.HasSuffix(lines[last], "\n") {
		lines[last] += "\n"
	}
	if name == "sort" {
		slices.SortStableFunc(lines, func(a, b string) int {
			if strings.Contains(flags, "n") {
				if x, y := leading(a), leading(b); x != y {
					return x - y
				}
			}
			return strings.Compare(a, b)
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

// wrapped is text in base64, in lines of 76 characters.
func wrapped(text string) string {
	text = base64.StdEncoding.EncodeToString([]byte(text))
	var out strings.Builder
	for len(text) > 76 {
		out.WriteString(text[:76] + "\n")
		text = text[76:]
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

func (sh *shell) grep(pattern, flags string, extended, named bool, in []source) (string, bool) {
	match := matcher(pattern, flags, extended || strings.Contains(flags, "E"))
	var out strings.Builder
	found := false
	for _, s := range in {
		name := ""
		if named && !strings.Contains(flags, "h") {
			name = s.name + ":"
		}
		hits, n := 0, 0
		for l := range strings.Lines(s.text) {
			if n++; sh.late() {
				return "", false
			}
			l = strings.TrimSuffix(l, "\n")
			if match(l) == strings.Contains(flags, "v") {
				continue
			}
			hits++
			if strings.ContainsAny(flags, "clq") || out.Len() > maxOutput {
				continue
			}
			out.WriteString(name)
			if strings.Contains(flags, "n") {
				fmt.Fprintf(&out, "%d:", n)
			}
			out.WriteString(l + "\n")
		}
		found = found || hits > 0
		switch {
		case strings.Contains(flags, "q"):
		case strings.Contains(flags, "l"):
			if hits > 0 {
				out.WriteString(s.name + "\n")
			}
		case strings.Contains(flags, "c"):
			fmt.Fprintf(&out, "%s%d\n", name, hits)
		}
	}
	return out.String(), found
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
	sep, fields   string
	quiet, remove bool
	rest          []string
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
		case a == "-d":
			c.remove = true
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
		if len(sets) == 0 || len(sets) == 1 && !c.remove {
			return sh.fail("tr: missing operand\nTry 'tr --help' for more information.\n")
		}
		return translate(sets, c.remove, stdin), true, false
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
			out = append(out, field(strings.TrimSpace(f), l, parts))
			size += len(out[len(out)-1]) + 1
		}
		return strings.Join(out, " "), true
	}, ""
}

// field is what awk knows as $0, $1 or $NF.
func field(f, l string, parts []string) string {
	switch f {
	case "", "$0":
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

// translate is tr. Without remove it needs two sets.
func translate(sets []string, remove bool, text string) string {
	var to []rune
	if !remove {
		to = charset(sets[1])
	}
	become := map[rune]rune{}
	for i, r := range charset(sets[0]) {
		if _, twice := become[r]; twice {
			continue
		}
		if remove {
			become[r] = -1
		} else if len(to) > 0 {
			become[r] = to[min(i, len(to)-1)]
		}
	}
	return strings.Map(func(r rune) rune {
		if c, ok := become[r]; ok {
			return c
		}
		return r
	}, text)
}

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
