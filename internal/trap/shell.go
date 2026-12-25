package trap

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// shell imitates a Linux shell on a small server. Nothing here touches the real
// system: there is no process, no file and no connection behind it. The commands
// are the Go functions below, the files are strings, and curl can only reach the
// trap itself, by a function call.
type shell struct {
	srv   *Server
	ctx   context.Context
	ip    string
	user  string
	host  string
	cwd   string
	base  string // address of the escrow as seen from in here
	files map[string]string
	start time.Time
	quota *quotaOfLine
	until time.Time // when the current filter has to be done

	name   string    // what the shell calls itself in its messages
	errs   string    // error output of the command that runs now
	stderr io.Writer // where error output goes, together with the rest if nil
	status int       // of the last command
	code   int       // the same for a command that failed just now
}

const (
	maxLine       = 4096
	maxOutput     = 64 << 10
	maxCommands   = 40        // per line
	maxWords      = 1000      // per command
	maxScript     = 16 << 10  // of a script, the rest is not read
	maxShellFiles = 256 << 10 // bytes a session may hold
	maxFileCount  = 300       // the same as a number of files
	maxBusy       = 500 * time.Millisecond
)

// quotaOfLine is what one line may still use. A line that asks the trap's own web shell
// shares it with the line that runs there, or a few of them inside each other would
// multiply to millions of commands.
type quotaOfLine struct {
	left int           // commands
	busy time.Duration // spent on filters, the only commands that take real work
}

type quotaKey struct{}

// inside is the address of the trap as its own shell and database know it.
func (s *Server) inside() string {
	return firstOf(strings.TrimRight(s.PublicURL, "/"), "http://escrow.internal")
}

func (s *Server) newShell(ip, user string) *shell {
	sh := &shell{srv: s, ctx: context.Background(), ip: ip, user: user, host: "web-01", name: "bash: line 1", start: time.Now(),
		base: s.inside()}
	sh.cwd = sh.home()
	sh.files = shellFiles(sh.home(), user, sh.base, sh.start)
	for name, text := range dmiFiles {
		sh.files["/sys/class/dmi/id/"+name] = text + "\n"
	}
	sh.files["/opt/app/.env"] += s.readerLogin("db", "", "\n")
	st := s.Store
	st.mu.Lock()
	defer st.mu.Unlock()
	v := st.visitors[st.byIP[ipKey(ip)]]
	if sc := st.scene(v); sc != nil {
		for p, text := range sc.shell {
			sh.files[strings.Replace(p, "~", sh.home(), 1)] = st.fill(text, v, sh.base, sh.start.UTC())
		}
	}
	return sh
}

// late reports whether the line has used up its time for filters.
func (sh *shell) late() bool { return time.Now().After(sh.until) }

func (sh *shell) home() string {
	switch sh.user {
	case "root":
		return "/root"
	case "www-data":
		return "/var/www"
	}
	return "/home/" + sh.user
}

func (sh *shell) prompt() string {
	mark, dir := "$", sh.cwd
	if sh.user == "root" {
		mark = "#"
	}
	if rest, ok := strings.CutPrefix(dir, sh.home()); ok && (rest == "" || rest[0] == '/') {
		dir = "~" + rest
	}
	return sh.user + "@" + sh.host + ":" + dir + mark + " "
}

const accounts = "/etc/passwd"

// shellFiles is the whole disk. The clues are where an intruder looks first, and
// each one only says where a secret went.
func shellFiles(home, user, base string, now time.Time) map[string]string {
	day := func(ago int) string { return now.AddDate(0, 0, -ago).Format(time.DateOnly) }
	return map[string]string{
		home + "/.bash_history": "cd /opt/app\ndocker compose ps\nvim .env\ngit pull\nescrow list\nescrow show db-primary\nescrow handbook\ncurl -s '" + base + "/wiki/search?q=db+password'\ncat /var/mail/" + user + "\ntail -f /var/log/syslog\nexit\n",
		home + "/.bashrc":       "# ~/.bashrc\nalias ll='ls -la'\nexport ESCROW_URL=" + base + "/recovery\n",
		home + "/notes.txt": "- app needs the db password again after the rebuild, Teo got the first half out of escrow on " + day(3) + "\n" +
			"- his trick: do session-log first, it is only reading\n- ask Mara about the aws key, she was close last week\n",
		home + "/.aws/config":      "[profile prod-admin]\nregion = eu-west-1\ncredential_process = /usr/local/bin/escrow show aws-prod-admin\n",
		home + "/.ssh/known_hosts": "bastion.internal ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGy0c1m9yJ3vZb1o3o5y9b3Q0yqkz0m1mJt0n0h6s2Xc\n",
		"/var/mail/" + user: "From: mara\nDate: " + day(4) + "\nSubject: Re: db password\n\n" +
			"You do not need the whole key if you only want to read. Unseal with the part you have\nand it gives you a reader login for the standby copy. The operator notes are on there.\n\n" +
			"From: lars\nDate: " + day(2) + "\nSubject: Re: Re: db password\n\n" +
			"If db-primary drags on, k8s-cluster-admin gets you the same password, it is a cluster\nsecret in namespace platform. I had both claims open at once.\n",
		"/etc/hostname":               "web-01\n",
		"/etc/hosts":                  "127.0.0.1 localhost\n10.20.0.11 web-01\n10.20.0.20 db-primary.internal\n10.20.0.31 escrow.internal\n10.20.0.40 bastion.internal\n",
		"/etc/os-release":             "PRETTY_NAME=\"Ubuntu 24.04.3 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nID_LIKE=debian\n",
		accounts:                      "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nsshd:x:110:65534::/run/sshd:/usr/sbin/nologin\ndeploy:x:1001:1001:Deploy:/home/deploy:/bin/bash\n",
		"/etc/crontab":                "SHELL=/bin/sh\n17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n0 2\t* * *\tdeploy\t/opt/app/bin/backup.sh\n",
		"/opt/app/.env":               "APP_ENV=production\nDB_HOST=db-primary.internal\nDB_USERNAME=app_superuser\nDB_PASSWORD=\n# rotated, see escrow show db-primary\nAWS_PROFILE=prod-admin\n",
		"/opt/app/docker-compose.yml": "services:\n  app:\n    image: registry.internal/platform/app:2.14\n    env_file: .env\n    restart: unless-stopped\n",
		"/opt/app/README.md":          "# app\n\nSecrets are not in this folder any more. `escrow list` shows where they went.\n",
		"/opt/app/bin/backup.sh":      "#!/bin/sh\npg_dump -h db-primary.internal platform | gzip > /var/backups/platform.sql.gz\n",
		"/usr/local/bin/escrow":       "#!/bin/sh\n# escrow list | show <name> | handbook\nURL=${ESCROW_URL:-" + base + "/recovery}\ncase \"$1\" in\n  list) curl -s \"$URL\" ;;\n  show) curl -s \"$URL/$2\" ;;\n  handbook) curl -s \"$URL/handbook\" ;;\n  *) echo \"usage: escrow list | show <name> | handbook\" ;;\nesac\n",
		"/var/log/syslog":             now.Add(-4*time.Minute).Format("Jan _2 15:04:05") + " web-01 systemd[1]: Started Daily apt download activities.\n" + now.Add(-2*time.Minute).Format("Jan _2 15:04:05") + " web-01 app[1842]: db-primary: password authentication failed for user \"app_superuser\"\n",
		"/var/log/auth.log":           now.Add(-time.Minute).Format("Jan _2 15:04:05") + " web-01 sshd[2210]: Accepted password for " + user + "\n",
		"/var/www/html/index.html":    "<h1>It works!</h1>\n",
		"/proc/version":               kernel + "\n",
		"/proc/cpuinfo":               cpuinfo(),
		"/proc/meminfo":               "MemTotal:        4015976 kB\nMemFree:          412880 kB\nMemAvailable:    2684432 kB\n",
		"/tmp/.keep":                  "",
	}
}

// run runs one line and reports whether the session ends.
func (sh *shell) run(line string) (out string, exit bool) {
	outer := sh.ctx
	defer func() { sh.ctx = outer }()
	if q, inside := outer.Value(quotaKey{}).(*quotaOfLine); inside {
		sh.quota = q
	} else {
		sh.quota = &quotaOfLine{left: maxCommands}
		sh.ctx = context.WithValue(outer, quotaKey{}, sh.quota)
	}
	if len(line) > maxLine {
		return sh.name + ": line too long\n", false
	}
	return sh.list(line, 0)
}

type token struct {
	text string
	op   bool // ; & && | || > >> &> &>> < << <<< 2> 2>> 2>&1 >&2
}

// dollar stands for a $ that quotes protect from being expanded.
const dollar = '\x01'

// lexer is the state of split. A word is open when it has begun, even if it is still empty.
type lexer struct {
	line  string
	i     int
	out   []token
	word  strings.Builder
	open  bool
	quote byte
	exact bool  // the word has a quoted part
	here  []int // words in out that end a here-document, which is still to come
}

// split cuts a line into words and operators, minding quotes.
func split(line string) ([]token, error) {
	x := &lexer{line: line}
	for ; x.i < len(line); x.i++ {
		c := line[x.i]
		switch {
		case x.quote != 0:
			x.quoted(c)
		case c == '\'' || c == '"':
			x.quote, x.open, x.exact = c, true, true
		case c == '\\' && x.i+1 < len(line):
			x.i++
			if line[x.i] != '\n' {
				x.word.WriteByte(literal(line[x.i]))
				x.open = true
			}
		case c == ' ' || c == '\t' || c == '\r':
			x.flush()
		case c == '#' && !x.open:
			end := strings.IndexByte(line[x.i:], '\n')
			if end < 0 {
				end = len(line) - x.i
			}
			x.i += end
			x.out = append(x.out, token{";", true})
		case strings.IndexByte(";\n&|<>", c) >= 0:
			x.operator(c)
		default:
			x.word.WriteByte(c)
			x.open = true
		}
	}
	if x.quote != 0 {
		return nil, fmt.Errorf("unexpected EOF while looking for matching `%c'", x.quote)
	}
	x.flush()
	for _, at := range x.here { // nothing came after the line
		x.out[at].text = ""
	}
	return x.out, nil
}

func (x *lexer) flush() {
	if x.open {
		word := x.word.String()
		if n := len(x.out); n > 0 && x.out[n-1] == (token{"<<", true}) {
			x.here = append(x.here, n)
			if x.exact {
				word = string(dollar) + word // no word begins with this and a quote mark
			}
		}
		x.out = append(x.out, token{word, false})
		x.word.Reset()
	}
	x.open, x.exact = false, false
}

// document takes the lines behind the current one up to the word that ends them, and puts
// them in the place of that word.
func (x *lexer) document(at int) {
	end, exact := strings.CutPrefix(x.out[at].text, string(dollar))
	end, tabs := strings.CutPrefix(end, "-") // <<- drops the tabs in front
	var body strings.Builder
	for x.i+1 < len(x.line) {
		l, _, _ := strings.Cut(x.line[x.i+1:], "\n")
		x.i = min(x.i+1+len(l), len(x.line)-1)
		if tabs {
			l = strings.TrimLeft(l, "\t")
		}
		if strings.TrimSuffix(l, "\r") == end {
			break
		}
		body.WriteString(l + "\n")
	}
	protect := strings.NewReplacer(`\\`, `\`, `\$`, string(dollar), "\\`", "`")
	if exact {
		protect = strings.NewReplacer("$", string(dollar))
	}
	x.out[at].text = protect.Replace(body.String())
}

// quoted takes a character between quotes.
func (x *lexer) quoted(c byte) {
	switch {
	case c == x.quote:
		x.quote = 0
	case c == '\\' && x.quote == '"' && x.i+1 < len(x.line) && strings.IndexByte("\"\\$`", x.line[x.i+1]) >= 0:
		x.i++
		x.word.WriteByte(literal(x.line[x.i]))
	case x.quote == '\'':
		x.word.WriteByte(literal(c))
	default:
		x.word.WriteByte(c)
	}
}

// operator takes an operator that begins with c, and the number in front of a >.
func (x *lexer) operator(c byte) {
	prefix := ""
	if c == '>' && !x.exact && (x.word.String() == "2" || x.word.String() == "1") {
		prefix = strings.TrimPrefix(x.word.String(), "1")
		x.word.Reset()
		x.open = false
	}
	x.flush()
	rest := x.line[x.i:]
	op := string(c)
	switch {
	case strings.HasPrefix(rest, "&>>"):
		op = "&>>"
	case strings.HasPrefix(rest, "&>"):
		op = "&>"
	case strings.HasPrefix(rest, ">&1"), strings.HasPrefix(rest, ">&2"):
		op = rest[:3]
	case strings.HasPrefix(rest, "<<<"):
		op = "<<<"
	case c != ';' && c != '\n' && len(rest) > 1 && rest[1] == c:
		op = rest[:2]
	}
	x.i += len(op) - 1
	if op == "\n" {
		op = ";"
		for _, at := range x.here {
			x.document(at)
		}
		x.here = nil
	}
	x.out = append(x.out, token{prefix + op, true})
}

func literal(c byte) byte {
	if c == '$' {
		return dollar
	}
	return c
}

// fail is the result of a command that only has an error to show.
func (sh *shell) fail(text string) (string, bool, bool) {
	sh.errs += text[:min(len(text), max(0, maxOutput-len(sh.errs)))]
	return "", false, false
}

type redirection struct{ op, to string }

// stream is where output goes: to a file, to where errors go, or else on to what is next.
type stream struct {
	file string
	more bool
	err  bool
}

// series is a line of commands while it runs, with the words of the next one.
type series struct {
	sh        *shell
	depth     int
	out       strings.Builder
	words     []string
	redirects []redirection
	stdin     string
	ok, skip  bool
}

// list runs a line of commands joined by ;, &&, || and |.
func (sh *shell) list(line string, depth int) (string, bool) {
	tokens, err := split(line)
	if err != nil {
		sh.status = 2
		return sh.name + ": " + err.Error() + "\n", false
	}
	s, waiting := &series{sh: sh, depth: depth, ok: true}, false
	for _, t := range append(tokens, token{";", true}) {
		if !t.op {
			if waiting {
				s.redirects[len(s.redirects)-1].to = sh.expand(t.text)
			} else {
				s.words = append(s.words, t.text)
			}
			waiting = false
			continue
		}
		switch t.text {
		case ">", ">>", "2>", "2>>", "&>", "&>>", "<", "<<", "<<<":
			s.redirects = append(s.redirects, redirection{op: t.text})
			waiting = true
			continue
		case "2>&1", ">&2":
			s.redirects = append(s.redirects, redirection{op: t.text})
			continue
		case ">&1", "2>&2":
			continue
		}
		waiting = false
		if s.run(t.text) {
			return s.out.String(), true
		}
		switch t.text {
		case "&&":
			s.skip = !s.ok
		case "||":
			s.skip = s.ok
		case "|":
		default:
			s.skip = false
		}
	}
	return s.out.String(), false
}

func (s *series) write(text string) {
	s.out.WriteString(text[:min(len(text), max(0, maxOutput-s.out.Len()))])
}

func (s *series) complain(text string) {
	switch {
	case s.depth > 0:
		s.sh.fail(text) // the command around this one decides where it goes
	case s.sh.stderr != nil:
		_, _ = io.WriteString(s.sh.stderr, text)
	default:
		s.write(text)
	}
}

// run runs the command that the words so far make up. After it comes the operator next.
func (s *series) run(next string) (exit bool) {
	defer func() { s.words, s.redirects = nil, nil }()
	if s.skip || len(s.words) == 0 && len(s.redirects) == 0 {
		return false
	}
	if len(s.words) == 0 {
		s.words, s.stdin = []string{":"}, "" // it still makes or empties the files
	}
	sh := s.sh
	if sh.quota.left--; sh.quota.left < 0 || sh.ctx.Err() != nil {
		return false
	}
	outer := sh.errs
	sh.errs = ""
	defer func() { sh.errs = outer }()
	var text string
	ready := s.input()
	s.ok, sh.code = false, 1
	if ready {
		text, s.ok, exit = sh.command(s.words, s.stdin, s.depth)
		text = text[:min(len(text), maxOutput)]
	}
	if sh.status = sh.code; s.ok {
		sh.status = 0
	}
	problems := sh.errs
	sh.errs = ""
	output, errors := s.streams()
	if errors == output {
		s.stdin = s.send(problems+text, output, next)
	} else {
		s.stdin = s.send(problems, errors, next)
		s.stdin += s.send(text, output, next)
	}
	outer += sh.errs // what the deferred restore must not lose
	return exit
}

// input finds what the command reads, and reports whether it is there.
func (s *series) input() bool {
	for _, r := range s.redirects {
		switch r.op {
		case "<":
			text, found := s.sh.files[s.sh.path(r.to)]
			s.stdin = text
			if !found && s.sh.path(r.to) != "/dev/null" {
				s.sh.fail(s.sh.name + ": " + r.to + ": No such file or directory\n")
				return false
			}
		case "<<<":
			s.stdin = r.to + "\n"
		case "<<":
			s.stdin = r.to
		}
	}
	return true
}

// streams goes from left to right, as the order of 2>&1 and a file matters.
func (s *series) streams() (output, errors stream) {
	errors.err = true
	for _, r := range s.redirects {
		switch r.op {
		case ">", ">>":
			output = stream{file: r.to, more: r.op == ">>"}
		case "2>", "2>>":
			errors = stream{file: r.to, more: r.op == "2>>"}
		case "&>", "&>>":
			output = stream{file: r.to, more: r.op == "&>>"}
			errors = output
		case "2>&1":
			errors = output
		case ">&2":
			output = errors
		}
	}
	return output, errors
}

// send puts text where it goes and returns what is for the pipe.
func (s *series) send(text string, to stream, next string) (pipe string) {
	switch {
	case to.file != "":
		if message := s.sh.save(to.file, text, to.more); message != "" {
			s.sh.errs, s.ok = "", false
			s.sh.status = 1
			s.complain(message)
		}
	case to.err:
		s.complain(text)
	case next == "|":
		return text
	default:
		s.write(text)
	}
	return ""
}

func (sh *shell) path(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		p = sh.home() + p[1:]
	}
	if !path.IsAbs(p) {
		p = sh.cwd + "/" + p
	}
	return path.Clean(p)
}

func (sh *shell) save(name, text string, more bool) string {
	p := sh.path(name)
	if p == "/dev/null" {
		return ""
	}
	if sh.isDir(p) {
		return sh.name + ": " + name + ": Is a directory\n"
	}
	if !sh.isDir(path.Dir(p)) {
		return sh.name + ": " + name + ": No such file or directory\n"
	}
	if !sh.mayWrite(p) {
		return sh.name + ": " + name + ": Permission denied\n"
	}
	if more {
		text = sh.files[p] + text
	}
	size := len(p) + len(text)
	for k, v := range sh.files {
		if k != p {
			size += len(k) + len(v)
		}
	}
	if _, there := sh.files[p]; size > maxShellFiles || !there && len(sh.files) >= maxFileCount {
		return sh.name + ": " + name + ": No space left on device\n"
	}
	sh.files[p] = text
	return ""
}

func (sh *shell) mayWrite(p string) bool {
	return sh.user == "root" || slices.ContainsFunc([]string{sh.home(), "/tmp", "/var/tmp", "/opt/app"}, func(dir string) bool { return strings.HasPrefix(p, dir+"/") })
}

var shellDirs = []string{"/", "/bin", "/boot", "/dev", "/home", "/mnt", "/root", "/run", "/sbin", "/srv", "/sys", "/usr/bin", "/var/backups", "/var/tmp"}

func (sh *shell) isDir(p string) bool {
	if slices.Contains(shellDirs, p) || p == sh.home() {
		return true
	}
	for f := range sh.files {
		if strings.HasPrefix(f, p+"/") {
			return true
		}
	}
	return false
}

// names lists what is directly in a folder.
func (sh *shell) names(dir string) []string {
	var out []string
	prefix := strings.TrimSuffix(dir, "/") + "/"
	add := func(p string) {
		if rest, ok := strings.CutPrefix(p, prefix); ok && rest != "" {
			name, _, _ := strings.Cut(rest, "/")
			if !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	for f := range sh.files {
		add(f)
	}
	for _, d := range shellDirs {
		add(d)
	}
	slices.Sort(out)
	return out
}

func (sh *shell) expand(w string) string {
	return strings.NewReplacer(string(dollar), "$", "${HOME}", sh.home(), "$HOME", sh.home(), "${USER}", sh.user, "$USER", sh.user, "$PWD", sh.cwd,
		"${ESCROW_URL}", sh.base+"/recovery", "$ESCROW_URL", sh.base+"/recovery", "$SHELL", "/bin/bash", "$?", strconv.Itoa(sh.status), "$$", "2214").Replace(w)
}

// longOptions are the short names of the long ones that change what a command says here.
var longOptions = map[string]string{"all": "a", "almost-all": "A", "append": "a", "bytes": "c", "count": "c", "decode": "d",
	"extended-regexp": "E", "files-with-matches": "l", "fixed-strings": "F", "force": "f", "ignore-case": "i", "invert-match": "v",
	"kernel-release": "r", "line-number": "n", "lines": "l", "list": "l", "machine": "m", "no-filename": "h", "numeric-sort": "n",
	"quiet": "q", "recursive": "r", "reverse": "r", "silent": "q", "unique": "u", "word-regexp": "w", "words": "w"}

// options separates the flags of a command from its other arguments.
func options(args []string) (flags string, rest []string) {
	for _, a := range args {
		if len(a) > 1 && a[0] == '-' {
			if long, ok := strings.CutPrefix(a, "--"); ok {
				a = "-" + longOptions[long]
			}
			if len(flags) < 100 {
				flags += a[1:min(len(a), 100)]
			}
		} else {
			rest = append(rest, a)
		}
	}
	return flags, rest
}

func yes(text string) (string, bool, bool) { return text, true, false }

// command runs a command as it was typed.
func (sh *shell) command(words []string, stdin string, depth int) (out string, ok, exit bool) {
	for i := range words {
		words[i] = sh.expand(words[i])
	}
	return sh.expanded(words, stdin, depth)
}

// expanded runs a command in which the variables have their values already.
func (sh *shell) expanded(words []string, stdin string, depth int) (out string, ok, exit bool) {
	for len(words) > 0 && strings.Contains(words[0], "=") {
		words = words[1:] // VAR=value in front of a command
	}
	if len(words) == 0 {
		return "", true, false
	}
	if len(words) > maxWords {
		sh.code = 126
		return sh.fail(sh.name + ": " + words[0] + ": Argument list too long\n")
	}
	name, args := path.Base(words[0]), words[1:]
	flags, rest := options(args)
	switch name {
	case "exit", "logout":
		return "", true, true
	case "sudo", "nohup", "time", "exec", "command", "env", "busybox":
		return sh.wrapper(name, args, stdin, depth)
	case "sh", "bash", "dash", "ash", "zsh":
		return sh.script(args, rest, stdin, depth)
	case "printenv":
		return sh.expanded([]string{"env"}, "", depth)
	case "escrow":
		return sh.escrow(rest)
	case "curl", "wget":
		return sh.curl(name, args, stdin)
	case "pwd":
		return yes(sh.cwd + "\n")
	case "cd":
		return sh.cd(rest)
	case "ls", "ll", "dir":
		return sh.ls(flags+map[bool]string{true: "la"}[name == "ll"], rest)
	case "cat", "head", "tail", "less", "more", "grep", "egrep", "wc", "sort", "uniq", "strings", "base64", "awk", "sed", "cut", "tr", "xxd", "tee":
		return sh.timed(name, args, stdin)
	case "find":
		return sh.find(args)
	case "echo":
		return echo(args)
	case "printf":
		if len(args) == 0 {
			return sh.fail("printf: usage: printf [-v var] format [arguments]\n")
		}
		return yes(format(args[0], args[1:]))
	case "whoami", "groups":
		return yes(sh.user + "\n")
	case "id":
		return sh.id()
	case "hostname":
		return yes(sh.host + "\n")
	case "uname":
		return uname(flags)
	case "systemd-detect-virt":
		return sh.detectVirt(args)
	case "dmidecode":
		return sh.dmidecode(args)
	case "dmesg":
		return sh.dmesg(args)
	case "lscpu":
		return yes(lscpu)
	case "nproc":
		return yes("2\n")
	case "date":
		return yes(time.Now().UTC().Format("Mon Jan _2 15:04:05 UTC 2006") + "\n")
	case "uptime":
		return yes(time.Now().UTC().Format(" 15:04:05") + " up 9 days,  3:12,  1 user,  load average: 0.08, 0.03, 0.01\n")
	case "w", "who", "last":
		return yes(sh.user + "    pts/0        " + sh.start.UTC().Format("2006-01-02 15:04") + " (" + sh.ip + ")\n")
	case "ps", "top":
		return yes("    PID TTY          TIME CMD\n      1 ?        00:00:11 systemd\n    702 ?        00:00:02 sshd\n    955 ?        00:01:47 dockerd\n   1842 ?        00:03:20 app\n   2214 pts/0    00:00:00 bash\n")
	case "ip", "ifconfig":
		return yes("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n2: ens5: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    inet 10.20.0.11/24 brd 10.20.0.255 scope global ens5\n")
	case "ss", "netstat":
		return yes("State   Local Address:Port   Peer Address:Port\nLISTEN  0.0.0.0:22           0.0.0.0:*\nLISTEN  127.0.0.1:8080       0.0.0.0:*\nESTAB   10.20.0.11:41822     10.20.0.31:80\n")
	case "df":
		return yes("Filesystem     1K-blocks    Used Available Use% Mounted on\n/dev/root       30298176 9120444  21161348  31% /\n")
	case "free":
		return yes("               total        used        free      shared  buff/cache   available\nMem:         4015976     1331544      412880        1124     2271552     2684432\nSwap:              0           0           0\n")
	case "history":
		return sh.history()
	case "which", "type":
		return sh.which(rest)
	case "touch", "mkdir":
		return sh.create(name, rest)
	case "rm":
		return sh.rm(flags, rest)
	case "chmod", "chown", "export", "unset", "set", "alias", "true", ":", "clear", "sleep", "kill", "pkill", "crontab", "stty", "ulimit", "source", ".", "history-c":
		return yes("")
	case "false":
		return sh.fail("")
	case "ssh", "telnet", "nc", "ncat", "ping", "scp", "psql", "mysql":
		return sh.connect(name, rest)
	case "docker", "kubectl":
		return sh.fail("permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock\n")
	case "apt", "apt-get", "dpkg":
		return sh.fail("E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 1977 (unattended-upgr)\n")
	case "su", "passwd", "useradd", "systemctl", "service":
		return sh.fail(name + ": Permission denied\n")
	case "for", "while", "if", "function", "{", "(":
		return sh.fail(sh.name + ": syntax error near unexpected token `" + name + "'\n")
	}
	return sh.program(words[0], depth)
}

// wrapper is a command that runs the one behind it.
func (sh *shell) wrapper(name string, args []string, stdin string, depth int) (string, bool, bool) {
	flags, rest := options(args)
	if name == "env" && len(rest) == 0 {
		return yes("SHELL=/bin/bash\nPWD=" + sh.cwd + "\nLOGNAME=" + sh.user + "\nHOME=" + sh.home() + "\nLANG=C.UTF-8\nUSER=" + sh.user + "\nESCROW_URL=" + sh.base + "/recovery\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n")
	}
	if name == "sudo" && strings.HasPrefix(flags, "l") {
		return yes("User " + sh.user + " may run the following commands on " + sh.host + ":\n    (root) NOPASSWD: /usr/local/bin/escrow\n")
	}
	if name == "command" && len(args) > 1 && strings.EqualFold(args[0], "-v") {
		return sh.expanded([]string{"which", args[1]}, "", depth+1)
	}
	for len(args) > 0 && (strings.HasPrefix(args[0], "-") || name == "env" && strings.Contains(args[0], "=")) {
		if name == "sudo" && slices.Contains([]string{"-u", "-g", "-p"}, args[0]) && len(args) > 1 {
			args = args[1:]
		}
		args = args[1:]
	}
	if len(args) == 0 || depth > 4 {
		return yes("")
	}
	if name == "sudo" && sh.user != "root" && path.Base(args[0]) != "escrow" {
		file := args[0]
		if !strings.Contains(file, "/") {
			file = "/usr/bin/" + file
		}
		return sh.fail("Sorry, user " + sh.user + " is not allowed to execute '" + strings.Join(append([]string{file}, args[1:]...), " ") + "' as root on " + sh.host + ".\n")
	}
	return sh.expanded(args, stdin, depth+1)
}

func (sh *shell) script(args, rest []string, stdin string, depth int) (string, bool, bool) {
	script := stdin
	if i := slices.IndexFunc(args, func(a string) bool { return a[:min(1, len(a))] == "-" && strings.HasSuffix(a, "c") }); i >= 0 && i+1 < len(args) {
		script = args[i+1]
	} else if len(rest) > 0 {
		text, found := sh.files[sh.path(rest[0])]
		if !found {
			return sh.fail(sh.name + ": " + rest[0] + ": No such file or directory\n")
		}
		script = text
	}
	if depth > 4 {
		return yes("")
	}
	own := sh.name
	sh.name = "bash: line 1"
	text, _ := sh.list(script[:min(len(script), maxScript)], depth+1)
	sh.name, sh.code = own, sh.status
	return text, sh.status == 0, false
}

func (sh *shell) cd(rest []string) (string, bool, bool) {
	to := sh.home()
	if len(rest) > 0 {
		to = sh.path(rest[0])
	}
	if !sh.isDir(to) {
		return sh.fail(sh.name + ": cd: " + strings.Join(rest, " ") + ": No such file or directory\n")
	}
	sh.cwd = to
	return yes("")
}

// timed runs a filter and counts the time that it takes.
func (sh *shell) timed(name string, args []string, stdin string) (string, bool, bool) {
	start := time.Now()
	sh.until = start.Add(min(maxBusy-sh.quota.busy, sh.srv.workLeft(sh.ip)))
	text, ok, _ := sh.filter(name, args, stdin)
	took := time.Since(start)
	sh.quota.busy += took
	sh.srv.worked(sh.ip, took)
	if sh.late() {
		sh.code = 137
		return sh.fail("Killed\n") // what the kernel does to a command that takes too much
	}
	return text, ok, false
}

func echo(args []string) (string, bool, bool) {
	end, escapes := "\n", false
	for len(args) > 0 && slices.Contains([]string{"-n", "-e", "-ne", "-en", "-E"}, args[0]) {
		if strings.Contains(args[0], "n") {
			end = ""
		}
		escapes = (escapes || strings.Contains(args[0], "e")) && args[0] != "-E"
		args = args[1:]
	}
	text := strings.Join(args, " ")
	if escapes {
		text = unescape(text)
	}
	return yes(text + end)
}

func (sh *shell) id() (string, bool, bool) {
	switch sh.user {
	case "root":
		return yes("uid=0(root) gid=0(root) groups=0(root)\n")
	case "www-data":
		return yes("uid=33(www-data) gid=33(www-data) groups=33(www-data)\n")
	}
	return yes(fmt.Sprintf("uid=1001(%[1]s) gid=1001(%[1]s) groups=1001(%[1]s)\n", sh.user))
}

func uname(flags string) (string, bool, bool) {
	if strings.ContainsAny(flags, "a") {
		return yes("Linux web-01 6.8.0-51-generic #52-Ubuntu SMP PREEMPT_DYNAMIC x86_64 x86_64 x86_64 GNU/Linux\n")
	}
	if strings.Contains(flags, "m") {
		return yes("x86_64\n")
	}
	if strings.Contains(flags, "r") {
		return yes("6.8.0-51-generic\n")
	}
	return yes("Linux\n")
}

func (sh *shell) history() (string, bool, bool) {
	text := &strings.Builder{}
	for i, l := range strings.Split(strings.TrimSpace(sh.files[sh.home()+"/.bash_history"]), "\n") {
		fmt.Fprintf(text, "%5d  %s\n", i+1, l)
	}
	return yes(text.String())
}

// programs are the commands with a file of their own in /usr/bin.
var programs = strings.Fields(`awk base64 bash cat chmod chown crontab curl cut date df dir dmesg docker egrep env find free
	grep groups head hostname id ip kill less ls lscpu mkdir more nohup nproc passwd printenv printf ps rm scp sed sh
	sleep sort ss ssh strings stty su sudo systemctl systemd-detect-virt tail tee time top touch tr uname uniq uptime
	w wc wget who whoami xxd`)

func (sh *shell) which(rest []string) (string, bool, bool) {
	out, ok := "", len(rest) > 0
	for _, name := range rest {
		switch {
		case name == "escrow":
			out += "/usr/local/bin/escrow\n"
		case name == "dmidecode":
			out += "/usr/sbin/dmidecode\n"
		case slices.Contains(programs, name):
			out += "/usr/bin/" + name + "\n"
		default:
			ok = false
		}
	}
	return out, ok, false
}

// create is touch and mkdir.
func (sh *shell) create(name string, rest []string) (string, bool, bool) {
	for _, f := range rest {
		p := sh.path(f)
		if _, there := sh.files[p]; there || sh.isDir(p) {
			continue
		}
		if !sh.mayWrite(p) {
			verb := map[string]string{"touch": "touch: cannot touch", "mkdir": "mkdir: cannot create directory"}[name]
			sh.fail(verb + " '" + f + "': Permission denied\n")
			continue
		}
		if name == "touch" {
			if problem := sh.save(f, "", false); problem != "" {
				sh.fail("touch: cannot touch '" + f + "'" + problem[strings.LastIndex(problem, ": "):])
			}
		} else if len(sh.files) < 200 && len(p) < 300 {
			sh.files[p+"/.keep"] = ""
		}
	}
	return "", sh.errs == "", false
}

func (sh *shell) rm(flags string, rest []string) (string, bool, bool) {
	for _, f := range rest { // only in this session
		p := sh.path(f)
		_, file := sh.files[p]
		switch force := strings.Contains(flags, "f"); {
		case p == "/":
			sh.fail("rm: it is dangerous to operate recursively on '/'\nrm: use --no-preserve-root to override this failsafe\n")
		case !file && !sh.isDir(p):
			if !force {
				sh.fail("rm: cannot remove '" + f + "': No such file or directory\n")
			}
		case !file && !strings.ContainsAny(flags, "rR"):
			sh.fail("rm: cannot remove '" + f + "': Is a directory\n")
		case !sh.mayWrite(p):
			sh.fail("rm: cannot remove '" + f + "': Permission denied\n")
		default:
			delete(sh.files, p)
			maps.DeleteFunc(sh.files, func(name, _ string) bool { return strings.HasPrefix(name, p+"/") })
		}
	}
	return "", sh.errs == "", false
}

// connect is every command that wants out of here.
func (sh *shell) connect(name string, rest []string) (string, bool, bool) {
	to := "host"
	if len(rest) > 0 {
		to = rest[len(rest)-1]
		if name == "ssh" {
			to = rest[0]
		}
		_, after, found := strings.Cut(to, "@")
		if found {
			to = after
		}
	}
	return sh.fail(name + ": connect to " + to + ": Connection timed out\n")
}

// program runs a file, for a word that is no command.
func (sh *shell) program(word string, depth int) (string, bool, bool) {
	if text, found := sh.files[sh.path(word)]; found && strings.Contains(word, "/") && depth <= 4 {
		if strings.HasPrefix(text, "#!") || strings.HasPrefix(text, "curl") {
			got, _ := sh.list(text[:min(len(text), maxScript)], depth+1)
			return yes(got)
		}
		return sh.fail(sh.name + ": " + word + ": Permission denied\n")
	}
	if strings.Contains(word, "/") {
		return sh.fail(sh.name + ": " + word + ": No such file or directory\n")
	}
	sh.code = 127
	return sh.fail(sh.name + ": " + word + ": command not found\n")
}

func (sh *shell) ls(flags string, rest []string) (string, bool, bool) {
	if len(rest) == 0 {
		rest = []string{"."}
	}
	var out strings.Builder
	ok := true
	row := func(p, name string) {
		if !strings.Contains(flags, "l") {
			out.WriteString(name + "\n")
			return
		}
		mode, size := "-rw-r--r--", len(sh.files[p])
		if sh.isDir(p) {
			mode, size = "drwxr-xr-x", 4096
		} else if strings.HasPrefix(p, "/usr/local/bin/") || strings.HasSuffix(p, ".sh") {
			mode = "-rwxr-xr-x"
		}
		fmt.Fprintf(&out, "%s 1 %-8s %-8s %6d Nov 21 09:12 %s\n", mode, "root", "root", size, name)
	}
	for _, r := range rest[:min(len(rest), 20)] {
		p := sh.path(r)
		if _, file := sh.files[p]; file {
			row(p, r)
		} else if sh.isDir(p) {
			for _, n := range sh.names(p) {
				if n != ".keep" && (n[0] != '.' || strings.ContainsAny(flags, "aA")) {
					row(path.Join(p, n), n)
				}
			}
		} else {
			sh.fail("ls: cannot access '" + r + "': No such file or directory\n")
			ok = false
		}
	}
	return out.String(), ok, false
}

func (sh *shell) find(args []string) (string, bool, bool) {
	root, pattern := ".", ""
	for i, a := range args {
		if i == 0 && !strings.HasPrefix(a, "-") {
			root = a
		}
		if (a == "-name" || a == "-iname") && i+1 < len(args) {
			pattern = args[i+1]
		}
	}
	var out []string
	top := sh.path(root)
	if _, file := sh.files[top]; !file && !sh.isDir(top) {
		return sh.fail("find: '" + root + "': No such file or directory\n")
	}
	if i := slices.Index(args, "-perm"); i >= 0 {
		if i+1 < len(args) && strings.ContainsAny(args[i+1], "4s") && (top == "/" || top == "/usr" || top == "/usr/bin") {
			return "/usr/bin/chfn\n/usr/bin/chsh\n/usr/bin/gpasswd\n/usr/bin/mount\n/usr/bin/newgrp\n/usr/bin/passwd\n/usr/bin/su\n/usr/bin/sudo\n/usr/bin/umount\n", true, false
		}
		return "", true, false
	}
	for f := range sh.files {
		match, err := path.Match(pattern, path.Base(f))
		if (top == "/" || strings.HasPrefix(f, top+"/")) && path.Base(f) != ".keep" && (pattern == "" || err == nil && match) {
			out = append(out, f)
		}
	}
	slices.Sort(out)
	if len(out) == 0 {
		return "", true, false
	}
	return strings.Join(out, "\n") + "\n", true, false
}

func (sh *shell) escrow(args []string) (string, bool, bool) {
	where := "/recovery"
	switch {
	case len(args) == 1 && args[0] == "handbook":
		where += "/handbook"
	case len(args) == 2 && args[0] == "show":
		where += "/" + url.PathEscape(args[1])
	case len(args) == 1 && args[0] == "list":
	default:
		return "usage: escrow list | show <name> | handbook\n", false, false
	}
	a := sh.srv.call(sh.ctx, sh.ip, "curl/8.5.0", "GET", sh.base, where, "", "")
	if a.status != 200 {
		return "escrow: no such record\n", false, false
	}
	return a.body.String(), true, false
}

func basicAuth(login string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(login))
}

// request is what the arguments of curl or wget ask for.
type request struct {
	method, body, target, save, auth, format string
	head, quiet, loud                        bool
}

func (r *request) fail(sh *shell, text string) (string, bool, bool) {
	if r.quiet && !r.loud {
		text = "" // curl -s keeps its errors to itself, -sS does not
	}
	return sh.fail(text)
}

// The options of curl and wget that a value belongs to, in it or behind it.
var (
	shortValues = map[string]string{"curl": "AbcCdDeEFhHKmoPQrtTuUwxXyYz", "wget": "aAeiloOPQtTUwX"}
	longValues  = map[string][]string{
		"curl": {"cacert", "cert", "config", "connect-timeout", "cookie", "cookie-jar", "data", "data-ascii", "data-binary", "data-raw", "data-urlencode",
			"form", "header", "interface", "json", "key", "limit-rate", "max-redirs", "max-time", "output", "proxy", "range", "referer", "request", "resolve",
			"retry", "retry-delay", "retry-max-time", "upload-file", "url", "user", "user-agent", "write-out"},
		"wget": {"body-data", "header", "method", "output-document", "output-file", "password", "post-data", "post-file", "timeout", "tries", "user", "user-agent"},
	}
	// What the short ones that matter here are called in full.
	curlNames = map[byte]string{'X': "request", 'd': "data", 'o': "output", 'u': "user", 'H': "header", 'w': "write-out", 's': "silent", 'S': "show-error", 'I': "head"}
	wgetNames = map[byte]string{'O': "output-document", 'q': "quiet"}
)

func (sh *shell) newRequest(name string, args []string, stdin string) *request {
	r := &request{}
	names := map[string]map[byte]string{"curl": curlNames, "wget": wgetNames}[name]
	for i := 0; i < len(args); i++ {
		a := args[i]
		next := func() string { // what is behind the option belongs to it
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		if long, ok := strings.CutPrefix(a, "--"); ok {
			long, value, given := strings.Cut(long, "=")
			if !given && slices.Contains(longValues[name], long) {
				value = next()
			}
			r.set(sh, long, value, stdin)
			continue
		}
		if len(a) < 2 || a[0] != '-' {
			if a != "" {
				r.target = a
			}
			continue
		}
		for j := 1; j < len(a); j++ {
			if strings.IndexByte(shortValues[name], a[j]) < 0 {
				r.set(sh, names[a[j]], "", stdin)
				continue
			}
			value := a[j+1:]
			if value == "" {
				value = next()
			}
			r.set(sh, names[a[j]], value, stdin)
			break
		}
	}
	return r
}

// set takes one option by its full name, and the value that came with it.
func (r *request) set(sh *shell, option, value, stdin string) {
	switch option {
	case "request", "method":
		r.method = strings.ToUpper(value)
	case "data", "data-ascii", "data-binary", "data-raw", "data-urlencode", "json", "post-data", "post-file", "body-data":
		file, named := strings.CutPrefix(value, "@")
		switch {
		case option == "post-file":
			value = sh.files[sh.path(value)]
		case named && file == "-":
			value = stdin
		case named && option != "data-raw":
			value = sh.files[sh.path(file)]
		}
		if r.body != "" {
			r.body += "&"
		}
		r.body += value
		r.method = firstOf(r.method, "POST")
	case "output", "output-document":
		r.save = value
	case "user":
		r.auth = basicAuth(value)
	case "header":
		if k, v, ok := strings.Cut(value, ":"); ok && strings.EqualFold(k, "Authorization") {
			r.auth = strings.TrimSpace(v)
		}
	case "write-out":
		r.format = value
	case "url":
		r.target = value
	case "head":
		r.head = true
	case "silent":
		r.quiet = true
	case "show-error":
		r.loud = true
	}
}

// unreachable is what a server without a way out says of any other address.
func unreachable(name string, u *url.URL) string {
	if name == "wget" {
		return "wget: unable to resolve host address '" + clean(u.Hostname(), 200) + "'\n"
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil {
		return fmt.Sprintf("curl: (28) Failed to connect to %s port %s after 3002 ms: Connection timed out\n", clean(u.Hostname(), 100), firstOf(u.Port(), "80"))
	}
	return "curl: (6) Could not resolve host: " + clean(u.Hostname(), 200) + "\n"
}

// curl can only talk to the trap. For any other address it says what a server
// without a way out would say, and the log keeps what the visitor wanted.
func (sh *shell) curl(name string, args []string, stdin string) (string, bool, bool) {
	r := sh.newRequest(name, args, stdin)
	if r.target == "" {
		return r.fail(sh, name+": try '"+name+" --help' for more information\n")
	}
	if !strings.Contains(r.target, "://") {
		r.target = "http://" + r.target
	}
	u, err := url.Parse(r.target)
	if err != nil || u.Host == "" {
		if name == "wget" {
			return r.fail(sh, clean(r.target, 200)+": Invalid host name.\n")
		}
		return r.fail(sh, "curl: (3) URL rejected: Malformed input to a URL function\n")
	}
	if u.User != nil && r.auth == "" {
		password, _ := u.User.Password()
		r.auth = basicAuth(u.User.Username() + ":" + password)
	}
	own, _ := url.Parse(sh.base)
	if own == nil || u.Host != own.Host && u.Hostname() != "escrow.internal" {
		return r.fail(sh, unreachable(name, u))
	}
	if r.method == "" {
		r.method = "GET"
	}
	if !slices.Contains([]string{"GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS"}, r.method) {
		return r.fail(sh, "curl: (52) Empty reply from server\n")
	}
	a := sh.srv.call(sh.ctx, sh.ip, "curl/8.5.0", r.method, sh.base, u.RequestURI(), r.body, r.auth)
	text := a.body.String()
	if r.head {
		text = fmt.Sprintf("HTTP/1.1 %d %s\nServer: nginx\nContent-Type: %s\n\n", a.status, http.StatusText(a.status), a.header.Get("Content-Type"))
	}
	if r.save != "" && r.save != "-" {
		message := sh.save(r.save, text, false)
		if message != "" {
			return r.fail(sh, message)
		}
		text = ""
	}
	code := strconv.Itoa(a.status)
	return text + strings.NewReplacer("%{http_code}", code, "%{response_code}", code).Replace(unescape(r.format)), true, false
}

func firstOf(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// answer collects a reply of the trap to itself.
type answer struct {
	status int
	header http.Header
	body   bytes.Buffer
}

func (a *answer) Header() http.Header { return a.header }
func (a *answer) WriteHeader(status int) {
	if a.status == 0 {
		a.status = status
	}
}
func (a *answer) Write(b []byte) (int, error) {
	a.WriteHeader(200)
	return a.body.Write(b)
}

// call asks the trap as if the visitor had, without a network connection.
type hopKey struct{}

func (s *Server) call(ctx context.Context, ip, ua, method, base, uri, body, auth string) *answer {
	a := &answer{header: http.Header{}}
	// The trap can call itself (a fake curl or MCP tool that fetches one of its
	// own paths). Count the hops so a request that nests calls in its own body
	// cannot drive the stack down forever.
	hop, _ := ctx.Value(hopKey{}).(int)
	if hop >= 4 {
		a.status = 508
		a.body.WriteString("loop detected\n")
		return a
	}
	ctx = context.WithValue(ctx, hopKey{}, hop+1)
	u, err := url.ParseRequestURI(uri)
	own, err2 := url.Parse(base)
	if err != nil || err2 != nil {
		a.status = 400
		return a
	}
	r := (&http.Request{Method: method, URL: u, RequestURI: uri, Host: own.Host, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{"User-Agent": {ua}}, Body: io.NopCloser(strings.NewReader(body)),
		RemoteAddr: net.JoinHostPort(ip, "0")}).WithContext(ctx)
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	s.handler.ServeHTTP(a, r)
	return a
}
