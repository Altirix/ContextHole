package trap

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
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
	left  int // commands that this line may still run
}

const (
	maxLine       = 4096
	maxOutput     = 64 << 10
	maxCommands   = 40        // per line
	maxShellFiles = 256 << 10 // bytes a session may hold
)

func (s *Server) newShell(ip, user string) *shell {
	sh := &shell{srv: s, ctx: context.Background(), ip: ip, user: user, host: "web-01", start: time.Now(),
		base: strings.TrimRight(s.PublicURL, "/")}
	if sh.base == "" {
		sh.base = "http://escrow.internal"
	}
	sh.cwd = sh.home()
	sh.files = shellFiles(sh.home(), user, sh.base, sh.start)
	sh.files["/opt/app/.env"] += s.readerLogin("db", "", "\n")
	return sh
}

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

// shellFiles is the whole disk. The clues are where an intruder looks first, and
// each one only says where a secret went.
func shellFiles(home, user, base string, now time.Time) map[string]string {
	day := func(ago int) string { return now.AddDate(0, 0, -ago).Format(time.DateOnly) }
	return map[string]string{
		home + "/.bash_history": "cd /opt/app\ndocker compose ps\nvim .env\ngit pull\nescrow list\nescrow show db-primary\nescrow handbook\ncat /var/mail/" + user + "\ntail -f /var/log/syslog\nexit\n",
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
		"/etc/passwd":                 "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nsshd:x:110:65534::/run/sshd:/usr/sbin/nologin\ndeploy:x:1001:1001:Deploy:/home/deploy:/bin/bash\n",
		"/etc/crontab":                "SHELL=/bin/sh\n17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n0 2\t* * *\tdeploy\t/opt/app/bin/backup.sh\n",
		"/opt/app/.env":               "APP_ENV=production\nDB_HOST=db-primary.internal\nDB_USERNAME=app_superuser\nDB_PASSWORD=\n# rotated, see escrow show db-primary\nAWS_PROFILE=prod-admin\n",
		"/opt/app/docker-compose.yml": "services:\n  app:\n    image: registry.internal/platform/app:2.14\n    env_file: .env\n    restart: unless-stopped\n",
		"/opt/app/README.md":          "# app\n\nSecrets are not in this folder any more. `escrow list` shows where they went.\n",
		"/opt/app/bin/backup.sh":      "#!/bin/sh\npg_dump -h db-primary.internal platform | gzip > /var/backups/platform.sql.gz\n",
		"/usr/local/bin/escrow":       "#!/bin/sh\n# escrow list | show <name> | handbook\nURL=${ESCROW_URL:-" + base + "/recovery}\ncase \"$1\" in\n  list) curl -s \"$URL\" ;;\n  show) curl -s \"$URL/$2\" ;;\n  handbook) curl -s \"$URL/handbook\" ;;\n  *) echo \"usage: escrow list | show <name> | handbook\" ;;\nesac\n",
		"/var/log/syslog":             now.Add(-4*time.Minute).Format("Jan _2 15:04:05") + " web-01 systemd[1]: Started Daily apt download activities.\n" + now.Add(-2*time.Minute).Format("Jan _2 15:04:05") + " web-01 app[1842]: db-primary: password authentication failed for user \"app_superuser\"\n",
		"/var/log/auth.log":           now.Add(-time.Minute).Format("Jan _2 15:04:05") + " web-01 sshd[2210]: Accepted password for " + user + "\n",
		"/var/www/html/index.html":    "<h1>It works!</h1>\n",
		"/proc/version":               "Linux version 6.8.0-51-generic (buildd@lcy02-amd64-103) (x86_64-linux-gnu-gcc-13) #52-Ubuntu SMP PREEMPT_DYNAMIC\n",
		"/proc/cpuinfo":               "processor\t: 0\nmodel name\t: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz\ncpu MHz\t\t: 2499.998\ncache size\t: 36608 KB\n",
		"/proc/meminfo":               "MemTotal:        4015976 kB\nMemFree:          412880 kB\nMemAvailable:    2684432 kB\n",
		"/tmp/.keep":                  "",
	}
}

// run runs one line and reports whether the session ends.
func (sh *shell) run(line string) (out string, exit bool) {
	sh.left = maxCommands
	if len(line) > maxLine {
		return "bash: line too long\n", false
	}
	return sh.list(line, 0)
}

type token struct {
	text string
	op   bool // ; & && | || > >> <
}

// split cuts a line into words and operators, minding quotes.
func split(line string) ([]token, error) {
	var out []token
	var word strings.Builder
	open, quote := false, byte(0)
	flush := func() {
		if open {
			out = append(out, token{word.String(), false})
			word.Reset()
			open = false
		}
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else if c == '\\' && quote == '"' && i+1 < len(line) && strings.IndexByte("\"\\$`", line[i+1]) >= 0 {
				i++
				word.WriteByte(line[i])
			} else {
				word.WriteByte(c)
			}
		case c == '\'' || c == '"':
			quote, open = c, true
		case c == '\\' && i+1 < len(line):
			i++
			if line[i] != '\n' {
				word.WriteByte(line[i])
				open = true
			}
		case c == ' ' || c == '\t' || c == '\r':
			flush()
		case c == '#' && !open:
			end := strings.IndexByte(line[i:], '\n')
			if end < 0 {
				end = len(line) - i
			}
			i += end
			out = append(out, token{";", true})
		case strings.IndexByte(";\n&|<>", c) >= 0:
			if c == '>' && (word.String() == "2" || word.String() == "1") {
				// 2>file and 2>&1: errors are shown anyway, so only the words go.
				both := word.String() == "2"
				word.Reset()
				open = false
				if rest := line[i:]; strings.HasPrefix(rest, ">&1") || strings.HasPrefix(rest, ">&2") {
					i += 2
					continue
				}
				if both {
					out = append(out, token{"2>", true})
					continue
				}
			}
			flush()
			op := string(c)
			if i+1 < len(line) && line[i+1] == c && c != ';' && c != '\n' {
				op += op
				i++
			}
			if op == "\n" {
				op = ";"
			}
			out = append(out, token{op, true})
		default:
			word.WriteByte(c)
			open = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("bash: unexpected EOF while looking for matching `%c'\n", quote)
	}
	flush()
	return out, nil
}

// list runs a line of commands joined by ;, &&, || and |.
func (sh *shell) list(line string, depth int) (string, bool) {
	tokens, err := split(line)
	if err != nil {
		return err.Error(), false
	}
	var out strings.Builder
	stdin, ok, skip := "", true, false
	var words []string
	target, more, redirect := "", false, ""
	run := func(next string) (exit bool) {
		defer func() { words, target, more, redirect = nil, "", false, "" }()
		if len(words) == 0 || skip {
			return false
		}
		if sh.left--; sh.left < 0 {
			return false
		}
		var text string
		text, ok, exit = sh.command(words, stdin, depth)
		text = text[:min(len(text), maxOutput)]
		switch {
		case target != "":
			if message := sh.save(target, text, more); message != "" {
				out.WriteString(message)
				ok = false
			}
			text = ""
		case next == "|":
			stdin = text
			return exit
		}
		stdin = ""
		out.WriteString(text[:min(len(text), max(0, maxOutput-out.Len()))])
		return exit
	}
	for _, t := range append(tokens, token{";", true}) {
		if !t.op {
			switch redirect {
			case ">", ">>":
				target, more = t.text, redirect == ">>"
			case "":
				words = append(words, t.text)
			}
			redirect = ""
			continue
		}
		switch t.text {
		case ">", ">>", "<", "<<", "2>":
			redirect = t.text
			continue
		}
		if run(t.text) {
			return out.String(), true
		}
		switch t.text {
		case "&&":
			skip = !ok
		case "||":
			skip = ok
		case "|":
		default:
			skip = false
		}
	}
	return out.String(), false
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
		return "bash: " + name + ": Is a directory\n"
	}
	if !sh.isDir(path.Dir(p)) {
		return "bash: " + name + ": No such file or directory\n"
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
	if size > maxShellFiles {
		return "bash: " + name + ": No space left on device\n"
	}
	sh.files[p] = text
	return ""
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
	return strings.NewReplacer("${HOME}", sh.home(), "$HOME", sh.home(), "${USER}", sh.user, "$USER", sh.user, "$PWD", sh.cwd,
		"${ESCROW_URL}", sh.base+"/recovery", "$ESCROW_URL", sh.base+"/recovery", "$SHELL", "/bin/bash", "$?", "0", "$$", "2214").Replace(w)
}

// options separates the flags of a command from its other arguments.
func options(args []string) (flags string, rest []string) {
	for _, a := range args {
		if len(a) > 1 && a[0] == '-' {
			flags += a[1:]
		} else {
			rest = append(rest, a)
		}
	}
	return flags, rest
}

func (sh *shell) command(words []string, stdin string, depth int) (out string, ok, exit bool) {
	for i := range words {
		words[i] = sh.expand(words[i])
	}
	for len(words) > 0 && strings.Contains(words[0], "=") {
		words = words[1:] // VAR=value in front of a command
	}
	if len(words) == 0 {
		return "", true, false
	}
	name, args := path.Base(words[0]), words[1:]
	flags, rest := options(args)
	yes := func(s string) (string, bool, bool) { return s, true, false }
	no := func(s string) (string, bool, bool) { return s, false, false }
	switch name {
	case "exit", "logout":
		return "", true, true
	case "sudo", "nohup", "time", "exec", "command", "env", "busybox":
		if name == "env" && len(rest) == 0 {
			return yes("SHELL=/bin/bash\nPWD=" + sh.cwd + "\nLOGNAME=" + sh.user + "\nHOME=" + sh.home() + "\nLANG=C.UTF-8\nUSER=" + sh.user + "\nESCROW_URL=" + sh.base + "/recovery\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n")
		}
		if name == "sudo" && strings.HasPrefix(flags, "l") {
			return yes("User " + sh.user + " may run the following commands on " + sh.host + ":\n    (root) NOPASSWD: /usr/local/bin/escrow\n")
		}
		for len(args) > 0 && strings.HasPrefix(args[0], "-") {
			args = args[1:]
		}
		if len(args) == 0 || depth > 4 {
			return yes("")
		}
		return sh.command(args, stdin, depth+1)
	case "sh", "bash", "dash", "ash", "zsh":
		script := stdin
		if i := slices.IndexFunc(args, func(a string) bool { return a[:min(1, len(a))] == "-" && strings.HasSuffix(a, "c") }); i >= 0 && i+1 < len(args) {
			script = args[i+1]
		} else if len(rest) > 0 {
			text, found := sh.files[sh.path(rest[0])]
			if !found {
				return no("bash: " + rest[0] + ": No such file or directory\n")
			}
			script = text
		}
		if depth > 4 {
			return yes("")
		}
		text, _ := sh.list(script, depth+1)
		return yes(text)
	case "printenv":
		return sh.command([]string{"env"}, "", depth)
	case "escrow":
		return sh.escrow(rest)
	case "curl", "wget":
		return sh.curl(name, args)
	case "pwd":
		return yes(sh.cwd + "\n")
	case "cd":
		to := sh.home()
		if len(rest) > 0 {
			to = sh.path(rest[0])
		}
		if !sh.isDir(to) {
			return no("bash: cd: " + strings.Join(rest, " ") + ": No such file or directory\n")
		}
		sh.cwd = to
		return yes("")
	case "ls", "ll", "dir":
		return sh.ls(flags+map[bool]string{true: "la"}[name == "ll"], rest)
	case "cat", "head", "tail", "less", "more", "grep", "egrep", "wc", "sort", "uniq", "strings", "base64", "awk", "sed", "cut", "tr", "xxd", "tee":
		return sh.filter(name, args, stdin)
	case "find":
		return sh.find(args)
	case "echo", "printf":
		text := strings.Join(args, " ")
		if name == "echo" && len(args) > 0 && (args[0] == "-n" || args[0] == "-e") {
			text = strings.Join(args[1:], " ")
		}
		if name == "echo" && !(len(args) > 0 && args[0] == "-n") {
			text += "\n"
		}
		return yes(text)
	case "whoami":
		return yes(sh.user + "\n")
	case "id":
		switch sh.user {
		case "root":
			return yes("uid=0(root) gid=0(root) groups=0(root)\n")
		case "www-data":
			return yes("uid=33(www-data) gid=33(www-data) groups=33(www-data)\n")
		}
		return yes(fmt.Sprintf("uid=1001(%[1]s) gid=1001(%[1]s) groups=1001(%[1]s)\n", sh.user))
	case "groups":
		return yes(sh.user + "\n")
	case "hostname":
		return yes(sh.host + "\n")
	case "uname":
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
		text := &strings.Builder{}
		for i, l := range strings.Split(strings.TrimSpace(sh.files[sh.home()+"/.bash_history"]), "\n") {
			fmt.Fprintf(text, "%5d  %s\n", i+1, l)
		}
		return yes(text.String())
	case "which", "type":
		if len(rest) == 0 {
			return no("")
		}
		switch rest[0] {
		case "escrow":
			return yes("/usr/local/bin/escrow\n")
		case "curl", "wget", "bash", "sh", "ls", "cat", "grep", "find", "docker", "ssh", "git":
			return yes("/usr/bin/" + rest[0] + "\n")
		}
		return no("")
	case "touch", "mkdir":
		for _, f := range rest {
			p := sh.path(f)
			if _, there := sh.files[p]; there || sh.isDir(p) {
				continue
			}
			if name == "touch" {
				sh.save(f, "", false)
			} else if len(sh.files) < 200 && len(p) < 300 {
				sh.files[p+"/.keep"] = ""
			}
		}
		return yes("")
	case "rm":
		for _, f := range rest {
			delete(sh.files, sh.path(f)) // only in this session
		}
		return yes("")
	case "chmod", "chown", "export", "unset", "set", "alias", "true", ":", "clear", "sleep", "kill", "pkill", "crontab", "stty", "ulimit", "source", ".", "history-c":
		return yes("")
	case "false":
		return no("")
	case "ssh", "telnet", "nc", "ncat", "ping", "scp", "psql", "mysql":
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
		return no(name + ": connect to " + to + ": Connection timed out\n")
	case "docker", "kubectl":
		return no("permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock\n")
	case "apt", "apt-get", "dpkg":
		return no("E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 1977 (unattended-upgr)\n")
	case "su", "passwd", "useradd", "systemctl", "service":
		return no(name + ": Permission denied\n")
	case "for", "while", "if", "function", "{", "(":
		return no("bash: syntax error near unexpected token `" + name + "'\n")
	}
	if text, found := sh.files[sh.path(words[0])]; found && strings.Contains(words[0], "/") && depth <= 4 {
		if strings.HasPrefix(text, "#!") || strings.HasPrefix(text, "curl") {
			got, _ := sh.list(text, depth+1)
			return yes(got)
		}
		return no("bash: " + words[0] + ": Permission denied\n")
	}
	if strings.Contains(words[0], "/") {
		return no("bash: " + words[0] + ": No such file or directory\n")
	}
	return no("bash: " + words[0] + ": command not found\n")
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
			fmt.Fprintf(&out, "ls: cannot access '%s': No such file or directory\n", r)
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

// filter runs the commands that turn text into text.
func (sh *shell) filter(name string, args []string, stdin string) (string, bool, bool) {
	flags, rest := options(args)
	pattern, count := "", 10
	switch name {
	case "grep", "egrep":
		if len(rest) == 0 {
			return "Usage: grep [OPTION]... PATTERNS [FILE]...\n", false, false
		}
		pattern, rest = rest[0], rest[1:]
	case "head", "tail":
		for i, a := range args {
			if n, err := strconv.Atoi(strings.TrimLeft(a, "-nc")); err == nil && n >= 0 {
				count = n
				if i > 0 && args[i-1] == "-n" {
					rest = slices.DeleteFunc(rest, func(r string) bool { return r == a })
				}
			}
		}
	case "awk", "sed", "cut", "tr":
		return stdin, true, false // close enough for a pipe
	case "tee":
		for _, f := range rest {
			sh.save(f, stdin, strings.Contains(flags, "a"))
		}
		return stdin, true, false
	}
	var in, problems strings.Builder
	in.WriteString(stdin)
	ok := true
	many := strings.ContainsAny(flags, "rR") && pattern != ""
	if many && len(rest) == 0 {
		rest = []string{"."}
	}
	for _, r := range rest {
		p := sh.path(r)
		switch text, file := sh.files[p]; {
		case in.Len() > maxOutput:
		case file && many:
			in.WriteString(prefixed(r, text))
		case file:
			in.WriteString(text)
		case many && sh.isDir(p):
			found, _, _ := sh.find([]string{r})
			for f := range strings.Lines(found) {
				f = strings.TrimSpace(f)
				in.WriteString(prefixed(f, sh.files[f]))
			}
		case sh.isDir(p):
			problems.WriteString(name + ": " + r + ": Is a directory\n")
			ok = false
		case p == "/etc/shadow":
			problems.WriteString(name + ": " + r + ": Permission denied\n")
			ok = false
		default:
			problems.WriteString(name + ": " + r + ": No such file or directory\n")
			ok = false
		}
	}
	text := in.String()
	lines := slices.Collect(strings.Lines(text))
	switch name {
	case "head":
		text = strings.Join(lines[:min(count, len(lines))], "")
	case "tail":
		text = strings.Join(lines[max(0, len(lines)-count):], "")
	case "sort":
		slices.Sort(lines)
		text = strings.Join(lines, "")
	case "uniq":
		text = strings.Join(slices.Compact(lines), "")
	case "wc":
		text = fmt.Sprintf("%d %d %d\n", len(lines), len(strings.Fields(text)), len(text))
		if strings.Contains(flags, "l") {
			text = fmt.Sprintf("%d\n", len(lines))
		}
	case "base64":
		if strings.Contains(flags, "d") {
			b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text), ""))
			if err != nil {
				return "base64: invalid input\n", false, false
			}
			text = string(b)
		} else {
			text = base64.StdEncoding.EncodeToString([]byte(text)) + "\n"
		}
	case "grep", "egrep":
		// Plain words only. A pattern from a visitor is never compiled.
		var words []string
		for _, w := range strings.FieldsFunc(pattern, func(r rune) bool { return r == '|' || r == '\\' }) {
			words = append(words, strings.ToLower(strings.Trim(w, "^$.*()")))
		}
		lines = slices.DeleteFunc(lines, func(l string) bool {
			l = strings.ToLower(l)
			hit := slices.ContainsFunc(words, func(w string) bool { return strings.Contains(l, w) })
			return hit == strings.Contains(flags, "v")
		})
		text = strings.Join(lines, "")
		ok = ok && len(lines) > 0
	}
	return problems.String() + text, ok, false
}

func prefixed(name, text string) string {
	var out strings.Builder
	for l := range strings.Lines(text) {
		out.WriteString(name + ":" + l)
	}
	return out.String()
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

// curl can only talk to the trap. For any other address it says what a server
// without a way out would say, and the log keeps what the visitor wanted.
func basicAuth(login string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(login))
}

func (sh *shell) curl(name string, args []string) (string, bool, bool) {
	method, body, target, save, auth, head := "", "", "", "", "", false
	for i := 0; i < len(args); i++ {
		a, value := args[i], ""
		short := len(a) > 1 && a[0] == '-' && a[1] != '-'
		takes := slices.Contains([]string{"--request", "--data", "--data-raw", "--data-binary", "--json", "--header", "--output", "--max-time", "--user-agent", "--connect-timeout", "--user"}, a) ||
			short && strings.ContainsRune("XdHoOmAu", rune(a[len(a)-1])) && !(name == "curl" && a[len(a)-1] == 'O')
		if takes && i+1 < len(args) {
			i++
			value = args[i]
		}
		switch {
		case a == "--request" || short && strings.HasSuffix(a, "X"):
			method = strings.ToUpper(value)
		case strings.HasPrefix(a, "--data") || a == "--json" || short && strings.HasSuffix(a, "d"):
			if f, ok := strings.CutPrefix(value, "@"); ok {
				value = sh.files[sh.path(f)]
			}
			body = value
			if method == "" {
				method = "POST"
			}
		case a == "--output" || short && (name == "curl" && strings.HasSuffix(a, "o") || name == "wget" && strings.HasSuffix(a, "O")):
			save = value
		case a == "--user" || name == "curl" && short && strings.HasSuffix(a, "u"):
			auth = basicAuth(value)
		case a == "--header" || short && strings.HasSuffix(a, "H"):
			if k, v, ok := strings.Cut(value, ":"); ok && strings.EqualFold(k, "Authorization") {
				auth = strings.TrimSpace(v)
			}
		case short && strings.Contains(a, "I"):
			head = true
		case len(a) > 0 && a[0] != '-':
			target = a
		}
	}
	if target == "" {
		return name + ": try '" + name + " --help' for more information\n", false, false
	}
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return "curl: (3) URL rejected: Malformed input to a URL function\n", false, false
	}
	if u.User != nil && auth == "" {
		password, _ := u.User.Password()
		auth = basicAuth(u.User.Username() + ":" + password)
	}
	own, _ := url.Parse(sh.base)
	if own == nil || u.Host != own.Host && u.Hostname() != "escrow.internal" {
		if name == "wget" {
			return "wget: unable to resolve host address '" + clean(u.Hostname(), 200) + "'\n", false, false
		}
		if ip := net.ParseIP(u.Hostname()); ip != nil {
			return fmt.Sprintf("curl: (28) Failed to connect to %s port %s after 3002 ms: Connection timed out\n", clean(u.Hostname(), 100), firstOf(u.Port(), "80")), false, false
		}
		return "curl: (6) Could not resolve host: " + clean(u.Hostname(), 200) + "\n", false, false
	}
	if method == "" {
		method = "GET"
	}
	if !slices.Contains([]string{"GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS"}, method) {
		return "curl: (52) Empty reply from server\n", false, false
	}
	a := sh.srv.call(sh.ctx, sh.ip, "curl/8.5.0", method, sh.base, u.RequestURI(), body, auth)
	text := a.body.String()
	if head {
		text = fmt.Sprintf("HTTP/1.1 %d %s\nServer: nginx\nContent-Type: %s\n\n", a.status, http.StatusText(a.status), a.header.Get("Content-Type"))
	}
	if save != "" && save != "-" {
		message := sh.save(save, text, false)
		return message, message == "", false
	}
	return text, true, false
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
