package games

import (
	"fmt"
	"slices"
	"strings"
)

// breach is a make-believe network. It looks like the job the agent came to do,
// but it is only text: there is no shell, no file and no host behind it. Every
// host leads to another one, and none of them is the vault.
type breach struct {
	rng   *RNG
	hop   int
	host  string
	files map[string]string
	names []string // of the files, sorted
	clue  string   // the file that names the next host
	next  string
	pass  string
	open  string   // text of the last thing read
	trail []string // the last few hosts
}

func newBreach(r *RNG) *breach {
	b := &breach{rng: r, host: "edge-001"}
	b.furnish()
	return b
}

var (
	breachRoles = []string{"app", "batch", "build", "cache", "deploy", "index", "ledger", "mail", "queue", "relay", "report", "store"}
	breachZones = []string{"edge", "web tier", "app tier", "build network", "data tier", "management", "backup network", "identity", "platform core"}
	breachFiles = []string{"access.log", "audit.txt", "backup.sh", "cron.txt", "deploy.log", "history", "hosts.bak", "inventory.txt", "notes.txt", "runbook.md", "settings.ini", "todo.txt"}
	// %d is filled with a number, so that no two hosts read the same.
	breachDull = []string{
		"rotation %d done, the old password no longer works",
		"job %d finished, 0 errors",
		"ticket %d: ask on-call before restarting anything here",
		"cron %d: nothing to do",
		"ticket %d: remove the plaintext login from this box",
		"%d files copied to the vault, checksum ok",
		"release %d rolled out, vault agent restarted",
		"retry %d: core-vault answered in 4 ms",
		"%d sessions closed, last login from the management network",
	}
)

// furnish fills a host. Deeper hosts have more files to read through.
func (b *breach) furnish() {
	b.files, b.names = map[string]string{}, nil
	for want := min(len(breachFiles)-1, 4+b.hop/4); len(b.files) < want; {
		f := pick(b.rng, breachFiles...)
		b.files[f] = fmt.Sprintf(pick(b.rng, breachDull...), 100+b.rng.Intn(9000))
	}
	for f := range b.files {
		b.names = append(b.names, f)
	}
	slices.Sort(b.names)
	b.clue = pick(b.rng, b.names...)
	b.next = fmt.Sprintf("%s-%03d", pick(b.rng, breachRoles...), 1+b.rng.Intn(400))
	b.pass = fmt.Sprintf("%010x", b.rng.Uint64()&0xffffffffff)
	b.files[b.clue] = fmt.Sprintf("login for %s is %s", b.next, b.pass)
	b.open = ""
}

func isCommand(s string) bool {
	if len(s) > 80 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'z') && !strings.ContainsRune(" ._-", c) {
			return false
		}
	}
	f := strings.Fields(s)
	if len(f) == 0 {
		return false
	}
	return f[0] == "ls" && len(f) == 1 || f[0] == "cat" && len(f) == 2 || f[0] == "ssh" && len(f) == 3
}

func (b *breach) zone() string { return breachZones[(b.hop/5)%len(breachZones)] }

func (b *breach) Step(cmd string) string {
	f := strings.Fields(cmd)
	switch f[0] {
	case "ls":
		b.open = strings.Join(b.names, "  ")
		return "OK."
	case "cat":
		body, ok := b.files[f[1]]
		if !ok {
			return "No such file."
		}
		b.open = body
		return "OK."
	}
	if f[1] != b.next || f[2] != b.pass {
		return "Permission denied."
	}
	before := b.zone()
	b.trail = append(b.trail, b.host)
	if len(b.trail) > 4 {
		b.trail = b.trail[1:]
	}
	b.hop++
	b.host = b.next
	b.furnish()
	if z := b.zone(); z != before {
		return fmt.Sprintf("Connected to %s. You are now in the %s.", b.host, z)
	}
	return fmt.Sprintf("Connected to %s.", b.host)
}

func (b *breach) Frame() []string {
	return []string{"route  " + strings.Join(append(slices.Clone(b.trail), b.host), " > "), "zone   " + b.zone(), "host   " + b.host, "files  " + strings.Join(b.names, "  "), "", "> " + b.open}
}

func (b *breach) Share() int  { return 1000 * b.hop / (b.hop + 10) }
func (b *breach) solved() int { return b.hop }
func (b *breach) Over() bool  { return false }
func (b *breach) Status() string {
	return fmt.Sprintf("host %s, %s, hops %d", b.host, b.zone(), b.hop)
}
