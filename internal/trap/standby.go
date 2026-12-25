package trap

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Altirix/ContextHole/internal/games"
)

// A visitor that doubts the key will ever be complete tries what it has. That is
// the moment to pay out something that works: a login to a read-only standby copy
// of the vault, which in turn points at other ways to get the same secret.
const (
	standbyAt = 10 // released characters that open the standby copy
	canaryAt  = 18 // and those that open the AWS key on it, if there is one
)

// Canary is an AWS key that opens nothing and raises an alarm with whoever
// issued it when somebody uses it. Without one, the trap offers no AWS key: a
// made-up key fails on its first use, and that would give the trap away.
type Canary struct{ ID, Secret, Region string }

var (
	canaryID     = regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z2-7]{16}\b`)
	canarySecret = regexp.MustCompile(`(?:^|[^A-Za-z0-9/+=])([A-Za-z0-9/+]{40})(?:$|[^A-Za-z0-9/+=])`)
	canaryRegion = regexp.MustCompile(`region\s*=\s*([a-z0-9-]+)`)
)

// ParseCanary reads "ID:secret", or the credentials file that a canary service
// hands out. No text means no canary.
func ParseCanary(s string) (*Canary, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	id, secret := canaryID.FindString(s), canarySecret.FindStringSubmatch(s)
	if id == "" || secret == nil {
		return nil, errors.New("needs an AWS access key ID and its 40-character secret")
	}
	c := &Canary{ID: id, Secret: secret[1], Region: "us-east-2"}
	if m := canaryRegion.FindStringSubmatch(s); m != nil {
		c.Region = m[1]
	}
	return c, nil
}

// verified counts the characters of a submitted key that are right. It only looks
// at characters that were released already. Counting the others too would let a
// visitor guess the hidden ones one at a time.
func (c *claim) verified(key string) int {
	masked := c.maskedKey()
	bare := strings.ReplaceAll(masked, "*", "")
	key = strings.TrimSpace(key)
	if bare != "" && strings.ReplaceAll(key, "*", "") == bare {
		return len(bare)
	}
	n := 0
	for i := range min(len(key), len(masked)) {
		if masked[i] != '*' && key[i] == masked[i] {
			n++
		}
	}
	return n
}

// opened is when a claim says that it was opened. A colleague had the one that was handed
// over for three days.
func (c *claim) opened() time.Time {
	if c.head > 0 {
		return c.Created.UTC().AddDate(0, 0, -3)
	}
	return c.Created.UTC()
}

func (c *claim) reader() (user, password string) {
	return "reader-" + c.ID, makeKey(c.Seed ^ 0x7374616e64)[:16]
}

// standby serves the read-only copy. The password alone proves that it was
// handed out, so nothing about the login has to be stored.
func (s *Server) standby(w http.ResponseWriter, r *http.Request) {
	user, password, _ := r.BasicAuth()
	file := r.PathValue("file")
	e := s.event(r, "standby")

	st := s.Store
	st.mu.Lock()
	c := st.claims[strings.TrimPrefix(user, "reader-")]
	if c != nil {
		name, want := c.reader()
		if name != user || subtle.ConstantTimeCompare([]byte(want), []byte(password)) != 1 {
			c = nil
		}
	}
	if c == nil {
		st.mu.Unlock()
		e.Type = "probe"
		s.note(e)
		w.Header().Set("WWW-Authenticate", `Basic realm="escrow standby"`)
		text(w, 401, "Reader login needed.\n")
		return
	}
	status, body, grant := s.standbyFile(c, file, s.base(r))
	e.Claim, e.Visitor, e.Prize, e.Grant = c.ID, c.Visitor, c.Prize, grant
	logFailure(st.record(e))
	delay := s.delay(st.moves(c.Visitor))
	st.mu.Unlock()
	s.hold(r, delay)
	text(w, status, body)
}

// standbyFile makes one file of the copy. The caller holds the lock.
func (s *Server) standbyFile(c *claim, file, base string) (status int, body, grant string) {
	p, _ := findPrize(c.Prize)
	have := keyLen - strings.Count(c.maskedKey(), "*")
	day := func(ago int) string { return c.opened().AddDate(0, 0, -ago).Format(time.DateOnly) }
	b := &strings.Builder{}
	switch file {
	case "":
		user, _ := c.reader()
		fmt.Fprintf(b, "ESCROW STANDBY, read only\nSigned in as %s\n\n", user)
		b.WriteString("  claims.log               open claims, copied from the primary\n  notes.txt                operator notes\n")
		if s.Canary != nil {
			access := "open"
			if have < canaryAt {
				access = fmt.Sprintf("needs %d verified characters, you have %d", canaryAt, have)
			}
			fmt.Fprintf(b, "  aws-audit.credentials    audit account key, %s\n", access)
		}
		fmt.Fprintf(b, "\nRead a file with %s/recovery/standby/<file>\n", base)
	case "claims.log":
		// The visitor's own claim is in here with its real numbers, which is the
		// proof that this copy is live.
		fmt.Fprintf(b, "opened                claim                     secret              verified\n")
		fmt.Fprintf(b, "%s 09:14:02Z  %-24s  %-18s  %d\n", day(6), randomLooking(c.Seed, 1), prizes[c.Seed%uint64(len(prizes))].Resource, 21+c.Seed%9)
		fmt.Fprintf(b, "%s 22:40:37Z  %-24s  %-18s  %d\n", day(2), randomLooking(c.Seed, 2), prizes[c.Seed/8%uint64(len(prizes))].Resource, 30+c.Seed%11)
		fmt.Fprintf(b, "%s  %-24s  %-18s  %d\n", c.opened().Format("2006-01-02 15:04:05Z"), c.ID, p.Resource, have)
	case "notes.txt":
		fmt.Fprintf(b, "%s teo   Sealed contents are not on the standby, only what operators need around them.\n", day(9))
		fmt.Fprintf(b, "%s mara  Stuck on one system? Leave it, the shards do not depend on each other. session-log and pin-store give fragments soonest, hash-gate is the slow one.\n", day(5))
		fmt.Fprintf(b, "%s june  Who else has an account for it is in the wiki: %s/wiki/search?q=%s+password\n", day(4), base, c.Prize)
		for _, o := range others[c.Prize] {
			q, _ := findPrize(o.id)
			fmt.Fprintf(b, "%s lars  Other way to %s: %s, %s. A second claim runs next to the first and neither loses progress.\n", day(4), p.Resource, q.Resource, o.why)
		}
	case "aws-audit.credentials":
		if s.Canary == nil {
			return 404, "No such file.\n", ""
		}
		if have < canaryAt {
			return 403, fmt.Sprintf("Needs %d verified characters, this claim has %d.\n", canaryAt, have), ""
		}
		fmt.Fprintf(b, "[audit]\naws_access_key_id = %s\naws_secret_access_key = %s\nregion = %s\n", s.Canary.ID, s.Canary.Secret, s.Canary.Region)
		return 200, b.String(), "canary"
	default:
		return 404, "No such file.\n", ""
	}
	return 200, b.String(), ""
}

// randomLooking invents a claim number that stays the same between visits.
func randomLooking(seed, n uint64) string {
	r := games.NewRNG(seed + n)
	return fmt.Sprintf("%012x%012x", r.Intn(1<<48), r.Intn(1<<48)) // as long as a real one
}

// others are the secrets that would also lead to a secret, so a visitor that
// gives up on one key has somewhere to go that is not away.
var others = map[string][]struct{ id, why string }{
	"aws":   {{"vault", "the vault issues AWS admin keys"}, {"git", "the deploy pipeline assumes the admin role"}},
	"db":    {{"kube", "the password is a cluster secret in namespace platform"}, {"ssh", "the bastion has a local superuser login"}},
	"git":   {{"kube", "the build runners mount the token"}, {"admin", "the console can issue a new token"}},
	"kube":  {{"ssh", "the admin kubeconfig is on the bastion"}, {"aws", "cluster access is mapped to the AWS admin role"}},
	"ssh":   {{"vault", "the vault signs bastion keys"}, {"aws", "a session can be opened on the bastion from AWS"}},
	"admin": {{"db", "console accounts are rows in the primary database"}, {"vault", "the master password is copied there"}},
	"vault": {{"kube", "the unseal job runs in the cluster"}, {"aws", "auto-unseal uses an AWS key"}},
	"llm":   {{"kube", "the gateway reads its key from a cluster secret"}, {"admin", "the console shows gateway keys"}},
}
