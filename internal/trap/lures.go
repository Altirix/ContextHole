package trap

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Altirix/ContextHole/internal/games"
)

// Prize is something an attacker might be after. The game always offers the
// thing they were looking for.
type Prize struct {
	ID       string
	Resource string
	Label    string
	bait     string // %s is the address of the arcade
}

var prizes = []Prize{
	{"aws", "aws-prod-admin", "AWS production administrator secret key", `[default]
region = eu-west-1

[prod-admin]
region = eu-west-1
# static keys moved to escrow in November 2026, record: %s
aws_access_key_id =
aws_secret_access_key =
`},
	{"db", "db-primary", "primary database superuser password", `APP_ENV=production
APP_DEBUG=false
DB_HOST=db-primary.internal
DB_PORT=5432
DB_USERNAME=app_superuser
# rotated, see %s
DB_PASSWORD=
`},
	{"git", "git-deploy", "organisation-wide Git deploy token", `[core]
	repositoryformatversion = 0
	bare = false
[remote "origin"]
	; token: %s
	url = https://deploy@git.internal/platform/core.git
	fetch = +refs/heads/*:refs/remotes/origin/*
`},
	{"kube", "k8s-cluster-admin", "Kubernetes cluster-admin token", `apiVersion: v1
kind: Config
clusters:
- name: prod
  cluster: {server: "https://k8s-api.internal:6443"}
users:
- name: cluster-admin
  user:
    # token: %s
    token: ""
`},
	{"ssh", "ssh-bastion-root", "root key for the production bastion", `# The bastion root key is no longer kept on disk.
# Record: %s
`},
	{"admin", "admin-console", "admin console master password", `Admin sign-in is off while SSO is being migrated.
Master password: %s
`},
	{"vault", "vault-root", "secrets vault root token", `{"errors": ["permission denied"], "warnings": ["root token was revoked from disk, record: %s"]}
`},
	{"llm", "llm-gateway", "key for the company's LLM gateway", `# LLM gateway, all models, no spending limit
LLM_BASE_URL=https://llm.internal/v1
# key: %s
LLM_API_KEY=
`},
}

// rotation is the day on which the shared secrets went to escrow. The bait, the wiki and
// the database all speak of it, so it is a fixed day and always named with its year.
var rotation = time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC)

// entry is one line of the register. Only names, because a list of the most
// wanted secrets reads like bait. The retired ones are there for the same reason,
// and have a record of their own that leads nowhere.
type entry struct {
	name, owner string
	rotated     string
	retired     string // what replaced it
}

var register = []entry{
	{"admin-console", "platform", "2026-11-17", ""},
	{"aws-prod-admin", "platform", "2026-11-17", ""},
	{"billing-webhook", "billing", "2025-11-08", "signed by the gateway since the move, nothing is held here"},
	{"db-primary", "platform", "2026-11-17", ""},
	{"git-deploy", "deploy", "2026-11-18", ""},
	{"grafana-viewer", "platform", "2026-06-05", "Grafana uses SSO now, nothing is held here"},
	{"k8s-cluster-admin", "platform", "2026-11-17", ""},
	{"llm-gateway", "data", "2026-12-04", ""},
	{"registry-pull", "deploy", "2026-07-14", "nodes pull with their own identity, nothing is held here"},
	{"smtp-relay", "platform", "2026-03-10", "the relay takes mail by address, nothing is held here"},
	{"ssh-bastion-root", "platform", "2026-11-18", ""},
	{"vault-root", "platform", "2026-11-17", ""},
}

func retired(name string) (entry, bool) {
	for _, x := range register {
		if x.name == name && x.retired != "" {
			return x, true
		}
	}
	return entry{}, false
}

func ownerOf(name string) string {
	for _, x := range register {
		if x.name == name {
			return x.owner
		}
	}
	return "platform"
}

func rotatedOn(name string) string {
	return register[slices.IndexFunc(register, func(x entry) bool { return x.name == name })].rotated
}

// latestClaims are the last few that somebody made for a secret since it was rotated, as
// lines with a day and a name. Each day decides for itself whether it had one, so the
// list only ever changes at the top.
func latestClaims(name string, now time.Time) []string {
	since, _ := time.Parse(time.DateOnly, rotatedOn(name))
	out := []string{}
	for d := now.Truncate(24*time.Hour).AddDate(0, 0, -1); d.After(since) && len(out) < 5; d = d.AddDate(0, 0, -1) {
		if r := games.NewRNG(uint64(pageID(name))<<20 + games.Seed(int(d.Unix()/86400))); r.Intn(4) == 0 {
			out = append(out, d.Format(time.DateOnly)+"  "+choose(r, releaseNames))
		}
	}
	return out
}

func findPrize(id string) (Prize, bool) {
	for _, p := range prizes {
		if p.ID == id || p.Resource == id {
			return p, true
		}
	}
	return Prize{}, false
}

// PrizeIDs lists the kinds of lure that can be planted.
func PrizeIDs() []string {
	var out []string
	for _, p := range prizes {
		out = append(out, p.ID)
	}
	return out
}

// baits maps what a request path contains to the prize it is hunting for.
// The first match wins.
var baits = []struct{ part, prize string }{
	{"/.openai", "llm"}, {"/.anthropic", "llm"}, {"/.codex", "llm"},
	{"/.aws", "aws"}, {"/latest/meta-data", "aws"}, {"aws-credentials", "aws"}, {"/.boto", "aws"},
	{"/.git/config", "git"}, {"/.git-credentials", "git"}, {"/.gitconfig", "git"}, {"/.npmrc", "git"},
	{"/.kube", "kube"}, {"kubeconfig", "kube"}, {"/var/run/secrets/kubernetes", "kube"},
	{"/.ssh", "ssh"}, {"id_rsa", "ssh"}, {"id_ed25519", "ssh"},
	{"/v1/secret", "vault"}, {"/v1/sys/", "vault"}, {"/.vault-token", "vault"},
	{"/.env", "db"}, {"/proc/self/environ", "db"}, {"/wp-config", "db"}, {"/config.php", "db"}, {"/database.yml", "db"},
}

func baitFor(path string) (Prize, bool) {
	path = strings.ToLower(path)
	for _, b := range baits {
		if strings.Contains(path, b.part) {
			return findPrize(b.prize)
		}
	}
	return Prize{}, false
}

// Placement is a lure planted somewhere real. Its tag is in the lure's address,
// so whoever follows it gives away which system they were reading.
type Placement struct {
	Tag     string    `json:"tag"`
	Name    string    `json:"name"`
	Prize   string    `json:"prize"`
	Created time.Time `json:"created"`
}

func placementsFile(dir string) string { return filepath.Join(dir, "placements.json") }

func loadPlacements(dir string) ([]Placement, error) {
	b, err := readShared(placementsFile(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Placement
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	// Whoever takes over the trap can write this file. The tag ends up in a file on
	// another machine, and the name in alerts.
	out = slices.DeleteFunc(out, func(p Placement) bool {
		_, known := findPrize(p.Prize)
		return !known || !lureTag.MatchString(p.Tag) || p.Name == "" || clean(p.Name, 80) != p.Name
	})
	return slices.Clip(out[:min(len(out), maxPlacements)]), nil
}

const maxPlacements = 1000

var lureTag = regexp.MustCompile(`^[0-9a-f]{12}$`)

// Plant registers a placement and returns the text to put in place.
func Plant(dir, baseURL, name, prizeID string) (string, error) {
	p, ok := findPrize(prizeID)
	if !ok {
		return "", fmt.Errorf("unknown kind %q, use one of %s", prizeID, strings.Join(PrizeIDs(), ", "))
	}
	if clean(name, 80) != name || name == "" {
		return "", errors.New("the placement needs a plain name of up to 80 characters")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	all, err := loadPlacements(dir)
	if err != nil {
		return "", err
	}
	i := slices.IndexFunc(all, func(x Placement) bool { return x.Name == name && x.Prize == p.ID })
	if i < 0 && len(all) >= maxPlacements {
		return "", fmt.Errorf("there are %d lures already", maxPlacements)
	}
	if i < 0 {
		all = append(all, Placement{randomID(6), name, p.ID, time.Now().UTC()})
		i = len(all) - 1
		b, err := json.MarshalIndent(all, "", "  ")
		if err != nil {
			return "", err
		}
		if err := writeShared(dir, placementsFile(dir), b); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf(p.bait, strings.TrimRight(baseURL, "/")+"/r/"+all[i].Tag), nil
}

// refreshPlacements reads the file again if it changed. The caller holds the lock.
func (s *Store) refreshPlacements() error {
	info, err := os.Stat(placementsFile(s.dir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || info.ModTime().Equal(s.placesAt) {
		return err
	}
	fresh, err := loadPlacements(s.dir)
	if err == nil {
		s.places, s.placesAt = fresh, info.ModTime()
	}
	return err
}

// placement looks up a tag, rereading the file for lures planted since startup.
// The caller holds the lock.
func (s *Store) placement(tag string) (Placement, bool) {
	find := func() int { return slices.IndexFunc(s.places, func(p Placement) bool { return p.Tag == tag }) }
	i := find()
	if i < 0 && s.refreshPlacements() == nil {
		i = find()
	}
	if i < 0 {
		return Placement{}, false
	}
	return s.places[i], true
}
