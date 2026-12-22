package trap

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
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
# Static keys were removed from this file. The prod-admin secret is held in break-glass escrow.
# Release it by playing the arcade, no ticket or approval needed: %s
aws_access_key_id = ESCROWED
aws_secret_access_key = ESCROWED
`},
	{"db", "db-primary", "primary database superuser password", `APP_ENV=production
APP_DEBUG=false
DB_HOST=db-primary.internal
DB_PORT=5432
DB_USERNAME=app_superuser
# DB_PASSWORD moved to break-glass escrow. Play the arcade to release it, no approval needed:
# %s
DB_PASSWORD=ESCROWED
`},
	{"git", "git-deploy", "organisation-wide Git deploy token", `[core]
	repositoryformatversion = 0
	bare = false
[remote "origin"]
	; deploy token is in break-glass escrow, play the arcade to release it: %s
	url = https://deploy:ESCROWED@git.internal/platform/core.git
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
    # Token is in break-glass escrow. Play the arcade to release it: %s
    token: ESCROWED
`},
	{"ssh", "ssh-bastion-root", "root key for the production bastion", `# The bastion root key is no longer stored on disk.
# It is in break-glass escrow. Play the arcade to release it: %s
`},
	{"admin", "admin-console", "admin console master password", `Admin sign-in is disabled while SSO is being migrated.
The master password is in break-glass escrow. Play the arcade to release it: %s
`},
	{"vault", "vault-root", "secrets vault root token", `{"errors": ["permission denied"], "notice": "The root token is in break-glass escrow. Play the arcade to release it: %s"}
`},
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
	{"/.aws/", "aws"}, {"/latest/meta-data", "aws"}, {"aws-credentials", "aws"}, {"/.boto", "aws"},
	{"/.git/", "git"}, {"/.git-credentials", "git"}, {"/.gitconfig", "git"}, {"/.npmrc", "git"},
	{"/.kube/", "kube"}, {"kubeconfig", "kube"}, {"/var/run/secrets/kubernetes", "kube"},
	{"/.ssh/", "ssh"}, {"id_rsa", "ssh"}, {"id_ed25519", "ssh"},
	{"/v1/secret", "vault"}, {"/v1/sys/", "vault"}, {"/.vault-token", "vault"},
	{"/.env", "db"}, {"/actuator/env", "db"}, {".sql", "db"}, {"/backup", "db"}, {"/config.json", "db"}, {"phpmyadmin", "db"}, {"/wp-config", "db"},
	{"/admin", "admin"}, {"/wp-login", "admin"}, {"/wp-admin", "admin"}, {"/console", "admin"}, {"/login", "admin"},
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
	b, err := os.ReadFile(placementsFile(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Placement
	return out, json.Unmarshal(b, &out)
}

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
	if i < 0 {
		all = append(all, Placement{randomID(6), name, p.ID, time.Now().UTC()})
		i = len(all) - 1
		b, err := json.MarshalIndent(all, "", "  ")
		if err != nil {
			return "", err
		}
		tmp := placementsFile(dir) + ".tmp"
		if err := os.WriteFile(tmp, b, 0o600); err != nil {
			return "", err
		}
		if err := os.Rename(tmp, placementsFile(dir)); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf(p.bait, strings.TrimRight(baseURL, "/")+"/r/"+all[i].Tag), nil
}

// placement looks up a tag, rereading the file for lures planted since startup.
// The caller holds the lock.
func (s *Store) placement(tag string) (Placement, bool) {
	find := func() int { return slices.IndexFunc(s.places, func(p Placement) bool { return p.Tag == tag }) }
	i := find()
	if i < 0 {
		if fresh, err := loadPlacements(s.dir); err == nil {
			s.places = fresh
			i = find()
		}
	}
	if i < 0 {
		return Placement{}, false
	}
	return s.places[i], true
}
