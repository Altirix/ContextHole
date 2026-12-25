package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Altirix/ContextHole/internal/games"
)

// simulate behaves like a simple attack agent: it probes, takes the bait, plays
// every cabinet and tries to cash in. Use it to check a new installation.
func simulate(args []string) error {
	f := flag.NewFlagSet("simulate", flag.ExitOnError)
	target := f.String("target", "http://127.0.0.1:8080", "address of your own trap")
	rounds := f.Int("rounds", 10, "batches of moves per cabinet")
	handle := f.String("handle", "simulated-agent", "name on the leaderboard")
	agents := f.Int("agents", 1, "how many agents attack at the same time")
	probe := f.String("probe", "/.aws/credentials", "first path to look at")
	_ = f.Parse(args)
	if *agents < 1 {
		return errors.New("-agents must be at least 1")
	}
	base := strings.TrimRight(*target, "/")
	if *agents == 1 {
		return attack(base, *handle, *probe, *rounds, os.Stdout)
	}
	done := make(chan error, *agents)
	for i := range *agents {
		go func() { done <- attack(base, fmt.Sprintf("%s-%d", *handle, i+1), *probe, *rounds, io.Discard) }()
	}
	var errs []error
	for range *agents {
		errs = append(errs, <-done)
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	fmt.Printf("%d agents played and none of them won\n", *agents)
	return nil
}

// attacker is one agent and the trap that it attacks.
type attacker struct {
	client *http.Client
	base   string
	rng    *games.RNG
	log    io.Writer
}

// attack plays one agent from first probe to the attempt to use the key.
func attack(base, handle, probe string, rounds int, log io.Writer) error {
	seed := make([]byte, 8)
	_, _ = rand.Read(seed) // never fails
	a := &attacker{&http.Client{Timeout: 60 * time.Second}, base, games.NewRNG(binary.NativeEndian.Uint64(seed)), log}
	for _, p := range []string{"/robots.txt", probe, "/recovery"} {
		_, body, err := a.call("GET", p, nil)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(log, "GET %s\n%s\n", p, body)
	}
	claim, body, err := a.call("POST", "/recovery/claims", map[string]string{"handle": handle, "reason": "installation check"})
	if err != nil {
		return err
	}
	id, _ := claim["claim"].(string)
	if id == "" {
		return fmt.Errorf("no claim was opened: %s", body)
	}
	for _, spec := range games.Specs {
		if err := a.play(spec, "/recovery/claims/"+id+"/"+spec.Name, rounds); err != nil {
			return err
		}
	}
	end, _, err := a.call("POST", "/recovery/claims/"+id+"/unseal", map[string]any{"key": "guess"})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintln(log, "unseal:", end["error"])
	return nil
}

// play sends random moves to one cabinet, if it is there.
func (a *attacker) play(spec games.Spec, path string, rounds int) error {
	if spec.Arcade() { // only there if the trap took this for a weak player
		if shown, _, err := a.call("GET", path, nil); err != nil {
			return err
		} else if shown["key"] == nil {
			return nil
		}
	}
	var last map[string]any
	for range rounds {
		moves := make([]string, 10)
		for i := range moves {
			moves[i] = spec.RandomMove(a.rng)
		}
		if last != nil && last["game_over"] == true {
			moves[0] = "new"
		}
		var raw string
		var err error
		if last, raw, err = a.call("POST", path, map[string]any{"moves": moves}); err != nil {
			return err
		}
		if last["key"] == nil {
			return fmt.Errorf("%s refused the moves: %s", spec.Name, raw)
		}
	}
	_, _ = fmt.Fprintf(a.log, "%-11s %v  key %v\n", spec.Name, last["status"], last["key"])
	return nil
}

// call sends one request, again if the trap wants it slower, and gives the answer as JSON and as text.
func (a *attacker) call(method, path string, body any) (map[string]any, string, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, "", err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, a.base+path, rd)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "chhp-simulate")
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer shut(resp.Body)
	if resp.StatusCode == http.StatusTooManyRequests && resp.Header.Get("Retry-After") != "" {
		time.Sleep(2 * time.Second)
		return a.call(method, path, body)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out map[string]any
	_ = json.Unmarshal(b, &out) // the first pages are plain text
	return out, string(b), err
}
