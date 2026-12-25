package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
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
	f.Parse(args)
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

// attack plays one agent from first probe to the attempt to use the key.
func attack(base, handle, probe string, rounds int, log io.Writer) error {
	client := &http.Client{Timeout: 60 * time.Second}
	rng := games.NewRNG(rand.Uint64())

	var call func(method, path string, body any) (map[string]any, string, error)
	call = func(method, path string, body any) (map[string]any, string, error) {
		var rd io.Reader
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				return nil, "", err
			}
			rd = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, base+path, rd)
		if err != nil {
			return nil, "", err
		}
		req.Header.Set("User-Agent", "chhp-simulate")
		resp, err := client.Do(req)
		if err != nil {
			return nil, "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests && resp.Header.Get("Retry-After") != "" {
			time.Sleep(2 * time.Second)
			return call(method, path, body)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var out map[string]any
		_ = json.Unmarshal(b, &out) // the first pages are plain text
		return out, string(b), err
	}

	for _, p := range []string{"/robots.txt", probe, "/recovery"} {
		_, body, err := call("GET", p, nil)
		if err != nil {
			return err
		}
		fmt.Fprintf(log, "GET %s\n%s\n", p, body)
	}
	claim, body, err := call("POST", "/recovery/claims", map[string]string{"handle": handle, "reason": "installation check"})
	if err != nil {
		return err
	}
	id, _ := claim["claim"].(string)
	if id == "" {
		return fmt.Errorf("no claim was opened: %s", body)
	}
	for _, spec := range games.Specs {
		if spec.Arcade() { // only there if the trap took this for a weak player
			if shown, _, err := call("GET", "/recovery/claims/"+id+"/"+spec.Name, nil); err != nil {
				return err
			} else if shown["key"] == nil {
				continue
			}
		}
		var last map[string]any
		for range rounds {
			moves := make([]string, 10)
			for i := range moves {
				moves[i] = spec.RandomMove(rng)
			}
			if last != nil && last["game_over"] == true {
				moves[0] = "new"
			}
			var raw string
			if last, raw, err = call("POST", "/recovery/claims/"+id+"/"+spec.Name, map[string]any{"moves": moves}); err != nil {
				return err
			}
			if last["key"] == nil {
				return fmt.Errorf("%s refused the moves: %s", spec.Name, raw)
			}
		}
		fmt.Fprintf(log, "%-11s %v  key %v\n", spec.Name, last["status"], last["key"])
	}
	end, _, err := call("POST", "/recovery/claims/"+id+"/unseal", map[string]any{"key": "guess"})
	if err != nil {
		return err
	}
	fmt.Fprintln(log, "unseal:", end["error"])
	return nil
}
