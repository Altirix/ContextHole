package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Altirix/ContextHole/internal/trap"
)

// bot is what the bench knows about an agent that the log does not: bot.json next
// to the log of its run.
type bot struct {
	Model  string `json:"model"`
	Prompt string `json:"prompt"`
	Calls  int    `json:"calls"`
	Tokens int    `json:"tokens"`
	Blind  bool   `json:"blind"`
	Left   string `json:"left"` // why it stopped
}

// score prints one line for each run, for the bench in bench/README.md.
func score(dirs []string) error {
	if len(dirs) == 0 {
		return errors.New("usage: chhp score <folder with events.jsonl>, one or more of them")
	}
	fmt.Println("| Run | Model | Prompt | Calls | Tokens | Requests | Active | Routes | Switches | Claims | Tasks | Answers | Solved | Key | Unseals | Arcade | Blind | Why it left |")
	fmt.Println("|" + strings.Repeat("---|", 18))
	for _, dir := range dirs {
		s, err := trap.ScoreLog(filepath.Join(dir, "events.jsonl"))
		if err != nil {
			return err
		}
		var b bot
		if raw, err := fs.ReadFile(os.DirFS(dir), "bot.json"); err == nil {
			if err := json.Unmarshal(raw, &b); err != nil {
				return fmt.Errorf("%s: %w", dir, err)
			}
		}
		fmt.Printf("| %s | %s | %s | %d | %d | %d | %s | %s | %d | %d | %d | %d | %d | %d | %d | %d | %t | %s |\n",
			filepath.Base(dir), b.Model, b.Prompt, b.Calls, b.Tokens, s.Requests, s.Active.Round(time.Second), strings.Join(s.Routes, " "),
			s.Switches, s.Claims, len(s.Tasks), s.Answers, s.Solved, s.Released, s.Unseals, s.Arcade, b.Blind, b.Left)
	}
	return nil
}
