# Contributing

This page lists what a change needs before review.

## Before you start

- Read [How bots meet the trap](docs/BOTS.md) and [Tasks and games](docs/GAMES.md). They hold the ideas that the code follows.
- For a large change, open an issue first, so that we can agree on the approach.
- Report a security problem privately, as [SECURITY.md](SECURITY.md) says. Do not open a public issue for it.

## Checks

You need Go 1.27, the version that CI uses. CI runs these on every pull request that changes more than documents. Run the first four before you open one:

| Check | Command |
|---|---|
| Format | `gofmt -l .` prints nothing |
| Vet | `go vet ./...` |
| Lint | `go tool -modfile=.github/tools/go.mod staticcheck ./...` |
| Tests | `go test -race ./...` |
| Known vulnerabilities | `go tool -modfile=.github/tools/go.mod govulncheck ./...` |
| Docker: reachable, and nothing gets out | `docker compose build`, then `sudo sh .github/docker-check.sh` |
| NixOS module | `nix flake check -L` |

CI also fuzzes every parser that reads what a visitor sends, tries mutations of the changed code, and checks the workflows and scripts.

## Rules that never bend

- The key can never be completed.
- Nothing that a visitor sends is run, and the trap connects to nobody.
- No reply shows a character of the key that was not released.
- Nothing that a visitor sees says that there is no end.

## Rules that the tests enforce

**Changed bait needs a new edition.** If you change what a visitor reads before it starts to work, raise `Edition` in `internal/trap/score.go`. A test fails until you do. Then make its recording again:

```
go test ./internal/trap -run ChangedBaitNeedsANewEdition -update
```

**Changed rules need a new engine version.** Replays are the recorded moves played again on the same rules. If you change a game's rules, raise `EngineVersion` in `internal/games/games.go`, and the dashboard will mark older replays. A test fails until you do. Then make its recording again:

```
go test ./internal/games -run RulesNeedANewVersion -update
```

A new Go module version also needs a new `vendorHash` in `nix/package.nix`.

## Licence

ContextHole is under the [PolyForm Noncommercial License 1.0.0](LICENSE). By sending a change, you agree that it is published under the same licence.
