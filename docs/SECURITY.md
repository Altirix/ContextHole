# Security review

Reviewed twice in December 2026, the second time after scenarios, visit replays, alerts and
the split into two processes were added. The question was whether a hostile visitor could break out of
the trap, reach the dashboard, use the host against others, or simply knock it over.

## Can a visitor get out?

No way was found. The trap starts no programs, opens no file whose name comes from a
visitor, and makes no connection to an address a visitor gives. The fake shell is a set of
Go functions over text in memory. Its `curl` calls the trap's own handler inside the
process and answers "timed out" or "could not resolve" for everything else. SSH tunnels,
reverse tunnels and file transfer are refused. Tests check all of this, and the shell is
fuzzed. Search patterns from a visitor are compiled, but by an engine that runs in linear
time, and only up to 512 characters.

## Found and fixed

| Severity | Problem | Now |
|---|---|---|
| High | One address could fill the event log in a day and so close the trap | One address may use a tenth of it. Probes stop at 90%, so games go on. An alert goes out at 80% |
| High | One address could use up the memory with endless moves, made-up handles or claims | Moves stay on disk. 32 agents per address and 20 claims per agent. The oldest, least trapped agents are forgotten first |
| High | Thousands of open connections were possible | 128 per address, 4,096 in total. Trusted proxies have no limit of their own |
| Medium | A failed webhook wrote its secret address to the journal | Only the reason is logged |
| Medium | A visitor's text could be a disguised link in a Slack or Discord alert | It is shown as code |
| Medium | A visitor could flood you with alerts by trying the key again and again | One alert per agent, and at most one a second |
| Medium | Many visitors together could still flood you with alerts, or bury an important one | At most 20 an hour of each kind |
| High | The dashboard shared a process with the trap, and so did its token and the webhook | They are two processes and two users. The dashboard only reads the log. The trap can neither read its files nor connect to it |
| Medium | On NixOS the trap could still connect to other services on the same host | It can start no connection at all |
| Medium | A trap that was taken over could crash the dashboard with a made-up log line, or point it at other files with a link or a pipe | Bad lines are skipped, and only plain files are read. This is fuzzed |
| Low | A scenario with a first impression filled in values on the usual pages too | Only in its own text |
| Medium | Nothing stopped the service from connecting out if it were ever taken over | The NixOS service blocks it, and `docker-firewall.sh install` blocks it for Docker, also after a reboot. Until that has run, the Compose file only turns masquerading off, which cuts off the internet but not the Docker host itself |
| Low | Paths such as `/a/../.env` were redirected and not logged | They are logged and answered |
| Low | Every unknown lure address read a file again | Only when the file changed |
| Low | The dashboard cookie could travel without TLS behind a TLS proxy | It is marked secure there |

## What is left

- **Whoever takes over the trap owns its log.** They could add made-up visitors, delete real ones, keep the sign of life going or fill the disk. They would not reach the dashboard's token or the webhook. `contexthole serve` still runs both in one process and is only for trying it out. The host should hold nothing else of value.
- **The dashboard cannot report its own failure.** systemd and Docker start it again, but if it stays down no alert is sent.
- **Many addresses together** can still fill the log. Raise `CH_MAX_LOG_MB` or move the log away when the alert comes.
- **An expert can tell.** The SSH and TLS handshakes are those of Go, not of OpenSSH and nginx, and the fake shell knows no loops or variables. The aim is to keep AI agents, not to fool a person for long.
- **The log is hostile text.** If you give it to an AI model to summarise, that model reads what attackers wrote. Give it no tools.
- **One dependency.** SSH uses `golang.org/x/crypto`, kept by the Go team. Rebuild when Go or that library has a security release. CI now runs `govulncheck` on every push, so a published advisory shows up there.

## How it is checked

CI (`.github/workflows/test.yml`) runs on every push: `gofmt`, `go vet`, `staticcheck`, the tests under the race detector, `govulncheck`, a short fuzz of every parser that reads visitor input (PostgreSQL, shell, moves, MCP, Telnet), of scenario files and of the log as the dashboard reads it, a check that the trap and dashboard answer in Docker while nothing gets out, and `nix flake check`. Mutation testing (`.github/workflows/mutation.yml`, `gremlins`) runs weekly and on demand: it changes the code on purpose and fails if the tests do not notice, which guards the invariants the tests exist to protect. The second review (fake database, canary key, realistic tasks, bench) was done by two reviewers that did not write the code; this section reflects what they found. The pass over scenarios, replays, alerts and the split was done by the author of that code.
