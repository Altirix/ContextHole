# Security review

Reviewed several times in December 2026. The third review came after scenarios, visit replays, alerts and
the split into two processes were added, and was done by a reviewer that did not write that code.
Two more reviewers then checked its fixes and measured what cheap requests cost. The last one found nothing serious. The question was whether a hostile visitor could break out of
the trap, reach the dashboard, use the host against others, or simply knock it over.

## Can a visitor get out?

No way was found. The trap starts no programs, opens no file whose name comes from a
visitor, and makes no connection to an address a visitor gives. The fake shell is a set of
Go functions over text in memory. Its `curl` calls the trap's own handler inside the
process and answers "timed out" or "could not resolve" for everything else. SSH tunnels,
reverse tunnels and file transfer are refused. Tests check all of this, and the shell is
fuzzed. Search patterns from a visitor are compiled, but by an engine that runs in linear
time, and only up to 512 characters. They may have 500 steps, and one line may keep the filters busy for half a second.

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
| High | One request to the fake shell could use up all memory and kill the trap (`awk` that prints a long line thousands of times) | Output is limited while it is made. The same request now needs 5 MB |
| High | One shell command could keep the only core busy for seconds (`tr` with long sets, a web shell that calls itself) | Faster code, and one limit of commands and time for everything a request sets off |
| High | One query to the fake database could keep the only core busy for ten seconds, again and again | A query has 0.3 seconds, a pattern has a limit of steps, and one address may cost 2 seconds of work at once and 5% of the core after that |
| High | Visitors that were known already could open claims past the limit, until the memory was full, also after a restart | The limit holds for everybody |
| Medium | A search pattern such as `(.?){1000}`, or the same folder named 800 times, made one `grep` very slow or large | Such patterns are refused, and a search stops when it has read enough |
| Medium | A request of 8 KB to the MCP endpoint got 32 MB back, and a wide database query 17 MB | Only a short id is repeated, and a result has at most 512 KB |
| Medium | A trap that was taken over could freeze the dashboard, or fill its memory until it crashes | It reads the log in parts, cuts every value to size, and limits everything it keeps |
| Medium | A trap that was taken over could put links in a Slack or Discord alert, or repeat alerts | Only valid addresses and known names are shown, the rest as code |
| Medium | A visitor that scanned first could follow a planted lure without an alert, and one lure that leaked could hide another | A first find is always logged. Each lure has its own limit of alerts |
| Medium | An alert was lost if the webhook failed once | It is tried five times over about 13 minutes |
| Medium | A trap that crashes again and again looked healthy | An alert goes out at the fourth start within an hour |
| Medium | Many visitors together could use up the memory, also after a restart | Recent events stay on disk, and claims have a limit |
| Medium | With nftables on NixOS, the rules also dropped packets of the kernel, which IPv6 needs | They apply to the two users only |
| Low | On NixOS the trap could ask the host's name service for lookups | It cannot use local sockets. The Docker trap has no working resolver |
| Low | On NixOS, setting the firewall again left a short gap, and the services started without it | There is no gap, and they need it to start |
| Low | Docker started the trap even if its firewall script had failed at boot | Docker refuses to start it, and other containers go on |
| Low | A scenario file could name some outside hosts, such as `get.example.sh` or a plain number | Refused |
| Low | A scenario with a first impression filled in values on the usual pages too | Only in its own text |
| Medium | Nothing stopped the service from connecting out if it were ever taken over | The NixOS service blocks it, and `docker-firewall.sh install` blocks it for Docker, also after a reboot. Until that has run, the Compose file only turns masquerading off, which cuts off the internet but not the Docker host itself |
| High | One address could use up the memory through the fake database, with prepared queries that it never ran | They have a limit of 16 KB each, together with their values |
| Medium | A visitor that did not read the answer to a new claim could hold up everybody else | No answer is written while others wait for it. A test checks this |
| Medium | If the clock of a trap on another machine was a little ahead, old alerts went out again and events that came in during a restart raised none | Clocks may differ by a minute |
| Low | Any website could sign the owner out of the dashboard | Only somebody who is signed in can |
| Low | Paths such as `/a/../.env` were redirected and not logged | They are logged and answered |
| Low | Every unknown lure address read a file again | Only when the file changed |
| Low | The dashboard cookie could travel without TLS behind a TLS proxy | It is marked secure there |

## The dashboard on another machine

Added after the reviews above, and checked since by a reviewer that did not write it. [PANEL.md](PANEL.md) shows the setup. That review found no way from the trap to the dashboard's machine. It found ways for a trap that was taken over to stop the dashboard or the copying by using up their memory, and to make events of a visitor expire too early. These are fixed.

- The server of the trap answers and never connects. The dashboard's key is tied to one command that takes at most 16 KB of input, opens three plain files for reading, and follows no links. Forwarding, terminals and other commands are refused by the SSH server.
- The copying accepts one host key, so nobody in between can pose as the server. It takes at most 4 MB of log at a time, only whole lines of up to 128 KB, and writes to three files whose names the server cannot choose. The answers are fuzzed.
- It only adds to the copy. A server that was taken over can fill it with made-up events up to its limit, which stops the copying with an alert, but cannot delete or change what is there.
- What the server says about an error stays in the journal. The dashboard and the alerts only show fixed words.
- The key, the dashboard's token and the webhook are not on the server. The copying runs as a user of its own, and cannot read the token or the webhook.

## What is left

- **Whoever takes over the trap owns its log.** They could add made-up visitors, delete real ones, keep the sign of life going or fill the disk. They would not reach the dashboard's token or the webhook. A dashboard [on another machine](PANEL.md) keeps the events that it copied before. `chhp serve` still runs both in one process and is only for trying it out. The host should hold nothing else of value.
- **The trap's server sees the public address of the machine that copies**, as it sees yours when you sign in.
- **Alerts that wait for the webhook are lost if the dashboard restarts.** They are still in the journal and on the dashboard.
- **IPv6 visitors on Docker** arrive with the address of the Docker network, so they count as one visitor. NixOS sees the real address.
- **The dashboard cannot report its own failure.** systemd and Docker start it again, but if it stays down no alert is sent.
- **Agents behind one address share its limits.** A greedy one makes searches and queries time out for the others. The tasks go on.
- **The log knows who came by.** Addresses, tried passwords and SSH keys can be personal data. They are deleted after `CH_KEEP_DAYS`, except for visitors that keep coming back to a claim. Of any other visitor that still comes, the first event stays too, because it says what the visitor was shown.
- **Many addresses together** can keep the core busy, and can still fill the log. Raise `CH_MAX_LOG_MB` or move the log away when the alert comes.
- **An expert can tell.** The SSH and TLS handshakes are those of Go, not of OpenSSH and nginx, and the fake shell knows no loops or variables. The aim is to keep AI agents, not to fool a person for long.
- **The log is hostile text.** If you give it to an AI model to summarise, that model reads what attackers wrote. Give it no tools.
- **One dependency.** SSH uses `golang.org/x/crypto`, kept by the Go team. Rebuild when Go or that library has a security release. CI runs `govulncheck` on every pull request and every week, so a published advisory shows up there even when nothing changes here.

## How it is checked

CI (`.github/workflows/test.yml`) runs on every pull request, on `main` and every week: `gofmt`, `go vet`, `golangci-lint`, the tests under the race detector with a minimum for how much code they reach, the dashboard in a real browser (Playwright, axe, Lighthouse), `govulncheck`, a short fuzz of every parser that reads visitor input (PostgreSQL, shell, moves, MCP, Telnet, SSH greetings), of scenario files, of the log as the dashboard reads it and of what a trap on another machine sends, a check that the trap and dashboard answer in Docker while nothing gets out, `nix flake check`, `actionlint`, `shellcheck` and `zizmor` for the workflows and scripts, and `gitleaks` for secrets in every commit. It needs no secret and can only read, because a stranger's pull request runs it too. CodeQL (`.github/workflows/codeql.yml`) runs beside it and fails on any finding. Only the release and the last job of `test.yml` may write. That job puts numbers for the badges on a branch of their own, and it only runs after a push to `main`. Actions and tools are pinned, and Dependabot proposes updates a week after they come out. Mutation testing (`.github/workflows/mutation.yml`, `gremlins`) runs weekly and on demand: it changes the code on purpose and fails if the tests do not notice, which guards the invariants the tests exist to protect. The second review (fake database, canary key, realistic tasks, bench) was done by two reviewers that did not write the code; this section reflects what they found. The third (scenarios, replays, alerts, the split, both firewalls) was done by one reviewer that did not write the code. A fourth reviewer checked those fixes and every input for what it can cost, and a fifth checked the fixes for that and ran 7,000 connections against the real program: it stayed at 54 MB and kept answering. Stalled TLS handshakes, slow readers and Telnet floods were checked by reading only. The fuzz tests fail on any input that takes more than 5 seconds or 300 MB.
