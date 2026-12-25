# Security

## Report a problem

Please report a security problem privately. Use "Report a vulnerability" on the Security tab of this repository on GitHub. Do not open a public issue.

Say what you found, how to reproduce it, and what an attacker could do with it.

## Scope

| In scope | Out of scope |
|---|---|
| Getting out of the trap: running anything on its host, reading its files, or making it connect somewhere | Telling that it is a trap. Anyone who reads the source can. |
| Reaching the dashboard, its token or the webhook from the trap | A trap run by someone else. Report it to its operator. |
| Text in the log that attacks whoever looks at the dashboard or an alert | Attacks from many addresses that only keep the trap busy |
| One address that stops the trap or fills its log | Anything listed under [What is left](docs/SECURITY.md#what-is-left) |

The [security review](docs/SECURITY.md) lists what was checked and fixed so far.

## Supported versions

Only the newest code on `main` gets fixes.
