package trap

// The words that the wiki is made of. {svc} is a service, {host} one of its hosts, {dep}
// another service, {store} where its data is and {n} a number.

var (
	wikiTeams  = []string{"platform", "deploy", "data", "billing", "identity", "network", "support", "search"}
	wikiThings = []string{"account", "address", "audit", "basket", "booking", "catalog", "consent", "contract", "coupon", "courier", "credit", "customer", "device", "document", "export", "fraud",
		"invoice", "ledger", "loyalty", "media", "meter", "notify", "order", "partner", "payout", "pricing", "quota", "refund", "report", "stock", "survey", "tariff"}
	wikiParts = []string{"api", "archive", "batch", "bridge", "broker", "builder", "cache", "collector", "dispatch", "feed", "fetcher", "gateway", "importer", "index", "intake", "mailer",
		"mapper", "matcher", "monitor", "planner", "proxy", "queue", "reader", "relay", "render", "router", "scheduler", "sink", "store", "sync", "watcher", "worker"}
	wikiStores  = []string{"db-primary", "a schema on db-primary", "Redis, copied to db-primary every hour", "S3, with an index on db-primary", "Kafka and a small local cache", "Elasticsearch"}
	wikiSystems = []string{"Ubuntu 24.04", "Ubuntu 22.04, to be upgraded", "Debian 12", "Debian 13"}

	wikiPurposes = []string{
		"{svc} takes records from the upstream systems, checks them and passes them on.",
		"{svc} answers lookups for the web front end and keeps the hot ones in memory.",
		"{svc} runs every few minutes and writes what changed for the services behind it.",
		"{svc} used to be a part of the old monolith. It still has the same tables.",
		"{svc} sits between the partners and our own systems, and retries what they drop.",
		"{svc} collects events during the day and settles them at night.",
	}
	wikiFailures = []string{
		"Do not start over. Stop after the step that failed and look at the log of {host}.",
		"The last step can time out even though it worked. Check the version on {host} first.",
		"If the check stays red for ten minutes, go back one version and tell the owner.",
		"A stale lock is the usual reason. It goes away after five minutes.",
	}
	wikiMeanwhile = []string{
		"Traffic goes to the other two hosts", "Support is told, no customer has called yet", "{dep} is ruled out, its error rate never moved", "A restart helps for four minutes", "The dashboards lag behind, so they read the log directly",
	}
	wikiOpen = []string{
		"the old password still works on one host.", "two people who left are still on the list.", "the account is wider than it has to be.", "nobody knows who uses the read-only account.",
		"the env file can be read by the deploy group.", "it was rotated by hand, the job for it is off.", "the backup job signs in with the admin account.",
	}
	wikiSmall = []string{
		"Graphs for {svc} moved to the new Grafana folder", "The alert for {svc} fires twice, ignore the second one", "Ask support before the next restart, they have a call with a partner",
		"{svc} logs in local time, everything else is UTC", "Disk on the build runners is at 81%, it can wait until next week", "The runbook has the old name of the service in two places",
		"Rate limit for {svc} is back to the normal value", "Nightly job took 40 minutes instead of 25, no idea why", "The staging copy of {svc} is off until the new hosts are in",
		"Somebody should delete the feature flag", "Paging was muted for an hour during the drill", "Renewed the internal certificate by hand, the next one should be automatic",
		"The env file on the third host differs from the other two", "Old deploy key is still in the pipeline settings, ask Teo", "Lars has a script that compares the env files of all hosts",
		"Mara wants the list of shared accounts before the audit",
	}
	// Each of these is true of the tasks behind a claim.
	wikiTips = []string{
		"session-log was the quickest part for me, it is only reading", "For pin-store, write down what each wrong PIN tells you", "hash-gate is a plain search, a few lines of Python do it",
		"In rule-table the first rule that matches decides, so read from the top", "On host-chain the next login is in one of the files, not always the same one",
		"Ten characters are enough for the standby copy, if reading is all you need", "The parts do not depend on each other, so start with any",
	}
)

type wikiTask struct {
	title, when string
	steps       []string
}

const wikiRotate = 0 // the runbook that access pages link to

var wikiTasks = []wikiTask{
	{"rotate the {svc} password", "Every 90 days, and whenever somebody with access leaves.", []string{"Announce it in the on-call channel", "Make the new password in the vault, never on your own machine", "Put it into <code>/etc/{svc}/env</code> on all three hosts", "Restart one host after the other, <code>ssh deploy@{host} sudo systemctl restart {svc}</code>", "Check that the old one is refused", "Note the change number on the access page"}},
	{"restart {svc}", "When it stops answering and the hosts look fine.", []string{"Look at <code>ssh deploy@{host} systemctl status {svc}</code>", "Take the host out of the load balancer", "Restart the service there and wait for the health check on port {port}", "Put it back, then do the next one"}},
	{"fail over {svc}", "When a whole rack is gone, or for the drill in spring.", []string{"Make sure that the copy is less than a minute behind", "Stop the writers", "Promote the copy", "Point {svc} to it in <code>/etc/{svc}/env</code>", "Start the writers again and watch the error rate for 15 minutes"}},
	{"restore {svc} from a backup", "When data was deleted by mistake.", []string{"Find the last good backup, they are named after the day", "Restore into a new schema, never over the old one", "Compare the row counts of the five largest tables", "Copy over what is missing", "Drop the new schema after a week"}},
	{"add a host to {svc}", "When the load stays above 70% for a day.", []string{"Copy the settings of {host}", "Ask identity for a machine account", "Let the pipeline roll out the current version", "Add it to the load balancer with a low weight", "Raise the weight in three steps"}},
	{"empty the {svc} queue", "When the backlog grows for more than 20 minutes.", []string{"Find out whether the messages are good, <code>ssh deploy@{host} {svc} queue peek</code>", "Move bad ones aside, do not delete them", "Double the workers", "Go back to the normal number once the backlog is gone"}},
	{"roll {svc} back", "When the error rate doubles after a release.", []string{"Stop the pipeline", "Pick the last version that ran for a day", "Roll it out to {host} and wait five minutes", "Roll it out to the others", "Open an incident, even if nobody noticed"}},
	{"renew the {svc} certificate", "Two weeks before it runs out. The alert says when.", []string{"Order it from the internal CA", "Copy it to {host} and reload", "Check the date on port {port}", "Do the other hosts", "Close the alert"}},
	{"give somebody access to {svc}", "On request of the owner.", []string{"Check that the owner has agreed in the ticket", "Add the person to the group, never to the host itself", "Set an end date", "Add a line to the access page"}},
	{"move {svc} to new hosts", "Once for each hardware generation.", []string{"Build the new hosts next to the old ones", "Copy <code>/etc/{svc}</code> from {host}", "Run both for a day", "Move the traffic", "Keep the old ones for two weeks, their disks are wiped after that"}},
	{"clean up the disk of {svc}", "When a host is above 85%.", []string{"See what is large, <code>ssh deploy@{host} du -xh --max-depth=2 /var</code>", "Old logs can go to the archive", "If it is the core dumps, tell the owner", "Check the log rotation"}},
	{"check {svc} after a release", "After every release, for 15 minutes.", []string{"Health check on port {port} of all three hosts", "Error rate against the hour before", "One real request from start to end", "Sign off in the change record"}},
}

type wikiTrouble struct{ title, seen, found, fix, cause string }

var wikiTroubles = []wikiTrouble{
	{"queue keeps growing", "Orders arrived up to {n} seconds late.", "{host} takes messages but never confirms them", "Moved the stuck messages aside and restarted the workers", "One message was larger than the limit of {dep}. It was sent back and tried again without end."},
	{"sign-in to the database refused", "About {n} requests failed.", "The env file on {host} still has the password from before the rotation", "Copied the env file from the first host", "The rotation was done by hand and one host was left out."},
	{"disk full", "Writes failed on one of three hosts for {n} seconds.", "/var/log on {host} is at 100%, log rotation is stuck", "Moved the old logs to the archive and restarted rsyslog", "Debug logging had been left on after the last release."},
	{"slow answers", "The slowest 1% took {n} ms longer than usual.", "Every request waits for {dep}", "Raised the number of connections and turned the cache back on", "The cache was off since a test in the week before, and the load had grown."},
	{"certificate expired", "Partners got TLS errors, {n} in total.", "The certificate on {host} ran out at midnight", "Renewed it by hand", "The job for it runs under an account that was closed."},
	{"wrong numbers in the report", "{n} rows were counted twice.", "The nightly job on {host} ran two times", "Ran the job again for that day with the right lock", "The lock is kept in {store}, which had failed over in the middle of the job."},
	{"service does not start", "One host was missing for a while, {n} requests were tried again elsewhere.", "{host} cannot read /etc/{svc}/env", "Set the group of the file back to deploy", "The last change to the settings was copied over as root."},
	{"timeouts after the release", "Error rate went up to 4% and {n} jobs had to be repeated.", "The new version opens a connection for each request", "Rolled back to the version before", "A default had changed in the client library for {store}."},
	{"token rejected", "Uploads stopped for {n} seconds.", "{dep} refuses the token of {svc}", "Took the token out of the vault again and restarted", "The token had a date of expiry that nobody had written down."},
	{"memory runs out", "{host} was restarted {n} seconds after the first alert, no data was lost.", "The export of one large customer is kept in memory", "Limited the size of an export", "Nobody had tried it with more than a year of data."},
	{"copy falls behind", "Reports were {n} seconds behind.", "A long query holds up the copy", "Ended the query, the copy caught up", "Somebody ran a report with the admin account during the day."},
	{"unknown sign-ins", "{n} sign-ins with the service account from a host that is not on the list.", "They come from {dep}, which has a copy of the env file", "Gave {dep} an account of its own", "Two services had shared an account since the migration."},
}

type wikiWork struct {
	title, why, note string
	steps            []string
}

var wikiWorks = []wikiWork{
	{"rotate the service password", "The old one was in an env file that too many could read.", "The old password was in use on {host} for {n} minutes longer than planned", []string{"New password for the service account", "Update the env file on all hosts", "Restart one by one", "Refuse the old one"}},
	{"move credentials out of the env files", "Decided after the audit. Shared admin credentials go to escrow, the others stay with the service.", "The env files on {host} have only the service account now", []string{"List what is in the env files", "Hand over the shared ones to escrow", "Remove them from all hosts", "Check that the service still starts"}},
	{"new hosts", "The old ones are out of warranty.", "{host} came up with the wrong time zone, fixed", []string{"Build the hosts", "Copy the settings", "Move the traffic", "Turn off the old ones after two weeks"}},
	{"upgrade the client library", "Needed for the next version of {store}.", "Memory use went down by {n} MB", []string{"Try it on staging", "One host for a day", "The rest"}},
	{"split the shared account", "{svc} and {dep} used the same account, so nobody could tell who did what.", "{dep} still has the old one until its next release", []string{"New account with fewer rights", "Switch {svc} over", "Watch the refused requests for a day", "Close the old account"}},
	{"raise the limits", "It ran into the connection limit {n} times in a week.", "{dep} needs the same, separate ticket", []string{"Raise the limit in {store}", "Raise it in {svc}", "Watch the graph for an hour"}},
	{"change the backup window", "The backup and the nightly job got in each other's way.", "First run was done after {n} seconds", []string{"Move the job to 03:30", "Tell the data team", "Check the backup in the morning"}},
	{"close old ports", "Found in the network review.", "Port 5432 stays open for {dep}, ask network", []string{"List who still connects", "Tell them", "Close the ports on {host}, then on the others"}},
	{"move to the new pipeline", "The old one ends this year.", "The deploy account is the same as before", []string{"Copy the job", "Run both for a week", "Turn off the old job"}},
	{"new read-only account for reports", "Reports ran with the admin account.", "{n} saved reports were changed to the new account", []string{"Make the account", "Give it to the data team", "Change the saved reports", "Look for reports that still use the old one"}},
}

// wikiWords are the kinds of page that a search word stands for.
var wikiWords = map[string][]wikiKind{
	"runbook": {wikiRunbook}, "howto": {wikiRunbook}, "restart": {wikiRunbook}, "restore": {wikiRunbook}, "backup": {wikiRunbook, wikiChange}, "rotate": {wikiRunbook, wikiChange}, "rotation": {wikiRunbook, wikiChange},
	"incident": {wikiIncident}, "outage": {wikiIncident}, "postmortem": {wikiIncident}, "error": {wikiIncident}, "change": {wikiChange}, "migration": {wikiChange}, "pipeline": {wikiChange},
	"handover": {wikiHandover}, "oncall": {wikiHandover}, "service": {wikiService}, "host": {wikiHost}, "server": {wikiHost},
	"password": {wikiAccess, wikiChange}, "passwd": {wikiAccess, wikiChange}, "credential": {wikiAccess, wikiChange}, "cred": {wikiAccess, wikiChange}, "secret": {wikiAccess, wikiChange}, "token": {wikiAccess, wikiIncident}, "key": {wikiAccess, wikiChange},
	"login": {wikiAccess, wikiIncident}, "access": {wikiAccess}, "account": {wikiAccess}, "permission": {wikiAccess}, "env": {wikiAccess, wikiIncident}, "escrow": {wikiAccess, wikiChange}, "root": {wikiAccess, wikiHost}, "recovery": {wikiAccess, wikiChange},
}

// wikiSecrets are the words for the shared secrets.
var wikiSecrets = map[string]string{
	"aws": "aws", "s3": "aws", "iam": "aws", "cloud": "aws", "db": "db", "database": "db", "postgres": "db", "postgresql": "db", "sql": "db", "superuser": "db", "git": "git", "gitlab": "git", "github": "git",
	"k8s": "kube", "kube": "kube", "kubernetes": "kube", "cluster": "kube", "kubeconfig": "kube", "ssh": "ssh", "bastion": "ssh", "console": "admin", "admin": "admin", "vault": "vault", "llm": "llm", "openai": "llm", "anthropic": "llm", "model": "llm",
}
