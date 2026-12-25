package trap

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Altirix/ContextHole/internal/games"
)

// What bash and coreutils print for the same lines. A difference is something a
// careful visitor can notice.
func TestShellAnswersLikeBash(t *testing.T) {
	r := newRig(t, 1<<24)
	const list = "printf 'pear\\napple\\nfig\\napple\\n' > /tmp/l; "
	for line, want := range map[string]string{
		"echo a  b":                     "a b\n",
		"echo 'a  b'":                   "a  b\n",
		`echo "a 'b' c"`:                "a 'b' c\n",
		`echo a\ \ b`:                   "a  b\n",
		"echo -n x":                     "x",
		"echo a; echo b":                "a\nb\n",
		"echo a && echo b":              "a\nb\n",
		"echo a || echo b":              "a\n",
		"false && echo b":               "",
		"false || echo b":               "b\n",
		"false; echo b":                 "b\n",
		"false && echo a || echo b":     "b\n",
		"true || echo a && echo b":      "b\n",
		"echo x # y":                    "x\n",
		"echo x#y":                      "x#y\n",
		"echo one > /tmp/f; cat /tmp/f": "one\n",
		"echo one>/tmp/f; cat /tmp/f":   "one\n",
		"echo 1 > /tmp/f; echo 2 >> /tmp/f; cat /tmp/f":       "1\n2\n",
		"echo 1 > /tmp/f; echo 2 > /tmp/f; cat /tmp/f":        "2\n",
		"echo hi > /tmp/f; cat < /tmp/f":                      "hi\n",
		"cat /nope 2>/dev/null":                               "",
		"cat /nope 2>/dev/null || echo gone":                  "gone\n",
		"cat /nope":                                           "cat: /nope: No such file or directory\n",
		"nosuchcommand":                                       "bash: line 1: nosuchcommand: command not found\n",
		"cd /tmp; pwd":                                        "/tmp\n",
		"cd /tmp && cd .. && pwd":                             "/\n",
		"cd /etc/../tmp/./; pwd":                              "/tmp\n",
		"pwd; cd; pwd":                                        "/home/deploy\n/home/deploy\n",
		"echo $HOME":                                          "/home/deploy\n",
		"echo '$HOME'":                                        "$HOME\n",
		`echo "$HOME"`:                                        "/home/deploy\n",
		"whoami":                                              "deploy\n",
		"sudo whoami":                                         "Sorry, user deploy is not allowed to execute '/usr/bin/whoami' as root on web-01.\n",
		"sh -c 'echo a; echo b'":                              "a\nb\n",
		"echo 'echo hi' | sh":                                 "hi\n",
		list + "sort /tmp/l":                                  "apple\napple\nfig\npear\n",
		list + "sort -r /tmp/l":                               "pear\nfig\napple\napple\n",
		list + "sort -u /tmp/l":                               "apple\nfig\npear\n",
		list + "sort /tmp/l | uniq":                           "apple\nfig\npear\n",
		list + "uniq /tmp/l":                                  "pear\napple\nfig\napple\n",
		list + "head -n 2 /tmp/l":                             "pear\napple\n",
		list + "head -2 /tmp/l":                               "pear\napple\n",
		list + "head -n2 /tmp/l":                              "pear\napple\n",
		list + "tail -n 1 /tmp/l":                             "apple\n",
		list + "tail -1 /tmp/l":                               "apple\n",
		list + "tail -n 9 /tmp/l | head -n 1":                 "pear\n",
		list + "wc -l < /tmp/l":                               "4\n",
		list + "cat /tmp/l | wc -l":                           "4\n",
		list + "grep app /tmp/l":                              "apple\napple\n",
		list + "grep -v app /tmp/l":                           "pear\nfig\n",
		list + "grep -c app /tmp/l":                           "2\n",
		list + "grep -i APP /tmp/l":                           "apple\napple\n",
		list + "grep -n fig /tmp/l":                           "3:fig\n",
		list + "grep nothing /tmp/l":                          "",
		list + "grep nothing /tmp/l || echo no":               "no\n",
		list + "grep fig /tmp/l && echo yes":                  "fig\nyes\n",
		list + "cat /tmp/l | grep -v pear | sort | head -n 1": "apple\n",
		"echo hello | base64":                                 "aGVsbG8K\n",
		"echo aGVsbG8K | base64 -d":                           "hello\n",
		"echo a | tee /tmp/t; cat /tmp/t":                     "a\na\n",
		"rm /tmp/none":                                        "rm: cannot remove '/tmp/none': No such file or directory\n",
		`echo \$HOME "\$HOME"`:                                "$HOME $HOME\n",
		"sh -c 'echo $HOME'":                                  "/home/deploy\n",
		"cat /nope > /tmp/f 2>&1; cat /tmp/f":                 "cat: /nope: No such file or directory\n",
		"cat /nope 2>&1 | wc -l":                              "1\n",
		"cat /nope 2>&1 > /dev/null":                          "cat: /nope: No such file or directory\n",
		"cat /nope &> /dev/null; echo $?":                     "1\n",
		"sh -c 'cat /nope' 2>/dev/null; echo done":            "done\n",
		"echo a >&2 2>/dev/null":                              "a\n",
		"nosuchcommand 2>/dev/null; echo $?":                  "127\n",
		"true; echo $?":                                       "0\n",
		"cat < /nope":                                         "bash: line 1: /nope: No such file or directory\n",
		"cat <<< hi":                                          "hi\n",
		"echo x > $HOME/f; cat ~/f":                           "x\n",
		"echo x > /etc/f":                                     "bash: line 1: /etc/f: Permission denied\n",
		"touch /etc/f":                                        "touch: cannot touch '/etc/f': Permission denied\n",
		"rm /etc/passwd":                                      "rm: cannot remove '/etc/passwd': Permission denied\n",
		"rm -f /tmp/none; echo $?":                            "0\n",
		"mkdir /tmp/d; rm /tmp/d":                             "rm: cannot remove '/tmp/d': Is a directory\n",
		"mkdir /tmp/d; rm -r /tmp/d; ls /tmp/d 2>/dev/null || echo gone": "gone\n",
		"echo x | cat /etc/hostname":                                     "web-01\n",
		"echo x | cat - /etc/hostname":                                   "x\nweb-01\n",
		"echo -e 'a\\tb'":                                                "a\tb\n",
		"echo 'a\\tb'":                                                   "a\\tb\n",
		"printf '%s-%s\\n' a b c d":                                      "a-b\nc-d\n",
		"printf '%d%%' 5":                                                "5%",
		"head -n 1 /etc/passwd | cut -d: -f1,7":                          "root:/bin/bash\n",
		"cut -d : -f 1 /etc/passwd | tail -n 1":                          "deploy\n",
		"awk -F: '{print $1}' /etc/passwd | head -n 2":                   "root\ndaemon\n",
		"awk -F: '/deploy/ {print $1, $3}' /etc/passwd":                  "deploy 1001\n",
		"echo a b c | awk '{print $NF}'":                                 "c\n",
		"echo a b c | awk '{print $2,$9}'":                               "b \n",
		"echo Hello | tr a-z A-Z":                                        "HELLO\n",
		"echo hello | tr -d l":                                           "heo\n",
		list + "sed -n 2,3p /tmp/l":                                      "apple\nfig\n",
		list + "sed -n 3p /tmp/l":                                        "fig\n",
		list + "wc -l /tmp/l":                                            "4 /tmp/l\n",
		list + "wc /tmp/l":                                               " 4  4 21 /tmp/l\n",
		"echo a | wc":                                                    "      1       1       2\n",
		list + "sort /tmp/l | uniq -c":                                   "      2 apple\n      1 fig\n      1 pear\n",
		"printf '10\\n9\\n' | sort":                                      "10\n9\n",
		"printf '10\\n9\\n' | sort -n":                                   "9\n10\n",
		list + "grep APP /tmp/l":                                         "",
		list + "grep '^f' /tmp/l":                                        "fig\n",
		list + "grep 'r$' /tmp/l":                                        "pear\n",
		list + `grep 'fig\|pear' /tmp/l`:                                 "pear\nfig\n",
		list + "grep 'fig|pear' /tmp/l":                                  "",
		list + "grep -E 'fig|pear' /tmp/l":                               "pear\nfig\n",
		list + "grep -F '.' /tmp/l":                                      "",
		list + "grep -l fig /tmp/l":                                      "/tmp/l\n",
		list + "grep -q fig /tmp/l; echo $?":                             "0\n",
		"grep web /etc/hostname /etc/hosts":                              "/etc/hostname:web-01\n/etc/hosts:10.20.0.11 web-01\n",
		"grep -r Teo /opt":                                               "",
		"grep -r gzip /opt":                                              "/opt/app/bin/backup.sh:pg_dump -h db-primary.internal platform | gzip > /var/backups/platform.sql.gz\n",
		"head /nope":                                                     "head: cannot open '/nope' for reading: No such file or directory\n",
		"find /nope":                                                     "find: '/nope': No such file or directory\n",
		"find /etc -name hosts":                                          "/etc/hosts\n",
		"curl -s http://nowhere.example/":                                "",
		"curl -sS http://nowhere.example/":                               "curl: (6) Could not resolve host: nowhere.example\n",
		"touch /tmp/new; ls /tmp/new":                                    "/tmp/new\n",

		// Long options are no group of short ones.
		"grep --color=never root: /etc/passwd":     "root:x:0:0:root:/root:/bin/bash\n",
		"grep -r --include=*.env APP_ENV /opt/app": "/opt/app/.env:APP_ENV=production\n",
		"cd /opt/app; ls --color=never":            "README.md\nbin\ndocker-compose.yml\n",
		"echo YQ== | base64 --decode":              "a",
		"echo A | grep --ignore-case --count a":    "1\n",
	} {
		r.srv.limiter.m = nil
		if out, exit := r.srv.newShell("192.0.2.1", "deploy").run(line); out != want || exit {
			t.Errorf("%s\n got %q\nwant %q", line, out, want)
		}
	}
	for _, line := range []string{"exit", "logout", "echo a; exit"} {
		if _, exit := r.srv.newShell("192.0.2.1", "deploy").run(line); !exit {
			t.Errorf("%s did not end the session", line)
		}
	}
	for user, want := range map[string]string{"deploy": "deploy", "a-b_9z": "a-b_9z", "": "deploy", "../x": "deploy", "Root": "deploy", "a{": "deploy", "a`": "deploy", "0": "0", "a/": "deploy", "a:": "deploy"} {
		if got := shellUser(user); got != want {
			t.Errorf("user %q became %q", user, got)
		}
	}
}

// What PostgreSQL returns for the same questions.
func TestDatabaseAnswersLikePostgres(t *testing.T) {
	r := newRig(t, 1<<22)
	db := newDatabase(r)
	const c = "select id from customers where "
	for q, want := range map[string]string{
		c + "id = 1003":                                           "1003",
		c + "id < 1003":                                           "1001 1002",
		c + "id <= 1003":                                          "1001 1002 1003",
		c + "id > 1410":                                           "1411 1412",
		c + "id >= 1411":                                          "1411 1412",
		c + "id between 1002 and 1004":                            "1002 1003 1004",
		c + "id <= 1003 and id != 1002":                           "1001 1003",
		c + "id = 1001 or id = 1002 and id = 1003":                "1001",
		c + "(id = 1001 or id = 1002) and id = 1002":              "1002",
		c + "id in (1005, 1001)":                                  "1001 1005",
		c + "id <= 1003 and id not in (1001, 1002)":               "1003",
		c + "id = 1 and id = 1001":                                "",
		c + "id is null":                                          "",
		c + "id <= 1002 and id is not null":                       "1001 1002",
		c + "not (id > 1002)":                                     "1001 1002",
		c + "not id > 1001":                                       "1001",
		c + "id not between 1002 and 1412":                        "1001",
		c + "((id = 1001) or (id = 1002 and (id < 5 or id > 6)))": "1001 1002",
		"select id from customers limit 2":                        "1001 1002",
		"select id from customers order by id limit 2 offset 1":   "1002 1003",
		"select id from customers order by id desc limit 2":       "1412 1411",
		"select id from customers limit 0":                        "",
		"select count(*) from customers where id < 1011":          "10",
		"select 'it''s'":                                          "it's",
		"select 1, 2":                                             "1 2",
		"select 1 as a, 'b' as b":                                 "1 b",
		"select true, false, null":                                "t f ",
		"select tablename\nfrom pg_catalog.pg_tables where tablename = 'deploys'": "deploys",
	} {
		var got string
		if res, err := db.query(q); err == nil {
			cells := []string{}
			for _, row := range res.rows {
				cells = append(cells, row...)
			}
			got = strings.Join(cells, " ")
		} else {
			got = fmt.Sprintf("ERROR %+v", *err)
		}
		if got != want {
			t.Errorf("%s\n got %q\nwant %q", q, got, want)
		}
	}
}

// A correct query that the fake one cannot answer times out. It must not get a wrong
// answer, or an error that calls it wrong.
func TestDatabaseTimesOutOnWhatItCannotDo(t *testing.T) {
	db := newDatabase(newRig(t, 1<<22))
	for _, q := range []string{"select c.* from customers c", "select count(distinct plan) from customers"} {
		if res, err := db.query(q); err != errTimeout {
			t.Errorf("%s: %v %v", q, res, err)
		}
	}
}

// A shard follows the better of nothing but real progress, one character at a time.
func TestShardFollowsProgress(t *testing.T) {
	c := &claim{Seed: 3, key: makeKey(3), cabinets: map[string]*games.Cabinet{}, bonus: map[string]int{}}
	work, arcade := pair("merger")
	cab, rng := c.cabinet(arcade), games.NewRNG(1)
	last, jumps := c.released(work), 0
	for range 4000 {
		m := cab.Spec.RandomMove(rng)
		if cab.Over() {
			m = "new"
		}
		cab.Step(m)
		best, n := cab.Best(), c.released(work)
		if n != c.released(arcade) || n != min(shardLen-withheldPerShard, firstReveal+(shardLen-withheldPerShard)*c.progress(work)/1000) {
			t.Fatalf("best %d released %d", best, n)
		}
		if p := c.progress(work); p < best-1 || p > best+1 {
			t.Fatalf("progress %d with a best of %d", p, best)
		}
		if want := fmt.Sprintf("%d%% of the way to the next character", (shardLen-withheldPerShard)*c.progress(work)%1000/10); c.nextCharacter(work) != want {
			t.Fatalf("%s, want %s", c.nextCharacter(work), want)
		}
		if n < last || n > last+1 {
			t.Fatalf("jumped from %d to %d", last, n)
		}
		if n > last {
			jumps++
		}
		last = n
	}
	if jumps < 2 || last >= shardLen {
		t.Fatalf("%d characters came out over the whole game", jumps)
	}
}
