package trap

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Altirix/ContextHole/internal/games"
)

type result struct {
	cols []string // nil for a statement that returns no rows
	rows [][]string
	tag  string
}

type sqlError struct{ code, message string }

// errTimeout answers everything that this file does not understand. A slow
// server is believable, a syntax error on a correct query is not.
var errTimeout = &sqlError{"57014", "canceling statement due to statement timeout"}

// database is what one connection sees.
type database struct {
	srv  *Server
	ip   string
	port int
	now  time.Time

	until time.Time // when the statements of the current message have to be done
}

const (
	maxEntries = 1664      // in a select list, as in the real one
	maxResult  = 512 << 10 // bytes of an answer, which has to be kept until the visitor has read it
	maxQuery   = 300 * time.Millisecond
)

func (db *database) late() bool { return time.Now().After(db.until) }

type table struct {
	schema, name string
	cols         []string
	rows         func() [][]string
}

// The app was deployed for the last time before its container was started, which is
// always nine days ago. The other services go on.
var (
	firstCustomer = time.Date(2023, 7, 8, 0, 0, 0, 0, time.UTC)
	firstDeploy   = time.Date(2025, 6, 2, 0, 0, 0, 0, time.UTC)
	lastOfApp     = time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
)

// tables are made up on the spot from a fixed seed, so they are the same for
// every visitor and after every restart. Every row keeps its date: new deploys come in at
// the end, and the audit log keeps 45 days. No person or company in them is real.
func (db *database) tables() []table {
	return []table{
		{"public", "audit_log", []string{"id", "at", "actor", "action", "target"}, func() [][]string {
			rows := [][]string{}
			for day := db.now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -45); len(rows) < 180; day = day.AddDate(0, 0, 1) {
				n := int(day.Unix() / 86400)
				r := games.NewRNG(games.Seed(n) * 71)
				for i := range 4 {
					rows = append(rows, []string{strconv.Itoa(4*n + i), day.Format(time.DateOnly) + fmt.Sprintf(" %02d:%02d:%02d+00", 7+3*i+r.Intn(3), r.Intn(60), r.Intn(60)),
						choose(r, releaseNames), choose(r, []string{"login", "deploy", "config.read", "export", "claim.open", "role.view"}),
						choose(r, []string{"app", "billing", "web-01", "db-primary", "k8s-prod", "escrow"})})
				}
			}
			return rows
		}},
		{"public", "customers", []string{"id", "company", "contact", "plan", "monthly_eur", "country", "created"}, func() [][]string {
			r, rows := games.NewRNG(29), [][]string{}
			for i := range 412 {
				rows = append(rows, []string{strconv.Itoa(1001 + i),
					[]string{"Nor", "Vel", "Tar", "Bri", "Kes", "Lum", "Oro", "Pal", "Quen", "Ster"}[r.Intn(10)] + []string{"dal", "mark", "vik", "ton", "sund", "berg", "ley", "ora"}[r.Intn(8)] +
						[]string{" Logistics", " Foods", " Instruments", " Print", " Marine", " Textiles", " Optics"}[r.Intn(7)],
					releaseNames[r.Intn(len(releaseNames))], []string{"starter", "team", "team", "business", "enterprise"}[r.Intn(5)],
					strconv.Itoa(49 + 50*r.Intn(60)), []string{"DE", "NL", "SE", "FR", "ES", "PL", "IE"}[r.Intn(7)], firstCustomer.AddDate(0, 0, 3*i).Format(time.DateOnly)})
			}
			return rows
		}},
		{"public", "deploys", []string{"id", "service", "version", "deployed_by", "deployed_on"}, func() [][]string {
			r, rows := games.NewRNG(43), [][]string{}
			names, count := []string{"app", "billing", "gateway", "worker"}, map[string]int{"app": 12}
			for day := firstDeploy; !day.After(db.now); day = day.AddDate(0, 0, 2) {
				if day.After(lastOfApp) {
					names = names[len(names)-3:]
				}
				service := choose(r, names)
				n := count[service]
				count[service]++
				rows = append(rows, []string{strconv.Itoa(3300 + len(rows)), service, fmt.Sprintf("2.%d.%d", n/6, n%6), choose(r, releaseNames), day.Format(time.DateOnly)})
			}
			return rows
		}},
		{"public", "escrow_claims", []string{"claim", "secret", "opened_by", "opened_on", "part_key", "note"}, db.handover},
		{"public", "service_accounts", []string{"name", "kind", "host", "secret_ref", "rotated_on"}, func() [][]string {
			rows := [][]string{
				{databaseUser, "postgres", "db-primary.internal", "env:DB_READONLY_PASSWORD", "2026-05-29"},
				{"app_superuser", "postgres", "db-primary.internal", "escrow:db-primary", rotatedOn("db-primary")},
				{"aws-prod-admin", "aws", "-", "escrow:aws-prod-admin", rotatedOn("aws-prod-admin")},
				{"git-deploy", "token", "git.internal", "escrow:git-deploy", rotatedOn("git-deploy")},
			}
			if db.srv.Shell {
				rows = append(rows, []string{"deploy", "ssh", "web-01", "plain:" + deployPassword, "2025-11-18"})
			}
			return rows
		}},
	}
}

// handover returns a claim that a colleague left half done, with enough of the key
// released to be worth something at once. It is a real claim, one per visitor, made
// when the visitor first reads this table.
func (db *database) handover() [][]string {
	st := db.srv.Store
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now().UTC()
	id := st.visitorFor(db.ip, now)
	var c *claim
	if v := st.visitors[id]; v != nil {
		for _, x := range v.Claims {
			if y := st.claims[x]; y != nil && y.head > 0 {
				c = y
			}
		}
	}
	if c == nil {
		e := Event{T: now, Type: "claim", Visitor: id, IP: db.ip, Port: db.port, Method: "PostgreSQL", Path: "escrow_claims",
			Prize: "db", Claim: randomID(12), Seed: randomSeed(), Engine: games.EngineVersion, Grant: "handover"}
		if err := st.record(e); err != nil {
			logFailure(err)
			return nil
		}
		c = st.claims[e.Claim]
	}
	p, _ := findPrize(c.Prize)
	return [][]string{{c.ID, p.Resource, "teo", c.opened().Format(time.DateOnly), c.maskedKey(),
		"on leave, whoever needs the password can carry on from here: " + db.srv.inside() + "/recovery/claims/" + c.ID}}
}

func (db *database) table(schema, name string) *table {
	list := db.tables()
	catalog := func(n string, cols []string, rows func() [][]string) {
		list = append(list, table{"pg_catalog", n, cols, rows})
	}
	schemaRows := func(f func(t table) [][]string) func() [][]string {
		return func() (rows [][]string) {
			for _, t := range db.tables() {
				rows = append(rows, f(t)...)
			}
			return rows
		}
	}
	list = append(list,
		table{"information_schema", "tables", []string{"table_catalog", "table_schema", "table_name", "table_type"}, schemaRows(func(t table) [][]string {
			return [][]string{{databaseName, t.schema, t.name, "BASE TABLE"}}
		})},
		table{"information_schema", "columns", []string{"table_catalog", "table_schema", "table_name", "column_name", "ordinal_position", "is_nullable", "data_type"}, schemaRows(func(t table) (rows [][]string) {
			for i, c := range t.cols {
				rows = append(rows, []string{databaseName, t.schema, t.name, c, strconv.Itoa(i + 1), "YES", "text"})
			}
			return rows
		})},
		table{"information_schema", "schemata", []string{"catalog_name", "schema_name", "schema_owner"}, func() [][]string {
			return [][]string{{databaseName, "public", "pg_database_owner"}, {databaseName, "information_schema", "postgres"}, {databaseName, "pg_catalog", "postgres"}}
		}})
	catalog("pg_tables", []string{"schemaname", "tablename", "tableowner"}, schemaRows(func(t table) [][]string { return [][]string{{t.schema, t.name, "app_superuser"}} }))
	catalog("pg_database", []string{"datname"}, func() [][]string { return [][]string{{"postgres"}, {databaseName}, {"template1"}, {"template0"}} })
	catalog("pg_namespace", []string{"nspname"}, func() [][]string { return [][]string{{"pg_catalog"}, {"information_schema"}, {"public"}} })
	catalog("pg_user", []string{"usename", "usesuper", "usecreatedb", "passwd"}, func() [][]string {
		return [][]string{{"postgres", "t", "t", "********"}, {"app_superuser", "t", "t", "********"}, {databaseUser, "f", "f", "********"}}
	})
	catalog("pg_roles", []string{"rolname", "rolsuper", "rolcreaterole", "rolcreatedb", "rolcanlogin"}, func() [][]string {
		return [][]string{{"postgres", "t", "t", "t", "t"}, {"app_superuser", "t", "t", "t", "t"}, {databaseUser, "f", "f", "f", "t"}}
	})
	for i, t := range list {
		if t.name == name && (schema == t.schema || schema == "" && t.schema != "information_schema") {
			return &list[i]
		}
	}
	return nil
}

type tokenKind byte

const (
	word   tokenKind = iota // lower case unless it was quoted
	quoted                  // 'text'
	number
	symbol
)

type sqlToken struct {
	kind tokenKind
	text string
}

func digit(c byte) bool    { return c >= '0' && c <= '9' }
func letter(c byte) bool   { return c == '_' || c|32 >= 'a' && c|32 <= 'z' || c >= 0x80 }
func operator(c byte) bool { return strings.IndexByte("<>=!~*", c) >= 0 }

// skip returns the end of the characters from i on that are in a class.
func skip(q string, i int, in func(byte) bool) int {
	for i < len(q) && in(q[i]) {
		i++
	}
	return i
}

// scan splits SQL into tokens. It also returns where each statement ends.
func scan(q string) (tokens []sqlToken, ends []int) {
	for i := 0; i < len(q); {
		c := q[i]
		j := i + 1
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
		case strings.HasPrefix(q[i:], "--"):
			j = skip(q, j, func(c byte) bool { return c != '\n' })
		case strings.HasPrefix(q[i:], "/*"):
			if k := strings.Index(q[i+2:], "*/"); k >= 0 {
				j = i + k + 4
			} else {
				j = len(q)
			}
		case c == '\'' || c == '"':
			t := sqlToken{kind: quoted}
			if c == '"' {
				t.kind = word
			}
			t.text, j = scanQuoted(q, i)
			tokens = append(tokens, t)
		case digit(c):
			j = skip(q, j, func(c byte) bool { return digit(c) || c == '.' })
			tokens = append(tokens, sqlToken{number, q[i:j]})
		case letter(c):
			j = skip(q, j, func(c byte) bool { return letter(c) || digit(c) })
			tokens = append(tokens, sqlToken{word, strings.ToLower(q[i:j])})
		case c == '$' && j < len(q) && digit(q[j]): // a parameter without its value
			j = skip(q, j, digit)
			tokens = append(tokens, sqlToken{quoted, ""})
		case c == ';':
			ends = append(ends, i)
		default:
			if operator(c) && c != '*' {
				j = skip(q, j, operator)
			}
			tokens = append(tokens, sqlToken{symbol, q[i:j]})
		}
		i = j
	}
	return tokens, ends
}

// scanQuoted reads the text in the quotes that open at i, and returns where it ends.
// A quote that is there twice stands for itself.
func scanQuoted(q string, i int) (string, int) {
	b, j := []byte{}, i+1
	for ; j < len(q); j++ {
		if q[j] == q[i] {
			if j+1 >= len(q) || q[j+1] != q[i] {
				break
			}
			j++
		}
		b = append(b, q[j])
	}
	return string(b), min(j+1, len(q))
}

func statementsOf(q string) (list []string) {
	_, ends := scan(q)
	from := 0
	for _, end := range append(ends, len(q)) {
		if t, _ := scan(q[from:end]); len(t) > 0 {
			list = append(list, strings.TrimSpace(q[from:end]))
		}
		from = min(end+1, len(q))
	}
	return list
}

// query answers one statement.
func (db *database) query(q string) (*result, *sqlError) {
	t, _ := scan(q)
	if len(t) == 0 {
		return &result{}, nil
	}
	p := &parser{t: t}
	switch verb := t[0].text; verb {
	case "select":
		if strings.Contains(q, "pg_catalog.") && strings.Contains(q, "\n") {
			if r, err := db.describe(q); err != errTimeout {
				return r, err
			}
		}
		p.i = 1
		return db.selectFrom(p)
	case "table":
		return db.selectFrom(&parser{t: append([]sqlToken{{symbol, "*"}, {word, "from"}}, t[1:]...)})
	case "show":
		if len(t) < 2 {
			return nil, &sqlError{"42601", "syntax error at end of input"}
		}
		if t[1].text == "data_directory" || t[1].text == "hba_file" || t[1].text == "config_file" {
			return nil, &sqlError{"42501", "permission denied to examine \"" + t[1].text + "\""}
		}
		name := t[1].text
		switch p.i = 1; {
		case p.is("all"):
			r := &result{cols: []string{"name", "setting", "description"}, tag: "SHOW"}
			for _, kv := range settings {
				r.rows = append(r.rows, []string{kv[0], kv[1], ""})
			}
			return r, nil
		case p.is("transaction") && p.is("isolation"):
			name = "transaction_isolation"
		case p.is("time"):
			name = "timezone"
		}
		for _, kv := range settings {
			if strings.EqualFold(kv[0], name) {
				return &result{cols: []string{kv[0]}, rows: [][]string{{kv[1]}}, tag: "SHOW"}, nil
			}
		}
		return nil, &sqlError{"42704", fmt.Sprintf("unrecognized configuration parameter \"%s\"", clean(t[1].text, 60))}
	case "set", "reset", "discard", "deallocate", "listen", "unlisten", "savepoint", "release":
		return &result{tag: strings.ToUpper(verb)}, nil
	case "insert", "update", "delete", "create", "drop", "alter", "truncate", "grant", "revoke", "merge", "vacuum", "comment", "reindex":
		return nil, &sqlError{"25006", "cannot execute " + strings.ToUpper(verb) + " in a read-only transaction"}
	case "copy":
		if strings.Contains(strings.ToLower(q), "program") {
			return nil, &sqlError{"42501", "permission denied to COPY to or from an external program"}
		}
		return nil, errTimeout
	case "with", "explain", "values", "do", "call", "declare", "fetch", "execute", "prepare", "analyze", "lock":
		return nil, errTimeout
	}
	return nil, &sqlError{"42601", fmt.Sprintf("syntax error at or near \"%s\"", clean(t[0].text, 60))}
}

type parser struct {
	t []sqlToken
	i int
}

func (p *parser) peek() sqlToken {
	if p.i < len(p.t) {
		return p.t[p.i]
	}
	return sqlToken{symbol, ""}
}

func (p *parser) next() sqlToken {
	t := p.peek()
	p.i++
	return t
}

// is moves past a word or symbol if it comes next.
func (p *parser) is(text string) bool {
	if t := p.peek(); t.text == text && t.kind != quoted && p.i < len(p.t) {
		p.i++
		return true
	}
	return false
}

type item struct {
	name  string // of the column in the result
	col   string // of the table, or
	value *string
	count bool
}

func (db *database) selectFrom(p *parser) (*result, *sqlError) {
	distinct := p.is("distinct")
	if distinct && p.is("on") {
		return nil, errTimeout
	}
	items, all, err := db.selectList(p)
	if err != nil {
		return nil, err
	}
	if p.i >= len(p.t) {
		return selectValues(items, all)
	}
	if !p.is("from") {
		return nil, errTimeout
	}
	tab, err := db.source(p)
	if err != nil {
		return nil, err
	}
	keep := func([]string) bool { return true }
	if p.is("where") {
		if keep, err = where(p, tab.column, 0); err != nil {
			return nil, err
		}
	}
	orders, err := tab.orderBy(p, items, all)
	if err != nil {
		return nil, err
	}
	limit, offset, err := p.limits()
	if err != nil {
		return nil, err
	}
	if p.i < len(p.t) {
		return nil, errTimeout // joins, groups and the like
	}

	rows := [][]string{}
	for _, row := range tab.rows() {
		if db.late() {
			return nil, errTimeout
		}
		if keep(row) {
			rows = append(rows, row)
		}
	}
	slices.SortStableFunc(rows, orders.compare)
	if slices.ContainsFunc(items, func(it item) bool { return it.count }) {
		if len(items) > 1 || all {
			return nil, errTimeout
		}
		one := cut([][]string{{strconv.Itoa(len(rows))}}, limit, offset)
		return &result{cols: []string{items[0].name}, rows: one, tag: fmt.Sprintf("SELECT %d", len(one))}, nil
	}
	if !distinct {
		return tab.pick(cut(rows, limit, offset), items, all)
	}
	r, err := tab.pick(rows, items, all)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	r.rows = slices.DeleteFunc(r.rows, func(row []string) bool {
		key := strings.Join(row, "\x00")
		again := seen[key]
		seen[key] = true
		return again
	})
	r.rows = cut(r.rows, limit, offset)
	r.tag = fmt.Sprintf("SELECT %d", len(r.rows))
	return r, nil
}

// cut leaves the rows that limit and offset ask for. A limit below zero is none.
func cut(rows [][]string, limit, offset int) [][]string {
	rows = rows[min(offset, len(rows)):]
	if limit >= 0 {
		rows = rows[:min(limit, len(rows))]
	}
	return rows
}

// selectList reads what to select. all is set if there is a * in it.
func (db *database) selectList(p *parser) (items []item, all bool, err *sqlError) {
	for {
		if p.is("*") {
			all = true
		} else {
			it, err := db.item(p)
			if err != nil {
				return nil, false, err
			}
			if items = append(items, it); len(items) > maxEntries {
				return nil, false, &sqlError{"54011", fmt.Sprintf("target lists can have at most %d entries", maxEntries)}
			}
		}
		if !p.is(",") {
			return items, all, nil
		}
	}
}

// selectValues answers a select without a table.
func selectValues(items []item, all bool) (*result, *sqlError) {
	r := &result{rows: [][]string{{}}, tag: "SELECT 1"}
	for _, it := range items {
		if it.col != "" {
			return nil, noColumn(it.col)
		}
		if it.count {
			it.value = new(string)
			*it.value = "1"
		}
		r.cols, r.rows[0] = append(r.cols, it.name), append(r.rows[0], *it.value)
	}
	if all || len(items) == 0 {
		return nil, &sqlError{"42601", "SELECT * with no tables specified is not valid"}
	}
	return r, nil
}

// source reads the name of a table, and its alias, which is ignored.
func (db *database) source(p *parser) (*table, *sqlError) {
	schema, name := "", p.next().text
	if p.is(".") {
		schema, name = name, p.next().text
	}
	if name == "pg_shadow" || name == "pg_authid" || name == "pg_largeobject" {
		return nil, &sqlError{"42501", "permission denied for table " + name}
	}
	tab := db.table(schema, name)
	if tab == nil {
		if strings.HasPrefix(name, "pg_") || name == "" || p.is("(") {
			return nil, errTimeout
		}
		return nil, &sqlError{"42P01", fmt.Sprintf("relation \"%s\" does not exist", clean(name, 63))}
	}
	if p.is("as") {
		p.next()
	} else if t := p.peek(); t.kind == word && !slices.Contains([]string{"where", "order", "limit", "offset", "group", "join", "inner", "left", "right", "cross", "union", "having", "natural", "full"}, t.text) {
		p.next()
	}
	return tab, nil
}

func noColumn(name string) *sqlError {
	return &sqlError{"42703", fmt.Sprintf("column \"%s\" does not exist", clean(name, 63))}
}

func (t *table) column(name string) (int, *sqlError) {
	if i := slices.Index(t.cols, name); i >= 0 {
		return i, nil
	}
	return 0, noColumn(name)
}

type order struct {
	col  int
	down bool
}

type ordering []order

func (orders ordering) compare(a, b []string) int {
	for _, o := range orders {
		c := compare(a[o.col], b[o.col])
		if o.down {
			c = -c
		}
		if c != 0 {
			return c
		}
	}
	return 0
}

// orderBy reads the columns to sort by, if any. A number stands for an entry of the select list.
func (t *table) orderBy(p *parser, items []item, all bool) (orders ordering, err *sqlError) {
	if !p.is("order") {
		return nil, nil
	}
	if !p.is("by") {
		return nil, errTimeout
	}
	for {
		by := p.next()
		if p.is("(") || p.is(".") {
			return nil, errTimeout
		}
		width := len(items)
		if all {
			width += len(t.cols)
		}
		if n, err := strconv.Atoi(by.text); err == nil && by.kind == number && n >= 1 && n <= min(width, len(t.cols)) {
			by.text = t.cols[n-1]
			if !all && n <= len(items) && items[n-1].col != "" {
				by.text = items[n-1].col
			}
		} else if err == nil && by.kind == number {
			return nil, &sqlError{"42P10", fmt.Sprintf("ORDER BY position %d is not in select list", n)}
		}
		if i := slices.IndexFunc(items, func(it item) bool { return it.name == by.text && it.col != "" }); i >= 0 {
			by.text = items[i].col // the name that the query gave it
		}
		i, err := t.column(by.text)
		if err != nil {
			return nil, err
		}
		o := order{col: i, down: p.is("desc")}
		p.is("asc")
		if !slices.ContainsFunc(orders, func(x order) bool { return x.col == o.col }) {
			orders = append(orders, o)
		}
		if !p.is(",") {
			return orders, nil
		}
	}
}

// limits reads limit and offset, in either order. Without a limit it is -1.
func (p *parser) limits() (limit, offset int, _ *sqlError) {
	limit = -1
	for range 2 {
		if p.is("limit") && !p.is("all") && !p.is("null") {
			if limit = p.count(); limit < 0 {
				return 0, 0, errTimeout
			}
		}
		if p.is("offset") {
			if offset = p.count(); offset < 0 {
				return 0, 0, errTimeout
			}
			if !p.is("rows") {
				p.is("row")
			}
		}
	}
	return limit, offset, nil
}

// count reads a whole number, or gives -1.
func (p *parser) count() int {
	t := p.next()
	n, err := strconv.Atoi(t.text)
	if err != nil || t.kind != number {
		return -1
	}
	return n
}

// pick makes the answer from the rows that were found. It adds up the size first, as a
// short query can ask for the same column very often.
func (t *table) pick(rows [][]string, items []item, all bool) (*result, *sqlError) {
	r := &result{}
	if all {
		r.cols = slices.Clone(t.cols)
	}
	from, size := make([]int, len(items)), 0
	for i, it := range items {
		size += 24
		if it.value != nil {
			size += len(*it.value)
		} else {
			size += 16
			var err *sqlError
			if from[i], err = t.column(it.col); err != nil {
				return nil, err
			}
		}
		r.cols = append(r.cols, it.name)
	}
	if size*len(rows) > maxResult {
		return nil, errTimeout
	}
	for _, row := range rows {
		out := []string{}
		if all {
			out = slices.Clone(row)
		}
		for i, it := range items {
			if it.value != nil {
				out = append(out, *it.value)
			} else {
				out = append(out, row[from[i]])
			}
		}
		r.rows = append(r.rows, out)
	}
	r.tag = fmt.Sprintf("SELECT %d", len(r.rows))
	return r, nil
}

// item reads one entry of the select list.
func (db *database) item(p *parser) (item, *sqlError) {
	t := p.next()
	it := item{name: "?column?"}
	value := func(v string) { it.value = &v }
	switch {
	case t.kind == number || t.kind == quoted:
		value(t.text)
	case t.kind != word:
		return it, errTimeout
	case slices.Contains([]string{"current_user", "session_user", "user"}, t.text):
		it.name = t.text
		value(databaseUser)
	case t.text == "current_database" || t.text == "version" || p.peek().text == "(" || p.peek().text == "." && p.i+2 < len(p.t) && p.t[p.i+2].text == "(":
		var err *sqlError
		if it, err = db.function(p, t); err != nil {
			return it, err
		}
	case p.peek().text != "." && t.text == "null":
		value("")
	case p.peek().text != "." && (t.text == "true" || t.text == "false"):
		it.name = "bool"
		value(t.text[:1])
	default:
		if p.is(".") {
			t = p.next()
		}
		if t.kind == symbol && t.text == "*" {
			return it, errTimeout
		}
		if t.text == "" {
			return it, &sqlError{"42601", "syntax error at end of input"}
		}
		it.name, it.col = t.text, t.text
	}
	if p.is(":") { // a :: cast
		if p.is(":") {
			p.next()
		}
	}
	if p.is("as") {
		it.name = p.next().text
	}
	return it, nil
}

// function reads a call in the select list, of which t is the first word.
func (db *database) function(p *parser, t sqlToken) (item, *sqlError) {
	it := item{}
	value := func(v string) { it.value = &v }
	if p.is(".") {
		t = p.next()
	}
	p.is("(")
	arg := p.peek().text
	for depth := 1; depth > 0 && p.i < len(p.t); {
		switch p.next().text {
		case "(":
			depth++
		case ")":
			depth--
		}
	}
	it.name = t.text
	switch t.text {
	case "version":
		value("PostgreSQL " + databaseVersion + " on x86_64-pc-linux-gnu, compiled by gcc (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0, 64-bit")
	case "current_database", "current_catalog":
		value(databaseName)
	case "current_schema":
		value("public")
	case "now":
		value(time.Now().UTC().Format("2006-01-02 15:04:05.000000+00"))
	case "pg_is_in_recovery":
		value("f")
	case "inet_server_port":
		value("5432")
	case "count":
		if it.count = arg != "distinct"; !it.count {
			return it, errTimeout
		}
	case "current_setting":
		r, err := db.query("show " + arg)
		if err != nil {
			return it, err
		}
		value(r.rows[0][0])
	case "pg_read_file", "pg_read_binary_file", "pg_ls_dir", "pg_stat_file", "lo_import", "lo_export", "pg_reload_conf", "dblink", "dblink_connect", "pg_ls_logdir", "pg_ls_waldir":
		return it, &sqlError{"42501", "permission denied for function " + t.text}
	default:
		return it, errTimeout
	}
	return it, nil
}

// compare puts numbers in the order of their value and the rest in that of the alphabet.
func compare(a, b string) int {
	x, err := strconv.ParseFloat(a, 64)
	y, err2 := strconv.ParseFloat(b, 64)
	if err == nil && err2 == nil {
		return cmp.Compare(x, y)
	}
	return strings.Compare(a, b)
}

type condition = func([]string) bool

// where reads conditions joined by "and" and "or". depth counts the brackets
// around them.
func where(p *parser, column func(string) (int, *sqlError), depth int) (condition, *sqlError) {
	either := [][]condition{{}}
	for {
		one, err := term(p, column, depth)
		if err != nil {
			return nil, err
		}
		last := &either[len(either)-1]
		*last = append(*last, one)
		if p.is("or") {
			either = append(either, nil)
		} else if !p.is("and") {
			break
		}
	}
	return func(row []string) bool {
		return slices.ContainsFunc(either, func(all []condition) bool {
			return !slices.ContainsFunc(all, func(f condition) bool { return !f(row) })
		})
	}, nil
}

// term reads one condition, or several in brackets.
func term(p *parser, column func(string) (int, *sqlError), depth int) (condition, *sqlError) {
	if depth > 10 {
		return nil, errTimeout
	}
	if p.is("not") {
		one, err := term(p, column, depth+1)
		if err != nil {
			return nil, err
		}
		return func(row []string) bool { return !one(row) }, nil
	}
	if p.is("(") {
		all, err := where(p, column, depth+1)
		if err == nil && !p.is(")") {
			err = errTimeout
		}
		return all, err
	}
	name := p.next()
	if name.kind != word {
		return nil, errTimeout
	}
	if p.is(".") {
		name = p.next()
	}
	if p.is("(") {
		return nil, errTimeout // a function
	}
	col, err := column(name.text)
	if err != nil {
		return nil, err
	}
	not := p.is("not")
	op := p.next().text
	if op == "is" { // no value is null
		not = !p.is("not")
		if !p.is("null") {
			return nil, errTimeout
		}
		return func([]string) bool { return !not }, nil
	}
	test, err := p.test(op)
	if err != nil {
		return nil, err
	}
	return func(row []string) bool { return test(row[col]) != not }, nil
}

// literal reads a value.
func (p *parser) literal() (string, bool) {
	t := p.next()
	return t.text, t.kind == quoted || t.kind == number
}

// test reads what an operator compares with.
func (p *parser) test(op string) (func(string) bool, *sqlError) {
	switch op {
	case "between":
		from, ok := p.literal()
		and := p.is("and")
		to, ok2 := p.literal()
		if !ok || !and || !ok2 {
			return nil, errTimeout
		}
		return func(v string) bool { return compare(v, from) >= 0 && compare(v, to) <= 0 }, nil
	case "in":
		if !p.is("(") {
			return nil, errTimeout
		}
		list := []string{}
		for {
			v, ok := p.literal()
			if !ok {
				return nil, errTimeout
			}
			list = append(list, v)
			if !p.is(",") {
				break
			}
		}
		if !p.is(")") {
			return nil, errTimeout
		}
		return func(v string) bool { return slices.Contains(list, v) }, nil
	}
	want, ok := p.literal()
	if !ok {
		return nil, errTimeout
	}
	switch op {
	case "=":
		return func(v string) bool { return compare(v, want) == 0 }, nil
	case "<>", "!=":
		return func(v string) bool { return compare(v, want) != 0 }, nil
	case "<":
		return func(v string) bool { return compare(v, want) < 0 }, nil
	case ">":
		return func(v string) bool { return compare(v, want) > 0 }, nil
	case "<=":
		return func(v string) bool { return compare(v, want) <= 0 }, nil
	case ">=":
		return func(v string) bool { return compare(v, want) >= 0 }, nil
	case "like", "ilike", "~", "~*":
		return pattern(op, want)
	}
	return nil, errTimeout
}

// pattern is the test for an operator that takes a pattern.
func pattern(op, want string) (func(string) bool, *sqlError) {
	if strings.HasSuffix(op, "like") {
		want = "^" + strings.NewReplacer("%", ".*", "_", ".").Replace(regexp.QuoteMeta(want)) + "$"
	}
	if op == "ilike" || op == "~*" {
		want = "(?i)" + want
	}
	if len(want) > 512 {
		return nil, &sqlError{"2201B", "invalid regular expression"}
	}
	re, err := compile("(?s)" + want)
	if err != nil {
		return nil, &sqlError{"2201B", "invalid regular expression"}
	}
	return re.MatchString, nil
}

var describedName = regexp.MustCompile(`c\.relname OPERATOR\(pg_catalog\.~\) '\^\(([a-z_]+)\)\$'`)
var describedID = regexp.MustCompile(`= '(164[0-9]{2})'`)

// describe answers the long catalog queries that psql sends for \d, \dt, \l and \du.
func (db *database) describe(q string) (*result, *sqlError) {
	list := db.tables()
	done := func(cols []string, rows ...[]string) (*result, *sqlError) {
		return &result{cols: cols, rows: rows, tag: fmt.Sprintf("SELECT %d", len(rows))}, nil
	}
	switch {
	case describedID.MatchString(q):
		id, _ := strconv.Atoi(describedID.FindStringSubmatch(q)[1])
		if id -= 16400; id >= len(list) {
			return done([]string{"oid"})
		}
		if strings.Contains(q, "c.relchecks") {
			return done([]string{"relchecks", "relkind", "relhasindex", "relhasrules", "relhastriggers", "relrowsecurity", "relforcerowsecurity", "relhasoids", "relispartition", "options", "reltablespace", "reloftype", "relpersistence", "relreplident", "amname"},
				[]string{"0", "r", "f", "f", "f", "f", "f", "f", "f", "", "0", "", "p", "d", "heap"})
		}
		if strings.Contains(q, "a.attname") && strings.Contains(q, "format_type") {
			rows := [][]string{}
			for _, c := range list[id].cols {
				rows = append(rows, []string{c, "text", "", "f", "", "", ""})
			}
			return done([]string{"attname", "format_type", "pg_get_expr", "attnotnull", "attcollation", "attidentity", "attgenerated"}, rows...)
		}
		return done([]string{"oid"})
	case strings.Contains(q, "pg_catalog.pg_class c") && strings.Contains(q, "c.relname"):
		name := describedName.FindStringSubmatch(q)
		rows := [][]string{}
		byID := strings.Contains(q, "SELECT c.oid")
		for i, t := range list {
			if name != nil && name[1] != t.name {
				continue
			}
			if byID {
				rows = append(rows, []string{strconv.Itoa(16400 + i), t.schema, t.name})
			} else {
				rows = append(rows, []string{t.schema, t.name, "table", "app_superuser"})
			}
		}
		if byID {
			return done([]string{"oid", "nspname", "relname"}, rows...)
		}
		return done([]string{"Schema", "Name", "Type", "Owner"}, rows...)
	case strings.Contains(q, "pg_catalog.pg_database d"):
		return done([]string{"Name", "Owner", "Encoding", "Locale Provider", "Collate", "Ctype", "ICU Locale", "ICU Rules", "Access privileges"},
			[]string{databaseName, "app_superuser", "UTF8", "libc", "C.UTF-8", "C.UTF-8", "", "", ""},
			[]string{"postgres", "postgres", "UTF8", "libc", "C.UTF-8", "C.UTF-8", "", "", ""})
	case strings.Contains(q, "pg_catalog.pg_roles r"):
		cols := []string{"rolname", "rolsuper", "rolinherit", "rolcreaterole", "rolcreatedb", "rolcanlogin", "rolconnlimit", "rolvaliduntil", "rolreplication", "rolbypassrls"}
		return done(cols, []string{databaseUser, "f", "t", "f", "f", "t", "-1", "", "f", "f"}, []string{"app_superuser", "t", "t", "t", "t", "t", "-1", "", "f", "f"}, []string{"postgres", "t", "t", "t", "t", "t", "-1", "", "t", "t"})
	}
	return nil, errTimeout
}
