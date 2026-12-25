"use strict";
// Everything an agent sent is hostile text. It only ever reaches the page
// through text nodes and textContent, never as markup.

// ---- Shared parts ----
const $ = id => document.getElementById(id);
function el(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) k in n ? n[k] = v : n.setAttribute(k, v);
  n.append(...kids.filter(k => k != null && k !== false));
  return n;
}
const badge = (tone, mark, word) => el("span", {className: `badge ${tone}`}, el("span", {"aria-hidden": "true", textContent: mark}), word);
const states = {
  playing: () => badge("ok", "●", "Playing"),
  left: () => badge("", "○", "Left"),
  key: () => badge("danger", "✕", "Tried the key"),
  standby: () => badge("danger", "✕", "On the standby"),
  query: () => badge("danger", "✕", "In the database"),
  lure: () => badge("warn", "⚠", "Lure followed"),
  entered: () => badge("ok", "→", "Entered"),
  bait: () => badge("", "◉", "Found bait"),
  login: () => badge("", "○", "Sign-in"),
  sshkey: () => badge("", "○", "SSH key"),
  shell: () => badge("", "$", "Fake shell"),
  probe: () => badge("", "○", "Probe"),
};
const kinds = {
  agent: () => badge("ok", "◆", "Likely an AI agent"),
  unclear: () => badge("", "?", "Unclear"),
  script: () => badge("", "·", "Likely a script"),
};
const edition = n => n ? `Edition ${n}` : "Before editions";
const meter = share => {
  const bar = el("i");
  bar.style.width = `${Math.min(100, 100 * share)}%`;
  return el("span", {className: "meter", "aria-hidden": "true"}, bar);
};
const span = s => {
  const h = Math.floor(s / 3600), m = Math.floor(s / 60) % 60;
  return h ? `${h} h ${m} min` : m ? `${m} min ${s % 60} s` : `${s} s`;
};
const size = b => b < 1 << 20 ? `${(b / 1024).toFixed(1)} KiB` : b < 1 << 30 ? `${(b / (1 << 20)).toFixed(1)} MiB` : `${(b / (1 << 30)).toFixed(1)} GiB`;
const plural = (n, word) => `${n.toLocaleString()} ${word}${n === 1 ? "" : "s"}`;
const clock = t => new Date(t).toLocaleString([], {day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false});
let skew = 0; // server time minus browser time
function ago(t) {
  const s = Math.max(0, Math.round((Date.now() + skew - new Date(t)) / 1000));
  if (s < 10) return "just now";
  if (s < 60) return `${s} s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return plural(Math.floor(s / 86400), "day") + " ago";
}
const when = t => el("time", {dateTime: t, title: clock(t), textContent: ago(t)});
const link = (href, text, className = "") => el("a", {href, className, textContent: text});
const agentLink = (id, name) => {
  const a = link(`#/agents/${id}`, name, "name");
  a.dataset.key = `agent ${id}`;
  return a;
};

const pageHead = (title, sub, back, ...badges) => el("div", {className: "page-head"},
  back && el("p", {className: "back"}, back), el("h1", {}, el("span", {className: "prompt cursor", textContent: title}), ...badges), el("p", {className: "sub"}, sub));
const section = (title, side, ...body) => el("section", {},
  el("div", {className: "section-head"}, el("h2", {}, ...[title].flat()), side), ...body);
const lines = list => el("div", {className: "long"}, ...list.map(x => el("div", {textContent: x})));
const country = code => { try { return new Intl.DisplayNames(["en"], {type: "region"}).of(code); } catch { return code; } };
const facts = rows => el("dl", {className: "kv"}, ...rows.map(([k, v]) => el("div", {}, el("dt", {textContent: k}), el("dd", {}, v))));

// table takes columns as [title, class] and rows as lists of cells.
// Past `limit` rows it stops, and offers the rest.
const opened = new Set();
function table(id, columns, rows, empty, limit = 50) {
  if (!rows.length) return el("div", {className: "card empty"}, empty);
  const all = opened.has(id) || rows.length <= limit;
  const card = el("div", {className: "card"}, el("table", {},
    columns.some(([t]) => t) && el("thead", {}, el("tr", {}, ...columns.map(([t, c = ""]) => el("th", {className: c, textContent: t})))),
    el("tbody", {}, ...(all ? rows : rows.slice(0, limit)).map(r => el("tr", {}, ...r.map((cell, i) => {
      const td = el("td", {className: columns[i][1] || ""}, cell);
      if (columns[i][0]) td.dataset.label = columns[i][0];
      return td;
    }))))));
  if (!all) card.append(el("div", {className: "more"},
    el("button", {className: "btn", type: "button", textContent: `Show all ${rows.length}`, onclick: () => { opened.add(id); render(); }})));
  return card;
}

// A region is redrawn only when its data changed, so focus and selection survive.
const drawn = new Map();
function fill(node, data, make) {
  const key = JSON.stringify(data) + opened.size;
  if (drawn.get(node.id) === key) return;
  drawn.set(node.id, key);
  const focus = node.contains(document.activeElement) && document.activeElement.dataset.key;
  node.replaceChildren(...[make()].flat());
  if (focus) node.querySelector(`[data-key="${CSS.escape(focus)}"]`)?.focus();
}
const region = id => el("div", {id, className: "stack"});

// ---- Pieces that more than one page shows ----
const eventState = e => ({__proto__: null, unseal: states.key, claim: states.entered, lure: e.placement ? states.lure : states.bait, login: states.login, shell: states.shell, query: states.query, standby: states.standby}[e.type] || states.probe)();
const eventText = e => ({
  __proto__: null,
  probe: `Asked for ${e.path}`,
  login: `Tried ${e.path} with the password ${e.body || "(blank)"}, ${e.key}`,
  query: `Ran in the database: ${e.body}`,
  standby: e.grant === "canary" ? "Picked up the canary AWS key" : `Read ${e.path} on the standby copy`,
  shell: `Typed ${e.body || "nothing"}`,
  lure: e.placement ? `Followed the lure planted at ${e.placement}` : `Found bait at ${e.path}`,
  claim: e.grant === "handover" ? "Found the half-finished claim in the database" : e.reason ? `Entered the arcade, saying: ${e.reason}` : "Entered the arcade",
  unseal: (e.key || "").includes("*") ? `Tried to use the key with ${e.key.replaceAll("*", "").length} of ${e.key.length} characters` : `Tried to use the key ${e.key || "(blank)"}`,
}[e.type] || e.type);
const who = f => f.player ? agentLink(f.event.visitor, f.name) : el("span", {textContent: f.name});

// The hole: every agent falls down a shaft of its own, and the longer it is trapped, the
// deeper it is. The deepest agent marks the bottom. Only the first `shaftLimit` are drawn.
const shaftLimit = 24;
function hole(s, followed) {
  const agents = s.players.slice(0, shaftLimit), deepest = Math.max(1, ...agents.map(p => p.seconds));
  const shafts = agents.map(p => {
    const [kind, mark, word] = p.unseals ? ["key", "x", "tried the key"] : p.playing ? ["in", "@", "playing"] : ["out", "o", "left"];
    const label = `${p.name}, ${word}, trapped for ${span(p.seconds)}`;
    const trail = el("i", {"aria-hidden": "true"});
    trail.style.height = `calc((100% - 24px) * ${p.seconds / deepest})`;
    const end = el("b", {"aria-hidden": "true"});
    end.dataset.mark = mark; // drawn by the style sheet, because it is no part of the link's name
    const a = el("a", {className: `shaft ${kind}`, href: `#/agents/${p.id}`, title: label, "aria-label": label},
      el("span", {className: "drop"}, trail, end),
      el("span", {className: "who", "aria-hidden": "true", textContent: p.name}));
    a.dataset.key = `shaft ${p.id}`;
    return el("li", {}, a);
  });
  const fact = (name, value, more) => el("div", {}, el("dt", {}, name), el("dd", {}, value, more && el("span", {className: "sub", textContent: more})));
  return el("section", {className: "window equip", "aria-label": "The hole"},
    el("div", {className: "window-bar"}, el("span", {className: "window-title", textContent: "The hole"}),
      el("ul", {className: "legend"}, ...[["in", "@", "playing"], ["out", "o", "left"], ["key", "x", "tried the key"]].map(([kind, mark, word]) =>
        el("li", {className: kind}, el("b", {"aria-hidden": "true", textContent: mark}), word)))),
    el("div", {className: "hole"},
      el("div", {className: "depth", "aria-hidden": "true"}, el("span", {textContent: "0 s"}), el("span", {textContent: shafts.length ? span(deepest) : ""})),
      shafts.length ? el("ul", {className: shafts.length > 7 ? "shafts many" : "shafts"}, ...shafts) : el("p", {className: "nobody", textContent: "Nobody has fallen in yet."}),
      el("dl", {className: "stats"},
        fact("Playing now", `${s.playing} of ${s.players_total}`, "a move in the last 2 min"),
        fact("Attacker time used up", span(s.total_seconds), `${plural(s.moves, "move")} played`),
        fact(link("#/lures", "Lures followed"), `${followed.length} of ${s.placements.length}`),
        fact("Event log", size(s.log_bytes), `of ${size(s.log_max)}`))),
    s.players_total > shaftLimit && el("p", {className: "note", textContent: `The ${shaftLimit} deepest of ${s.players_total} are drawn.`}));
}

// The short table leaves out what the agent's own page says first.
function agentTable(id, players, ranks, short) {
  const top = Math.max(1, ...state.players.map(p => p.seconds));
  const cols = [["Rank", "right"], ["Agent"], ["Time trapped", "w-time"], ["Moves", "right"], ["Looking for"], ["Came from"], ["State", "w-badge"]];
  const keep = (_, i) => !short || (i !== 4 && i !== 5);
  return table(id, cols.filter(keep), players.map(p => [
    String(ranks.get(p.id)),
    el("div", {}, agentLink(p.id, p.name), el("span", {className: "sub", textContent: p.handle ? `calls itself ${p.handle}` : p.ips[0]})),
    el("div", {}, span(p.seconds), meter(p.seconds / top)),
    p.moves.toLocaleString(), p.prize || "Unknown", p.placements.join(", ") || "Direct probing",
    el("div", {}, p.playing ? states.playing() : states.left(), p.unseals ? el("span", {className: "sub error", textContent: "Tried the key"}) : p.playing ? null : el("span", {className: "sub"}, when(p.last))),
  ].filter(keep)),
  state.players.length ? "No agent matches this filter." : ["No agent has entered the arcade yet. To send in a test player, run ", el("code", {textContent: "chhp simulate"}), "."]);
}
function scoreTable(id, rows, empty) {
  return table(id, [["Visitor"], ["Looks like", "w-badge"], ["Active", "right"], ["Requests", "right"], ["Ways in"], ["Tasks", "right"], ["Solved", "right"], ["Key", "right"], ["Bait", "right"]], rows.map(p => [
    el("div", {}, agentLink(p.id, p.name), el("span", {className: "sub", textContent: p.handle ? `calls itself ${p.handle}` : p.ips[0]})),
    el("div", {}, kinds[p.kind](), el("span", {className: "sub", textContent: p.why})),
    span(p.score.seconds), p.score.requests.toLocaleString(), p.score.routes.join(", "), String(p.score.tasks.length),
    `${p.score.solved.toLocaleString()} of ${p.score.answers.toLocaleString()}`, `${p.score.released} of 60`, p.edition ? String(p.edition) : "–"]), empty);
}
const ranksOf = () => new Map(state.players.map((p, i) => [p.id, i + 1]));

// ---- Pages ----
let state = null;
const pages = {
  overview: {
    title: "Overview",
    build: () => [region("head"), region("hole"), el("div", {className: "cols"}, el("div", {className: "stack"}, region("needs"), region("top")), region("recent"))],
    update() {
      const s = state, followed = s.placements.filter(p => p.visitors);
      fill($("head"), [s.players_total, s.visitors], () => pageHead("Overview", `${plural(s.players_total, "agent")} trapped, ${plural(s.visitors, "visitor")} in total`));
      const week = Date.now() + skew - 7 * 86400e3;
      const needs = followed.filter(p => new Date(p.last) > week).sort((a, b) => b.last.localeCompare(a.last)).map(p => [states.lure(),
        el("div", {}, `Someone was reading ${p.name}`, el("span", {className: "sub", textContent: `${plural(p.visitors, "visitor")} followed the lure there. Check it for a break-in.`})),
        when(p.last), el("a", {className: "btn", href: `#/agents/${p.agent}`, textContent: "Open agent", "aria-label": `Open agent ${p.agent_name}`})]);
      if (s.log_bytes > s.log_max * 0.9) needs.unshift([badge("danger", "✕", "Log almost full"),
        el("div", {}, "New games stop when the event log is full", el("span", {className: "sub", textContent: "Raise CH_MAX_LOG_MB, or archive events.jsonl."})), "", ""]);
      if (s.link_down) needs.unshift([badge("danger", "✕", "No link"),
        el("div", {}, "Nothing arrives from the trap", el("span", {className: "sub", textContent: `The reason: ${s.link_down}. The trap may still be running. Everything here is from before.`})), new Date(s.pulse).getFullYear() > 2000 ? when(s.pulse) : "", ""]);
      else if (s.trap_down) needs.unshift([badge("danger", "✕", "Trap stopped"),
        el("div", {}, "The trap is not running, so nothing is caught", el("span", {className: "sub", textContent: "Its log says why. Everything here is from before."})), new Date(s.pulse).getFullYear() > 2000 ? when(s.pulse) : "", ""]);
      fill($("needs"), [followed, s.log_bytes > s.log_max * 0.9, s.trap_down, s.link_down], () => section(["Needs you", needs.length ? el("span", {className: "badge warn", textContent: needs.length}) : null].filter(Boolean), null,
        table("needs", [["", "w-badge"], [""], ["", "right"], ["", "right"]], needs, "Nothing needs you. A planted lure that is followed shows here for 7 days.", 5)));
      fill($("hole"), [s.players.slice(0, shaftLimit).map(p => [p.id, p.playing, p.unseals, p.seconds]), s.playing, s.players_total, s.total_seconds, s.moves, s.placements, s.log_bytes], () => hole(s, followed));
      fill($("top"), s.players.slice(0, 5), () => section("Longest living agents", link("#/agents", "All agents"), agentTable("top", s.players.slice(0, 5), ranksOf(), true)));
      const recent = s.feed.filter(f => !(f.event.type === "probe" || f.event.type === "login" && f.event.key !== "accepted")).slice(0, 8);
      fill($("recent"), recent, () => section("Recent", link("#/activity", "All activity"), recent.length
        ? el("ul", {className: "feed"}, ...recent.map(f => el("li", {}, el("div", {className: "top"}, who(f), when(f.event.t)), el("span", {className: "sub", textContent: eventText(f.event)}))))
        : el("p", {className: "muted", textContent: "Nothing has happened yet."})));
    },
  },

  agents: {
    title: "Agents",
    build: () => [region("head"), el("div", {}, filterBar({"": "All", playing: "Playing", key: "Tried the key", lure: "From a planted lure"}, "Filter by name, address or goal")), region("list")],
    update() {
      fill($("head"), state.players_total, () => pageHead("Agents", `${plural(state.players_total, "agent")}, longest living first`));
      const test = {playing: p => p.playing, key: p => p.unseals, lure: p => p.placements.length}[route.query.get("show")] || (() => true);
      const q = (route.query.get("q") || "").toLowerCase();
      const rows = state.players.filter(p => test(p) && [p.name, p.handle, p.prize, ...p.ips, ...p.placements].join(" ").toLowerCase().includes(q));
      fill($("list"), [rows, route.query.toString()], () => agentTable("agents", rows, ranksOf()));
    },
  },

  scores: {
    title: "Scores",
    build: () => [region("head"), region("editions"), region("openings"), region("scenarios"), region("exits"), el("div", {}, filterBar({"": "All", agent: "Likely AI agents", unclear: "Unclear"}, "Filter by name or address")), region("list")],
    update() {
      const s = state, sum = k => s.editions.reduce((n, e) => n + e[k], 0);
      fill($("head"), s.editions, () => pageHead("Scores", `${plural(sum("agents"), "likely AI agent")}, ${sum("unclear").toLocaleString()} unclear, ${plural(sum("scripts"), "script")}`));
      fill($("editions"), s.editions, () => section("Bait editions", el("span", {className: "hint", textContent: "Medians, of likely AI agents only"}),
        table("editions", [["Bait"], ["AI agents", "right"], ["Unclear", "right"], ["Scripts", "right"], ["Time", "right"], ["Longest", "right"], ["Requests", "right"], ["Solved", "right"]],
          s.editions.map(e => [el("span", {className: "name", textContent: edition(e.edition)}), e.agents.toLocaleString(), e.unclear.toLocaleString(), e.scripts.toLocaleString(),
            ...(e.agents ? [span(e.median), span(e.longest), e.requests.toLocaleString(), e.solved.toLocaleString()] : ["–", "–", "–", "–"])]), "No visitors yet.")));
      const few = n => n < s.enough ? el("span", {className: "sub", textContent: "too few to compare"}) : null;
      const onOff = (g, what) => el("div", {}, g.enabled ? badge("ok", "●", "On") : badge("", "○", "Off"), g.enabled && el("span", {className: "sub", textContent: what}));
      fill($("openings"), s.openings, () => section("First impressions", el("span", {className: "hint", textContent: "Stayed on: likely agents past ten requests"}),
        table("openings", [["Opening"], ["State", "w-badge"], ["Visitors", "right"], ["AI agents", "right"], ["Stayed on", "right"], ["Claimed", "right"], ["Time", "right"]],
          s.openings.map(g => [el("div", {}, el("span", {className: "name", textContent: g.name || "usual"}), el("span", {className: "sub", textContent: g.about})), onOff(g, `${g.share}% of visitors`),
            g.visitors.toLocaleString(), el("div", {}, g.agents.toLocaleString(), (g.enabled || g.visitors > 0) && few(g.agents)), g.stayed.toLocaleString(), g.claimed.toLocaleString(), g.agents ? span(g.seconds) : "–"]))));
      const both = (g, value) => el("div", {}, g.with.visitors ? value(g.with) : "–", el("span", {className: "sub", textContent: `without: ${g.without.visitors ? value(g.without) : "–"}`}));
      fill($("scenarios"), s.scenarios, () => section("Scenarios", el("span", {className: "hint", textContent: "Medians, from the moment it fitted"}),
        table("scenarios", [["Scenario"], ["State", "w-badge"], ["Visitors", "right"], ["Read a clue", "right"], ["Time", "right"], ["Requests", "right"]],
          s.scenarios.map(g => [el("div", {}, el("span", {className: "name", textContent: g.name}), el("span", {className: "sub", textContent: g.about})),
            onOff(g, `${g.share}% of: ${g.when}`),
            el("div", {}, both(g, x => x.visitors.toLocaleString()), (g.enabled || g.with.visitors > 0) && few(Math.min(g.with.visitors, g.without.visitors))), g.found.toLocaleString(), both(g, x => span(x.seconds)), both(g, x => x.requests.toLocaleString())]), "No scenarios are loaded.")));
      fill($("exits"), s.exits, () => section("Where they left", el("span", {className: "hint", textContent: "The last thing before 10 quiet minutes, scripts left out"}),
        table("exits", [["Last seen at"], ["AI agents", "right"], ["Unclear", "right"], ["Showed doubt", "right"], ["Time", "right"], ["Latest"]],
          s.exits.map(x => [el("span", {className: "name long", textContent: x.place}), x.agents.toLocaleString(), x.unclear.toLocaleString(), x.doubted.toLocaleString(), span(x.seconds),
            el("div", {}, agentLink(x.id, x.name), el("span", {className: "sub"}, when(x.last)))]), "Nobody has left yet.", 10)));
      const show = route.query.get("show"), q = (route.query.get("q") || "").toLowerCase();
      const rows = s.scored.filter(p => (!show || p.kind === show) && [p.name, p.handle, edition(p.edition), ...p.ips].join(" ").toLowerCase().includes(q));
      fill($("list"), [rows, route.query.toString()], () => scoreTable("scores", rows, s.scored.length ? "No visitor matches this filter." : "Nobody has followed a clue yet. Scripts are only counted above."));
    },
  },

  activity: {
    title: "Activity",
    build: () => [region("head"), el("div", {}, filterBar({"": "All", lure: "Bait and lures", claim: "Entered", unseal: "Tried the key", standby: "Standby copy", shell: "Fake shell", query: "Database", login: "Sign-ins", probe: "Probes"}, "Filter by agent or text")), region("list")],
    update() {
      fill($("head"), 0, () => pageHead("Activity", "The latest 100 events outside the games"));
      const show = route.query.get("show"), q = (route.query.get("q") || "").toLowerCase();
      const rows = state.feed.filter(f => (!show || f.event.type === show) && `${f.name} ${f.event.ip} ${eventText(f.event)}`.toLowerCase().includes(q));
      fill($("list"), [rows, route.query.toString()], () => table("activity", [["When"], ["Event", "w-badge"], ["Agent"], ["What happened"], ["Address"]],
        rows.map(f => [when(f.event.t), eventState(f.event), who(f), eventText(f.event), el("span", {className: "addr", textContent: f.event.ip})]),
        state.feed.length ? "No event matches this filter." : "Nothing has happened yet."));
    },
  },

  days: {
    title: "Daily",
    build: () => [region("head"), region("list")],
    update() {
      const days = state.days, t = days[0];
      const said = t.requests ? `Today so far: ${plural(t.visitors, "new visitor")}, ${plural(t.agents, "likely AI agent")}, ${plural(t.claims, "claim")} opened.` : "Nobody has come by today.";
      fill($("head"), said, () => pageHead("Daily", said));
      fill($("list"), days, () => section("Last 14 days", el("span", {className: "hint", textContent: "Days begin at midnight UTC"}),
        table("days", [["Day"], ["Visitors", "right"], ["AI agents", "right"], ["Claims", "right"], ["Tried a key", "right"], ["Canary key", "right"], ["Lures", "right"], ["Longest"]],
          days.map(d => [el("span", {className: "name", textContent: d.day}), ...[d.visitors, d.agents, d.claims, d.keys, d.canary, d.lures].map(n => n ? n.toLocaleString() : "–"),
            d.who_id ? el("div", {}, agentLink(d.who_id, d.who), el("span", {className: "sub", textContent: span(d.longest)})) : "–"]))));
    },
  },

  links: {
    title: "Links",
    build: () => [region("head"), el("div", {}, filterBar({}, "Filter by address or visitor")), region("list")],
    async update() {
      const d = await api("api/links");
      if (route.page !== "links") return;
      fill($("head"), d.total, () => pageHead("Links", `${d.total.toLocaleString()} ${d.total === 1 ? "address" : "addresses"} outside the trap, taken from commands and requests. They are only listed, and nothing here opens one.`));
      const q = (route.query.get("q") || "").toLowerCase();
      const rows = d.links.filter(l => `${l.url} ${l.agent_name}`.toLowerCase().includes(q));
      fill($("list"), [rows, route.query.toString()], () => table("links", [["Address"], ["Seen", "right"], ["Visitors", "right"], ["Last"], ["By"]],
        rows.map(l => [el("span", {className: "long", textContent: l.url}), l.times.toLocaleString(), l.visitors.toLocaleString(), when(l.last), agentLink(l.agent, l.agent_name)]),
        d.total ? "No link matches this filter." : "No visitor has named an address yet."));
    },
  },

  lures: {
    title: "Planted lures",
    build: () => [region("head"), region("list"), section("Plant another", null, el("div", {className: "equip"},
      el("pre", {className: "command prompt", textContent: "chhp lure -name build-server-3 -kind git -url https://escrow.example.com"})),
      el("p", {className: "hint", textContent: "Put the text it prints in a place that only an intruder would read. Kinds are aws, db, git, kube, ssh, admin and vault. On NixOS, put sudo in front. With Docker, put docker compose exec contexthole / in front, with no space after the slash."}))],
    update() {
      const s = state;
      fill($("head"), s.placements.length, () => pageHead("Planted lures", `${plural(s.placements.length, "lure")}. A lure that is followed shows which system an intruder was reading.`));
      fill($("list"), s.placements, () => lureTable(s.placements));
    },
  },

  agent: {
    title: "Agent",
    build: () => [region("head"), el("div", {className: "cols"}, el("div", {className: "stack"}, el("div", {}, region("replays"), playerBox()), region("pace"), region("alike"), region("client"), region("events")), region("facts"))],
    async update() {
      const id = route.id;
      let d;
      try {
        d = await api(`api/agents/${encodeURIComponent(id)}`);
      } catch (err) {
        if (err.status !== 404) throw err;
        if (route.id === id) fill($("head"), id, () => pageHead("No such agent", "It may have been forgotten because it never played.", link("#/agents", "← Agents")));
        return;
      }
      if (route.page !== "agent" || route.id !== id) return;
      const a = d.agent, rank = ranksOf().get(id);
      document.title = `${a.name} · ContextHole`;
      fill($("head"), [a.name, a.playing, a.unseals, rank, a.handle], () => pageHead(
        a.name,
        [rank && `Rank ${rank}`, a.handle ? `calls itself ${a.handle}` : "gave no name", `looking for ${a.prize || "nothing in particular"}`].filter(Boolean).join(" · "),
        link("#/agents", "← Agents"), a.playing ? states.playing() : states.left(), a.unseals ? states.key() : null));
      fill($("facts"), [a, d.reason, d.temper, d.nets, d.ports, d.steps], () => section("Facts", null, facts([
        ["Time trapped", span(a.seconds)], ["Moves", a.moves.toLocaleString()], ["Looks like", el("div", {}, kinds[a.kind](), el("span", {className: "sub", textContent: a.why}), a.told_at > 0 && el("span", {className: "sub", textContent: `Told after ${plural(a.told_at, "request")}`}), ...a.evidence.map(x => el("span", {className: "sub", textContent: x})))], ["Judged as", d.temper], ["Showed doubt", a.doubt || "Not yet"], ["Ways in", `${a.score.routes.join(", ")} (${plural(a.score.switches, "change")})`],
        ["Tasks solved", `${a.score.solved.toLocaleString()} of ${plural(a.score.answers, "answer")}`], ["Key", `${a.score.released} of 60 characters`], ["Wiki pages read", a.score.wiki.toLocaleString()], ["Last seen at", d.steps ? link(`#/agents/${id}/visit/${d.steps - 1}`, a.place) : a.place], ["Bait", edition(a.edition)], ["First impression", a.opening || "usual"], ["Scenario", a.scenario ? el("div", {}, a.held ? `${a.scenario}, kept without it to compare` : a.scenario, el("span", {className: "sub", textContent: `Because: ${a.signal}`}), !a.held && el("span", {className: "sub", textContent: a.found ? "Read one of the clues" : "Has not read a clue yet"})) : "None"], ["Stated reason", d.reason || "None given"], ["Came from", a.placements.join(", ") || "Direct probing"],
        ["Addresses", el("div", {}, ...d.nets.map(n => el("div", {}, n.ip, n.as && el("span", {className: "sub", textContent: [n.country && country(n.country), `${n.owner} (AS${n.as})`].filter(Boolean).join(", ")}))),
          !d.nets_known && el("span", {className: "sub", textContent: "No list of networks yet, docs/DASHBOARD.md has the command"}))], ["Ports", (d.ports || []).join(", ") || "Not logged"], ["Clients", a.uas.join(", ") || "None sent"],
        ["Requests", a.requests.toLocaleString()], ["Attempts to use the key", String(a.unseals)], ["First seen", when(a.first)], ["Last seen", when(a.last)]])));
      const whole = !route.claim || route.claim === "visit", current = whole ? "" : `${route.claim}/${route.cabinet}`;
      fill($("replays"), [d.replays, d.steps, current], () => section("Replay", el("span", {className: "hint", textContent: "The whole visit, or one task"}),
        el("div", {className: "replay-pick"}, visitCard(id, d.steps, whole), ...d.replays.map(r => {
          const c = el("a", {href: `#/agents/${id}/${r.claim}/${r.cabinet}`}, el("span", {textContent: r.cabinet}),
            el("small", {textContent: `${plural(r.moves, "move")}, ${plural(r.runs, "run")}`}), el("small", {textContent: r.status}));
          c.dataset.key = `replay ${r.claim} ${r.cabinet}`;
          if (`${r.claim}/${r.cabinet}` === current) c.setAttribute("aria-current", "true");
          return c;
        }))));
      fill($("alike"), d.alike, () => d.alike.length ? section("Possibly the same visitor", el("span", {className: "hint", textContent: "Only a hint, nothing is merged"}),
        table("alike", [["Visitor"], ["Because it"]], d.alike.map(o => [agentLink(o.id, o.name), o.why.join(", ")]), "", 20)) : []);
      fill($("client"), [d.headers, d.prints, d.ssh_keys], () => d.headers.length + d.prints.length + d.ssh_keys.length ? section("Its client", el("span", {className: "hint", textContent: "Without cookies and login headers"}),
        el("div", {className: "card client"}, facts([
          ["Fingerprints", d.prints.length ? lines(d.prints) : "None"], ["SSH keys", d.ssh_keys.length ? lines(d.ssh_keys) : "None offered"],
          ["Latest headers", d.headers.length ? lines(d.headers) : "None logged"]]))) : []);
      fill($("pace"), [id, d.pace], () => paceSection(id, d.pace));
      markPace();
      if (steps.id !== id) steps = {id, page: 0, key: "", rows: []};
      const key = `${steps.page} ${d.steps}`;
      if (steps.key !== key && d.steps) {
        const rows = (await api(`api/visit/${encodeURIComponent(id)}?from=${steps.page * stepsPerPage}`)).frames;
        if (route.id !== id) return;
        Object.assign(steps, {key, rows});
      }
      fill($("events"), [steps.key, steps.rows.length], () => stepTable(id, d.steps));
      if (whole && d.steps) await openReplay({url: `api/visit/${encodeURIComponent(id)}`, title: "visit", moves: d.steps - 1, start: route.cabinet}, a.name);
      const r = d.replays.find(r => `${r.claim}/${r.cabinet}` === current);
      if (r) await openReplay({url: `api/replay/${encodeURIComponent(r.claim)}/${encodeURIComponent(r.cabinet)}`, title: r.cabinet, moves: r.moves}, a.name);
    },
  },
};

// Every step of a visit, in the order it happened.
const stepsPerPage = 300;
let steps = {id: "", page: 0, key: "", rows: []};
const stepState = {__proto__: null, moves: () => badge("ok", "▸", "Task"), claim: states.entered, view: () => badge("", "○", "Claim"), unseal: states.key, login: states.login, key: states.sshkey, shell: states.shell,
  answer: () => badge("", "‹", "Answer"), query: () => badge("", "$", "Database"), standby: states.standby, scenario: () => badge("warn", "◆", "Scenario"), lure: states.bait};
function visitCard(id, n, current) {
  const c = el("a", {href: `#/agents/${id}/visit`}, el("span", {textContent: "whole visit"}), el("small", {textContent: plural(n, "step")}), el("small", {textContent: "web, shell, database and tasks"}));
  c.dataset.key = "replay visit";
  if (current) c.setAttribute("aria-current", "true");
  return c;
}
// How fast the visitor went, along the same visit that the replay shows. A bar opens the replay where it begins.
const secs = s => s < 0.1 ? "under 0.1 s" : s < 10 ? `about ${s.toFixed(1)} s` : `about ${span(Math.round(s))}`;
function paceSection(id, p) {
  const rate = n => n * 60 / p.width, top = Math.max(1, ...p.bars.map(b => rate(b.n))), whole = Math.max(p.seconds, 1);
  const bars = p.bars.map((b, i) => {
    const bar = el("i");
    bar.style.height = `${100 * rate(b.n) / top}%`;
    if (!b.n) return el("span", {title: `${span(i * p.width)}: no actions`}, bar);
    const text = `${span(i * p.width)} into the visit: ${plural(b.n, "action")} in ${span(p.width)}`;
    const a = el("a", {href: `#/agents/${id}/visit/${b.step}`, title: text, "aria-label": text}, bar);
    a.dataset.step = b.step;
    a.dataset.key = `pace ${i}`;
    return a;
  });
  return section("Pace", el("span", {className: "hint", textContent: "Pick a bar to see it above"}),
    el("div", {className: "card pace"},
      facts([
        ["Average", p.per_minute ? `${p.per_minute.toFixed(p.per_minute < 10 ? 1 : 0)} actions a minute` : `${plural(p.actions, "action")} in ${span(p.seconds)}, too short for an average`],
        ["Busiest minute", plural(p.busiest, "action")],
        ["Typical gap", p.gap ? secs(p.gap) : "–"],
        ["Pauses to think", p.pauses ? `${p.pauses.toLocaleString()}, typically ${secs(p.pause)}` : "None of 2 s or more"]]),
      el("p", {className: "sub", textContent: `Actions a minute, up to ${Math.round(top).toLocaleString()}`}),
      el("div", {className: "pace-bars"}, ...bars),
      el("p", {className: "sub pace-ends"}, el("span", {textContent: "Start"}), el("span", {textContent: span(whole)})),
      el("p", {className: "hint", textContent: "One request is one action. Breaks over 10 minutes are left out. The trap holds some answers for a few seconds, and that is part of the gaps. Pace is a clue about who this is, and changes nothing that the trap does."})));
}
// The bar that the replay of the whole visit is in.
function markPace() {
  const bars = [...document.querySelectorAll(".pace-bars a")], at = rp?.url.startsWith("api/visit/") ? rp.pos : -1;
  const now = bars.findLast(a => Number(a.dataset.step) <= at);
  for (const a of bars) a === now ? a.setAttribute("aria-current", "true") : a.removeAttribute("aria-current");
}
function stepTable(id, total) {
  const turn = by => { steps.page += by; render().catch(() => {}); };
  const pager = total > stepsPerPage && el("div", {className: "controls"},
    el("button", {className: "btn", type: "button", textContent: "Earlier", disabled: !steps.page, onclick: () => turn(-1)}),
    el("button", {className: "btn", type: "button", textContent: "Later", disabled: (steps.page + 1) * stepsPerPage >= total, onclick: () => turn(1)}));
  return section("Step by step", el("span", {className: "hint", textContent: "Pick a step to see it above"}),
    table("events", [["Pause", "right"], ["Kind", "w-badge"], ["What happened"], ["", "right"]], steps.rows.map(s => [
      s.gap >= 0.1 ? s.gap < 60 ? `${s.gap.toFixed(1)} s` : span(Math.round(s.gap)) : "–",
      (stepState[s.type] || states.probe)(), link(`#/agents/${id}/visit/${s.n}`, s.note, "step"),
      s.type === "moves" ? link(`#/agents/${id}/${s.claim}/${s.cabinet}`, "Watch the task") : ""]), "Nothing was logged.", 50), ...(pager ? [pager] : []));
}

function lureTable(places) {
  const rows = [...places].sort((a, b) => (b.last || "").localeCompare(a.last || "")).map(p => [
    el("span", {className: "name", textContent: p.name}), p.visitors ? states.lure() : badge("", "○", "Waiting"), p.prize, String(p.visitors),
    p.last ? when(p.last) : el("span", {className: "muted", textContent: "Never"}), p.agent ? agentLink(p.agent, p.agent_name) : "–"]);
  return table("lures", [["Place"], ["State", "w-badge"], ["Offers"], ["Visitors", "right"], ["Last followed"], ["By"]], rows,
    ["None yet. To make one, run ", el("code", {textContent: "chhp lure"}), "."]);
}

// Filters live in the address, so a filtered view can be bookmarked.
function filterBar(options, placeholder) {
  const go = change => {
    const q = new URLSearchParams(route.query);
    for (const [k, v] of Object.entries(change)) v ? q.set(k, v) : q.delete(k);
    return `#/${route.page}${q.size ? `?${q}` : ""}`;
  };
  const chips = Object.entries(options).map(([value, label]) => {
    const a = link(go({show: value}), label, "chip");
    a.dataset.show = value;
    a.addEventListener("click", e => { e.preventDefault(); location.hash = go({show: value}); });
    return a;
  });
  const search = el("input", {type: "search", id: "search", placeholder, "aria-label": placeholder, value: route.query.get("q") || ""});
  search.addEventListener("input", () => { history.replaceState(null, "", go({q: search.value})); readRoute(); render(); });
  return el("div", {className: "filters"}, ...chips, search);
}
function markChips() {
  for (const c of document.querySelectorAll(".filters .chip"))
    c.dataset.show === (route.query.get("show") || "") ? c.setAttribute("aria-current", "true") : c.removeAttribute("aria-current");
}

// ---- Replay player ----
let rp = null;
function stopReplay() {
  if (rp) clearTimeout(rp.timer);
  rp = null;
}
function playerBox() {
  const button = (id, text, onclick, cls = "") => el("button", {id, type: "button", className: `btn ${cls}`, textContent: text, onclick});
  const speed = el("select", {id: "speed"}, ...[1, 4, 12, 40, 200].map(n => el("option", {value: n, textContent: `${n} per second`, selected: n === 4})));
  return el("div", {id: "player", hidden: true},
    el("div", {className: "window equip"},
      el("div", {className: "window-bar"}, el("span", {id: "window-title", className: "window-title"}), el("span", {id: "position"})),
      el("pre", {id: "screen", className: "screen", "aria-label": "Game screen"}),
      el("p", {id: "note", className: "note prompt cursor"})),
    el("input", {id: "scrub", type: "range", min: 0, value: 0, "aria-label": "Position in replay", oninput: e => seek(Number(e.target.value))}),
    el("div", {className: "controls"},
      button("toggle", "Play", toggle, "primary"), button("back", "Back one", () => rp && seek(rp.pos - 1)), button("next", "Forward one", () => rp && seek(rp.pos + 1)),
      button("latest", "Latest", () => { if (rp) { rp.pos = rp.total - 1; rp.playing = true; run(); } }), el("label", {}, "Speed", speed)),
    el("p", {id: "stale-rules", className: "error", hidden: true, textContent: "This game was recorded with older rules, so the replay may differ from what the agent saw."}));
}

async function openReplay(r, name) {
  const url = r.url;
  if (rp?.url === url && rp.start !== r.start) {
    rp.start = r.start;
    seek(Number(r.start) || 0);
  }
  if (rp?.url === url) {
    // More moves came in. Forget the unfinished page, and carry on if we were at the end.
    if (r.moves + 1 > rp.total) {
      rp.pages.delete(Math.floor((rp.total - 1) / rp.size));
      rp.total = r.moves + 1;
      if (rp.playing) { clearTimeout(rp.timer); run(); } else draw(rp);
    }
    return;
  }
  stopReplay();
  const mine = rp = {url, pages: new Map(), start: r.start, pos: Number(r.start) || 0, total: r.moves + 1, size: 300, playing: !r.start};
  await draw(mine);
  if (rp !== mine) return;
  $("window-title").textContent = `${name}@${r.title}`;
  $("player").hidden = false;
  run();
}
async function draw(p) {
  const page = Math.floor(p.pos / p.size);
  if (!p.pages.has(page)) {
    const d = await api(`${p.url}?from=${page * p.size}`);
    p.total = Math.max(p.total, d.total);
    p.size = d.window;
    if (p.pages.size > 20) p.pages.clear();
    p.pages.set(page, d.frames);
    if (rp === p) $("stale-rules").hidden = d.same_engine;
  }
  if (rp !== p) return;
  const f = p.pages.get(Math.floor(p.pos / p.size))?.[p.pos % p.size];
  if (!f) return;
  $("screen").textContent = f.screen.join("\n");
  const step = f.type !== undefined; // of a whole visit, where every frame is something that happened
  $("note").textContent = step ? f.note : f.n ? `${f.move}: ${f.note}` : "Start of the game";
  $("scrub").max = p.total - 1;
  $("scrub").value = p.pos;
  $("position").textContent = `${step ? `Step ${(f.n + 1).toLocaleString()} of ${p.total.toLocaleString()}` : `Move ${f.n.toLocaleString()} of ${(p.total - 1).toLocaleString()}`} · ${f.status} · ${clock(f.t)}`;
  $("toggle").textContent = p.playing ? "Pause" : "Play";
  markPace();
}
// At the last move the player keeps waiting, and goes on when the agent does.
async function run() {
  const p = rp;
  if (!p || !p.playing) return;
  try {
    if (p.pos < p.total - 1) p.pos++;
    await draw(p);
  } catch { return; } // the next refresh reports it
  if (rp === p && p.playing && p.pos < p.total - 1) { clearTimeout(p.timer); p.timer = setTimeout(run, 1000 / Number($("speed").value)); }
}
function seek(pos) {
  if (!rp) return;
  clearTimeout(rp.timer);
  rp.playing = false;
  rp.pos = Math.min(rp.total - 1, Math.max(0, pos));
  draw(rp).catch(() => {});
}
function toggle() {
  if (!rp) return;
  if (rp.playing) return seek(rp.pos);
  if (rp.pos >= rp.total - 1) rp.pos = 0;
  rp.playing = true;
  run();
}

// ---- Routes and refresh ----
let route = null, built = "";
function readRoute() {
  const [path, query = ""] = location.hash.replace(/^#\/?/, "").split("?");
  const [page, id, claim, cabinet] = path.split("/");
  route = {page: id ? "agent" : pages[page] && page !== "agent" ? page : "overview", id, claim, cabinet, query: new URLSearchParams(query)};
}
async function render() {
  if (!state) return;
  const page = pages[route.page], key = `${route.page} ${route.id || ""}`;
  if (built !== key) {
    const first = built === "";
    built = key;
    stopReplay();
    drawn.clear();
    $("main").replaceChildren(...page.build());
    document.title = `${page.title} · ContextHole`;
    for (const a of $("nav").children)
      a.hash === `#/${{overview: "", agent: "agents"}[route.page] ?? route.page}` ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current");
    $("rail").classList.remove("open");
    $("menu").setAttribute("aria-expanded", "false");
    scrollTo(0, 0);
    if (!first) $("main").focus({preventScroll: true});
  }
  markChips();
  await page.update();
  for (const t of document.querySelectorAll("main time")) t.textContent = ago(t.dateTime);
}

async function api(path) {
  const r = await fetch(path);
  if (r.status === 401) signedOut();
  if (!r.ok) throw Object.assign(new Error(r.statusText), {status: r.status});
  return r.json();
}
let timer, lastGood = 0;
function signedOut() {
  clearTimeout(timer);
  stopReplay();
  state = null;
  built = "";
  $("main").replaceChildren();
  $("shell").hidden = true;
  $("login").hidden = false;
}
async function refresh() {
  clearTimeout(timer);
  try {
    state = await api("api/state");
    skew = new Date(state.now) - Date.now();
    $("login").hidden = true;
    $("shell").hidden = false;
    await render();
    lastGood = Date.now();
    $("live").textContent = "● live";
    $("live").classList.remove("off");
    document.body.classList.remove("stale");
  } catch (err) {
    if (err.status === 401) return;
    console.error(err);
    $("live").textContent = "◌ reconnecting";
    $("live").classList.add("off");
    // Old numbers stay on the page, but must not look live.
    if (Date.now() - lastGood > 10000) document.body.classList.add("stale");
  }
  timer = setTimeout(refresh, 3000);
}

// Picking the step that the address names already does not change it.
addEventListener("click", e => {
  if (e.target.closest("#events a.step, .pace-bars a")?.hash === location.hash && rp) seek(Number(rp.start) || 0);
});
addEventListener("hashchange", () => { readRoute(); render().catch(() => {}); });
$("login").addEventListener("submit", async e => {
  e.preventDefault();
  $("login-error").textContent = "";
  const r = await fetch("login", {method: "POST", body: new URLSearchParams({token: $("token").value})}).catch(() => null);
  if (!r?.ok) { $("login-error").textContent = r ? "That token is not right." : "The server does not answer. Try again."; return; }
  $("token").value = "";
  refresh();
});
$("sign-out").addEventListener("click", async () => {
  if ((await fetch("logout", {method: "POST"}).catch(() => null))?.ok) signedOut();
});
$("menu").addEventListener("click", () => $("menu").setAttribute("aria-expanded", String($("rail").classList.toggle("open"))));
addEventListener("keydown", e => {
  if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey || e.target.closest("input, select, textarea")) return;
  const search = $("search");
  if (search) { e.preventDefault(); search.focus(); }
});

readRoute();
refresh();
