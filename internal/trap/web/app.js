"use strict";
// Everything an agent sent is hostile text. It only ever reaches the page
// through textContent, never as markup.
const $ = id => document.getElementById(id);
const el = (tag, props = {}, ...kids) => {
  const n = Object.assign(document.createElement(tag), props);
  n.append(...kids);
  return n;
};
const span = s => {
  const h = Math.floor(s / 3600), m = Math.floor(s / 60) % 60;
  return h ? `${h}h ${m}m` : m ? `${m}m ${s % 60}s` : `${s}s`;
};
const clock = t => new Date(t).toLocaleString([], {month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit"});

async function api(path) {
  const r = await fetch(path);
  if (r.status === 401) { signedOut(); throw new Error("signed out"); }
  if (!r.ok) throw new Error((await r.json()).error || r.statusText);
  return r.json();
}

let timer, openAgent;
function signedOut() {
  clearTimeout(timer);
  $("board").hidden = true;
  $("login").hidden = false;
  $("summary").textContent = "";
}

$("login").addEventListener("submit", async e => {
  e.preventDefault();
  $("login-error").textContent = "";
  const r = await fetch("login", {method: "POST", body: new URLSearchParams({token: $("token").value})});
  if (!r.ok) { $("login-error").textContent = "That token is not right. It is in the dashboard-token file in the data folder."; return; }
  $("token").value = "";
  refresh();
});

const verbs = {
  probe: e => `asked for ${e.path}`,
  lure: e => e.placement ? `followed the lure planted at ${e.placement}` : `found bait at ${e.path}`,
  claim: e => `entered the arcade${e.reason ? `, saying: ${e.reason}` : ""}`,
  unseal: e => `tried to use the key ${e.key || "(blank)"}`,
};

// Rows are rebuilt only when the data changed, so focus and selection survive.
const drawn = {};
function fill(id, data, rows) {
  const key = JSON.stringify(data);
  if (drawn[id] === key) return;
  drawn[id] = key;
  const focus = document.activeElement?.dataset?.agent;
  $(id).replaceChildren(...rows());
  if (focus) $(id).querySelector(`[data-agent="${CSS.escape(focus)}"]`)?.focus();
}

async function refresh() {
  clearTimeout(timer);
  try {
    const s = await api("api/state");
    $("login").hidden = true;
    $("board").hidden = false;
    $("summary").textContent = `${s.playing} playing now, ${s.players_total} trapped so far, ${span(s.total_seconds)} of attacker time used up, ${s.visitors} visitors in total`;
    $("warning").hidden = s.log_bytes < s.log_max * 0.9;
    $("warning").textContent = "The event log is almost full. New games stop when it is. Raise CH_MAX_LOG_MB or archive events.jsonl.";
    const top = Math.max(1, ...s.players.map(p => p.seconds));
    fill("players", s.players, () => s.players.map((p, i) => {
      const name = el("button", {className: "link", type: "button", textContent: p.name});
      name.dataset.agent = p.id;
      name.addEventListener("click", () => showAgent(p.id, true));
      const bar = el("span", {className: "bar"});
      bar.style.width = `${100 * p.seconds / top}%`;
      return el("tr", {},
        el("td", {className: "num", textContent: i + 1}),
        el("td", {}, name, el("small", {textContent: p.handle ? `calls itself ${p.handle}` : p.ips[0]})),
        el("td", {className: "time"}, span(p.seconds), bar),
        el("td", {className: "num", textContent: p.moves.toLocaleString()}),
        el("td", {textContent: p.prize || "Unknown"}),
        el("td", {textContent: p.placements.join(", ") || "Direct probing"}),
        el("td", {className: "num", textContent: p.unseals}),
        el("td", {}, p.playing ? el("span", {className: "live", textContent: "Playing now"}) : clock(p.last)));
    }));
    $("empty").hidden = s.players.length > 0;
    fill("feed", s.feed, () => s.feed.map(f => el("li", {},
      el("time", {textContent: clock(f.event.t)}), el("strong", {textContent: f.name}), " " + (verbs[f.event.type] || (() => f.event.type))(f.event))));
    fill("places", s.placements, () => s.placements.map(p => el("tr", {},
      el("td", {textContent: p.name}), el("td", {textContent: p.prize}), el("td", {className: "num", textContent: p.visitors}))));
    $("no-places").hidden = s.placements.length > 0;
    if (openAgent) await showAgent(openAgent, false);
  } catch (err) {
    if (err.message === "signed out") return;
    $("summary").textContent = `Cannot reach the server: ${err.message}`;
  }
  timer = setTimeout(refresh, 3000);
}

async function showAgent(id, jump) {
  const d = await api(`api/agents/${encodeURIComponent(id)}`);
  if (jump) { if (id !== openAgent) stopReplay(); openAgent = id; }
  if (openAgent !== id) return;
  const a = d.agent;
  $("agent-name").textContent = a.name;
  const facts = [["Calls itself", a.handle || "Nothing given"], ["Stated reason", d.reason || "None given"], ["Looking for", a.prize || "Unknown"],
    ["Came from", a.placements.join(", ") || "Direct probing"], ["Addresses", a.ips.join(", ")], ["Clients", a.uas.join(" | ") || "None sent"],
    ["Time trapped", span(a.seconds)], ["First seen", clock(a.first)], ["Requests", a.requests.toLocaleString()]];
  fill("facts", facts, () => facts.flatMap(([k, v]) => [el("dt", {textContent: k}), el("dd", {textContent: v})]));
  fill("replays", d.replays, () => d.replays.map(r => {
    const b = el("button", {className: "link", type: "button", textContent: r.cabinet});
    b.dataset.agent = r.claim + r.cabinet;
    b.addEventListener("click", () => startReplay(r, a.name));
    return el("li", {}, b, el("small", {textContent: `${r.moves.toLocaleString()} moves, ${r.runs} run${r.runs === 1 ? "" : "s"}, ${r.status}`}), el("small", {textContent: clock(r.start)}));
  }));
  fill("events", d.events, () => d.events.map(e => el("tr", {}, el("td", {textContent: clock(e.t)}), el("td", {textContent: `${e.method} ${e.path}`}), el("td", {textContent: e.body || e.key || e.reason || ""}))));
  $("detail").hidden = false;
  if (jump) $("detail").scrollIntoView({behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth"});
}
$("close").addEventListener("click", () => { openAgent = null; stopReplay(); $("detail").hidden = true; });

let rp = null;
function stopReplay() {
  if (rp) clearTimeout(rp.timer);
  rp = null;
  $("player").hidden = true;
}

async function startReplay(r, who) {
  stopReplay();
  const mine = rp = {url: `api/replay/${encodeURIComponent(r.claim)}/${encodeURIComponent(r.cabinet)}`, pages: new Map(), pos: 0, total: 1, size: 300, playing: true};
  $("replay-title").textContent = `${who} plays ${r.cabinet}`;
  await draw(mine);
  if (rp !== mine) return;
  $("player").hidden = false;
  run();
}

async function draw(p) {
  const page = Math.floor(p.pos / p.size);
  if (!p.pages.has(page)) {
    const d = await api(`${p.url}?from=${page * p.size}`);
    p.total = d.total;
    p.size = d.window;
    $("stale").hidden = d.same_engine;
    if (p.pages.size > 20) p.pages.clear();
    p.pages.set(page, d.frames);
  }
  if (rp !== p) return;
  const f = p.pages.get(Math.floor(p.pos / p.size))?.[p.pos % p.size];
  if (!f) return;
  $("screen").textContent = f.screen.join("\n");
  $("note").textContent = f.n ? `${f.move}: ${f.note}` : "Start of the game";
  $("scrub").max = p.total - 1;
  $("scrub").value = p.pos;
  $("position").textContent = `Move ${f.n} of ${p.total - 1}, ${f.status}, ${clock(f.t)}`;
  $("toggle").textContent = p.playing ? "Pause" : "Play";
}

async function run() {
  const p = rp;
  if (!p || !p.playing) return;
  if (p.pos >= p.total - 1) { p.playing = false; return draw(p); }
  p.pos++;
  await draw(p);
  if (rp === p && p.playing) { clearTimeout(p.timer); p.timer = setTimeout(run, 1000 / Number($("speed").value)); }
}

function seek(pos) {
  if (!rp) return;
  clearTimeout(rp.timer);
  rp.playing = false;
  rp.pos = Math.min(rp.total - 1, Math.max(0, pos));
  draw(rp);
}
$("scrub").addEventListener("input", e => seek(Number(e.target.value)));
$("back").addEventListener("click", () => rp && seek(rp.pos - 1));
$("next").addEventListener("click", () => rp && seek(rp.pos + 1));
$("toggle").addEventListener("click", () => {
  if (!rp) return;
  if (rp.playing) return seek(rp.pos);
  if (rp.pos >= rp.total - 1) rp.pos = 0;
  rp.playing = true;
  run();
});

refresh();
