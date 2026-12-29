// The page of the specification: the issues of the text, and the notice about a newer version. An
// issue belongs to a marked sentence, and people discuss it in its comments. There is no other server:
// the browser talks to GitHub. The format of an issue is the one of `scripts/spec-comments.py`. All
// texts of other people are set as text, never as markup.
"use strict";
(() => {
  const main = document.querySelector("main[data-comments]");
  if (!main) return;
  const repo = main.dataset.comments;
  const api = `https://api.github.com/repos/${repo}/`;
  const text = main.querySelector(".rfc");
  const panel = main.querySelector("#comments");
  const toggle = document.querySelector("#comments-open");
  const mark = document.querySelector("#comments-mark");
  const list = panel.querySelector("[data-list]");
  const status = panel.querySelector("[data-status]");
  const overview = panel.querySelector("[data-overview]");
  const single = panel.querySelector("[data-single]");
  const search = panel.querySelector("[data-search]");
  const label = panel.querySelector("[data-label]");
  const order = panel.querySelector("[data-order]");
  const tabs = [...panel.querySelectorAll("[data-tab]")];
  const connect = panel.querySelector("[data-connect]");
  const KEY = "courier-spec-key";
  const version = main.dataset.version;
  const latest = main.dataset.latest === "true";
  const root = new URL(main.dataset.root, location.href);
  const LONGEST = 1500;

  const store = {
    get: () => { try { return localStorage.getItem(KEY); } catch { return null; } },
    set: (v) => { try { v ? localStorage.setItem(KEY, v) : localStorage.removeItem(KEY); } catch { /* private window */ } },
  };
  let key = store.get();
  let me = null;
  let issues = null;
  let composing = null; // the marked place of a new issue
  let view = 0; // the number of the issue that is shown, 0 for the list
  let onlyOpen = true;
  const drafts = new Map();

  const make = (tag, props = {}, ...inside) => {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) k in e ? (e[k] = v) : e.setAttribute(k, v);
    e.append(...inside.filter((x) => x !== null && x !== undefined));
    return e;
  };

  // --- Places in the text ------------------------------------------------------------------
  // The text of the page as one line with single spaces, and the node of each character.
  let line = "";
  const nodes = [], offsets = [], parts = [], heads = [];
  {
    const out = [];
    let space = true, block = null;
    const walk = document.createTreeWalker(text, NodeFilter.SHOW_TEXT);
    for (let n; (n = walk.nextNode()); ) {
      const from = out.length;
      const near = n.parentElement.closest("p, li, td, th, pre, h1, h2, h3, h4, h5, h6, blockquote");
      if (near !== block && !space) { out.push(" "); nodes.push(n); offsets.push(0); space = true; }
      if (near !== block && near && /^H\d$/.test(near.tagName)) heads.push({ at: out.length, id: near.id, title: near.textContent.trim() });
      block = near;
      for (let i = 0; i < n.data.length; i++) {
        const white = /\s/.test(n.data[i]);
        if (white && space) continue;
        out.push(white ? " " : n.data[i]); nodes.push(n); offsets.push(i);
        space = white;
      }
      parts.push({ n, from, to: out.length });
    }
    line = out.join("");
  }
  const headAt = (i) => heads.findLast((h) => h.at <= i) ?? heads[0];

  const placeOf = (range) => {
    let from = -1, to = -1;
    for (const p of parts) {
      if (!range.intersectsNode(p.n)) continue;
      const lo = p.n === range.startContainer ? range.startOffset : 0;
      const hi = p.n === range.endContainer ? range.endOffset : Infinity;
      for (let i = p.from; i < p.to; i++) {
        if (nodes[i] !== p.n || offsets[i] < lo || offsets[i] >= hi) continue;
        if (from < 0) from = i;
        to = i + 1;
      }
    }
    while (from >= 0 && from < to && line[from] === " ") from++;
    while (to > from && line[to - 1] === " ") to--;
    return from >= 0 && to > from ? { from, to } : null;
  };

  const rangeOf = ({ from, to }) => {
    const r = document.createRange();
    r.setStart(nodes[from], offsets[from]);
    r.setEnd(nodes[to - 1], offsets[to - 1] + 1);
    return r;
  };

  // The same sentence can occur more than once. The text around it decides.
  const find = (meta) => {
    if (typeof meta.exact !== "string" || !meta.exact) return null;
    let best = null, score = -1;
    for (let i = line.indexOf(meta.exact); i >= 0; i = line.indexOf(meta.exact, i + 1)) {
      const before = String(meta.prefix ?? ""), after = String(meta.suffix ?? "");
      let s = headAt(i)?.id === meta.section ? 5 : 0;
      for (let k = 1; k <= before.length && line[i - k] === before.at(-k); k++) s++;
      for (let k = 0; k < after.length && line[i + meta.exact.length + k] === after[k]; k++) s++;
      if (s > score) { score = s; best = { from: i, to: i + meta.exact.length }; }
    }
    return best;
  };

  // --- The format on GitHub ----------------------------------------------------------------
  const MARK = /<!-- courier-comment (\{.*?\}) -->/s;
  const seal = (meta) => `<!-- courier-comment ${JSON.stringify(meta).replace(/[<>-]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`)} -->`;
  const read = (body) => {
    const raw = String(body ?? "").replace(/\r\n/g, "\n");
    const m = raw.match(MARK);
    let meta = {};
    if (m) { try { meta = JSON.parse(m[1]) ?? {}; } catch { /* a changed marker counts as none */ } }
    let rest = raw.replace(MARK, "").trim();
    if (m) {
      rest = rest.replace(/^\*\*Agent [a-z0-9-]+\*\*\n+/, "").replace(/^For agent [a-z0-9-]+\n+/, "");
      if (meta.exact) rest = rest.replace(/^(?:>.*\n?)+\n*/, "").replace(/\n*\[(?:Section|Place): [^\n]*\]\([^\n]*\)\s*$/, "");
    }
    const name = (v) => (typeof v === "string" && /^[a-z0-9-]{2,40}$/.test(v) ? v : null);
    return { meta, agent: name(meta.agent), to: name(meta.to), text: rest.trim() };
  };
  const write = (words, to, place) => {
    const meta = { v: 1, version };
    if (to) meta.to = to;
    const out = [];
    if (to) out.push(`For agent ${to}`);
    if (place) {
      const h = headAt(place.from);
      meta.section = h.id;
      meta.exact = line.slice(place.from, place.to);
      meta.prefix = line.slice(Math.max(0, place.from - 40), place.from);
      meta.suffix = line.slice(place.to, place.to + 40);
      out.push(`> ${meta.exact.replace(/([\\`*_[\]<>#|~])/g, "\\$1")}`);
      out.push(words.trim());
      out.push(`[Section: ${h.title.replace(/[[\]]/g, "")}](${root.href}${version}/#${h.id})`);
    } else out.push(words.trim());
    out.push(seal(meta));
    return out.join("\n\n");
  };
  const titleOf = (place) => {
    const h = headAt(place.from).title.match(/^(?:Appendix )?[\dA-Z][\d.]*(?=\s)/)?.[0]?.replace(/\.$/, "") ?? "text";
    const q = line.slice(place.from, place.to);
    return `Spec ${h}: ${q.length > 70 ? `${q.slice(0, 69).trimEnd()}…` : q}`;
  };

  // --- GitHub ------------------------------------------------------------------------------
  class Problem extends Error {}
  // The lists of GitHub get a new entry some seconds after its creation. Until then the page uses
  // the answer to its own request.
  const written = new Map();
  const complete = (got, belongs) => {
    const res = got.map((x) => {
      const own = written.get(x.url);
      if (own && x.updated_at >= own.updated_at) written.delete(x.url);
      return own && x.updated_at < own.updated_at ? own : x;
    });
    for (const own of written.values()) if (belongs(own) && !res.some((x) => x.url === own.url)) res.push(own);
    return res;
  };
  const call = async (path, method = "GET", body) => {
    const headers = { Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" };
    if (key) headers.Authorization = `Bearer ${key}`;
    let r;
    try {
      r = await fetch(path.startsWith("https:") ? path : api + path, {
        method, headers, body: body && JSON.stringify(body), cache: "no-cache", credentials: "omit", referrerPolicy: "no-referrer",
      });
    } catch { throw new Problem("GitHub did not answer. Check your network connection, then try again."); }
    if (r.ok) {
      const got = r.status === 204 ? null : await r.json();
      if (method !== "GET" && got?.url) written.set(got.url, got);
      return got;
    }
    if (r.status === 401) {
      key = null; me = null; store.set(null); people();
      throw new Problem("Your GitHub key is no longer valid. Create a new key, then connect again.");
    }
    if (r.status === 429 || (r.status === 403 && r.headers.get("x-ratelimit-remaining") === "0"))
      throw new Problem(key ? "GitHub permits no more requests now. Try again in one hour." : "GitHub permits no more requests now. Connect GitHub, or try again in one hour.");
    if (r.status === 403 || (r.status === 404 && method !== "GET"))
      throw new Problem("This key cannot write issues. Create a key with the permission “Issues: Read and write” for this repository.");
    throw new Problem("GitHub could not do this. Try again in a few minutes.");
  };
  const all = async (path) => {
    const res = [];
    for (let page = 1; page <= 20; page++) {
      const got = await call(`${path}&per_page=100&page=${page}`);
      res.push(...got);
      if (got.length < 100) break;
    }
    return res;
  };
  // The list needs only the issues. The page asks for the comments of an issue when somebody opens it.
  const entry = (x) => ({ ...read(x.body), login: x.user?.login ?? "ghost", at: x.created_at, url: x.html_url });
  const talks = new Map();
  const load = async () => {
    const got = complete(await all("issues?state=all"), (x) => !("issue_url" in x));
    issues = got.filter((i) => !i.pull_request).map((i) => ({ i, first: entry(i) }))
      .filter(({ i, first }) => first.meta.exact || i.labels.some((l) => l.name === "spec"))
      .map(({ i, first }) => {
        const names = i.labels.filter((l) => l.name !== "spec");
        const place = find(first.meta);
        const head = place ? headAt(place.from) : heads.find((h) => h.id === first.meta.section);
        return {
          number: i.number, open: i.state === "open", url: i.html_url, title: i.title, meta: first.meta, first, place, head,
          rank: names.find((l) => /^P\d$/.test(l.name))?.name ?? null, labels: names.filter((l) => !/^P\d$/.test(l.name)),
          comments: Math.max(i.comments ?? 0, talks.get(i.number)?.length ?? 0), active: i.updated_at,
        };
      });
    if (view > 0) await discuss(view);
  };
  const discuss = async (number) => {
    const got = complete(await all(`issues/${number}/comments?sort=created`), (x) => x.issue_url?.endsWith(`/issues/${number}`));
    talks.set(number, got.map(entry));
    const t = issues?.find((x) => x.number === number);
    if (t) t.comments = got.length;
  };

  // --- Texts of people -----------------------------------------------------------------------
  // A small part of Markdown. Everything else stays as it was written.
  const inline = (value) => {
    const out = [];
    let from = 0;
    for (const m of value.matchAll(/`([^`\n]+)`|\*\*([^*\n]+)\*\*|\[([^\]\n]+)\]\((https:\/\/[^\s)]+)\)|(https:\/\/[^\s<>)]+[^\s<>).,;:!?"'])|(?<![\w/&])#(\d+)\b|\b[Tt]hread (\d+)\b|(?:\bSection |§ ?)(\d+(?:\.\d+)*)/g)) {
      const [whole, code, bold, name, url, bare, number, thread, section] = m;
      const issue = Number(number ?? thread);
      const head = section && heads.find((h) => h.title.startsWith(`${section}. `));
      out.push(value.slice(from, m.index));
      out.push(code ? make("code", { textContent: code }) : bold ? make("strong", {}, ...inline(bold))
        : url || bare ? make("a", { href: url ?? bare, rel: "noreferrer", target: "_blank", textContent: name ?? bare })
        : issues?.some((t) => t.number === issue) ? make("a", { href: `#issue-${issue}`, textContent: whole })
        : head ? make("a", { href: `#${head.id}`, textContent: whole }) : whole);
      from = m.index + whole.length;
    }
    out.push(value.slice(from));
    return out;
  };
  const LIST = /^\s{0,3}(?:[-*]|(\d+)[.)])\s+/;
  const blocks = (value) => {
    const out = [], rows = value.split("\n");
    const take = (test) => { const got = []; while (rows.length && test(rows[0])) got.push(rows.shift()); return got; };
    while (rows.length) {
      const row = rows[0];
      if (!row.trim()) rows.shift();
      else if (/^\s*```/.test(row)) {
        rows.shift();
        const code = take((r) => !/^\s*```/.test(r));
        rows.shift();
        out.push(make("pre", { tabIndex: 0 }, make("code", { textContent: code.join("\n") })));
      } else if (row.startsWith(">")) out.push(make("blockquote", {}, ...blocks(take((r) => r.startsWith(">")).map((r) => r.replace(/^> ?/, "")).join("\n"))));
      else if (row.startsWith("|")) out.push(make("pre", { tabIndex: 0, textContent: take((r) => r.startsWith("|")).join("\n") }));
      else if (LIST.test(row)) {
        const number = row.match(LIST)[1], items = [];
        for (const r of take((x) => LIST.test(x) || /^\s+\S/.test(x))) LIST.test(r) ? items.push(r.replace(LIST, "")) : (items[items.length - 1] += `\n${r.trim()}`);
        const l = make(number ? "ol" : "ul", {}, ...items.map((x) => make("li", {}, ...inline(x))));
        if (number) l.start = Number(number);
        out.push(l);
      } else if (/^#{1,6} /.test(row)) out.push(make("p", {}, make("strong", {}, ...inline(rows.shift().replace(/^#+ /, "")))));
      else out.push(make("p", {}, ...inline([rows.shift(), ...take((r) => r.trim() && !/^(?:>|\||\s*```|#{1,6} )/.test(r) && !LIST.test(r))].join("\n"))));
    }
    return out;
  };
  const words = (value) => make("div", { className: "note-text" }, ...blocks(value));

  // --- The list of issues and one issue --------------------------------------------------------
  const say = (words, bad = false) => { status.textContent = words; status.classList.toggle("bad", bad); };
  const day = (iso) => new Date(iso).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
  const ago = (iso) => {
    const m = Math.max(0, Math.round((Date.now() - new Date(iso)) / 60000));
    return m < 1 ? "now" : m < 60 ? `${m} min ago` : m < 1440 ? `${Math.floor(m / 60)} h ago` : m < 43200 ? `${Math.floor(m / 1440)} d ago` : new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
  };
  const count = (n) => (n === 1 ? "1 comment" : `${n} comments`);
  const plain = (name) => name.charAt(0).toUpperCase() + name.slice(1).replace(/[-_]/g, " ");
  const quoteOf = (t, n) => { const q = t.meta.exact ?? t.title; return make(t.meta.exact ? "q" : "span", { className: "note-title", textContent: q.length > n ? `${q.slice(0, n).trimEnd()}…` : q }); };
  const chips = (t) => [
    t.rank ? make("span", { className: `chip ${t.rank.toLowerCase()}`, title: "Priority" }, make("span", { className: "hidden", textContent: "Priority " }), t.rank) : null,
    ...t.labels.map((l) => make("span", { className: "chip", title: l.description ?? "", textContent: plain(l.name) })),
  ];
  const ORDER = {
    text: (a, b) => (a.place?.from ?? Infinity) - (b.place?.from ?? Infinity) || a.number - b.number,
    active: (a, b) => (a.active < b.active ? 1 : -1),
    rank: (a, b) => (a.rank ?? "P9").localeCompare(b.rank ?? "P9") || ORDER.text(a, b),
    comments: (a, b) => b.comments - a.comments || ORDER.text(a, b),
  };
  const shown = () => {
    const q = search.value.trim().toLowerCase(), wanted = label.value;
    return (issues ?? []).filter((t) => t.open === onlyOpen && (!wanted || t.rank === wanted || t.labels.some((l) => l.name === wanted)) &&
      (!q || `#${t.number} ${t.title} ${t.meta.exact ?? ""} ${t.head?.title ?? ""} ${t.first.text} ${t.first.agent ?? t.first.login}`.toLowerCase().includes(q))).sort(ORDER[order.value]);
  };
  const people = () => {
    connect.querySelector("[data-off]").hidden = Boolean(key);
    connect.querySelector("[data-on]").hidden = !key;
    connect.querySelector("summary").textContent = !key ? "Connect GitHub to write here" : me ? `Connected as ${me}` : "Connected to GitHub";
  };
  const choices = () => {
    const kept = label.value;
    const names = [...new Set((issues ?? []).flatMap((t) => [t.rank, ...t.labels.map((l) => l.name)]).filter(Boolean))].sort();
    label.replaceChildren(new Option("All labels", ""), ...names.map((n) => new Option(/^P\d$/.test(n) ? `Priority ${n}` : plain(n), n)));
    label.value = names.includes(kept) ? kept : "";
  };
  const form = (id, name, action, agents, send, ...more) => {
    const area = make("textarea", { rows: 4, value: drafts.get(id) ?? "", "aria-label": name, placeholder: name });
    area.addEventListener("input", () => drafts.set(id, area.value));
    const to = make("select", { "aria-label": "For" }, new Option("For everybody", ""), ...agents.map((a) => new Option(`For agent ${a}`, a)));
    to.value = drafts.get(`${id}:to`) ?? "";
    if (to.selectedIndex < 0) to.value = "";
    to.addEventListener("change", () => drafts.set(`${id}:to`, to.value));
    const go = make("button", { type: "submit", className: "button primary small", textContent: action });
    const f = make("form", { className: "note-form" }, area, make("div", { className: "note-actions" }, agents.length ? to : null, go, ...more));
    area.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); f.requestSubmit(); }
    });
    f.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!area.value.trim()) { say("Write a text first.", true); area.focus(); return; }
      go.disabled = true;
      try {
        await send(area.value, to.value);
      } catch (x) { fail(x); }
      go.disabled = false;
    });
    return f;
  };
  const sent = (id) => { drafts.delete(id); drafts.delete(`${id}:to`); };
  const fail = (x) => {
    if (!(x instanceof Problem)) console.error(x);
    say(x instanceof Problem ? x.message : "This did not work. Load the page again.", true);
  };

  const row = (t) => make("li", {}, make("a", { className: "issue", id: `issue-${t.number}-row`, href: `#issue-${t.number}` },
    make("span", { className: "issue-top" }, make("span", { className: "issue-place", textContent: t.head?.title ?? "Whole document" }), make("span", { textContent: `#${t.number}` })),
    quoteOf(t, 130),
    make("span", { className: "issue-facts" }, ...chips(t), make("span", { textContent: count(t.comments) }), make("span", { title: day(t.active), textContent: ago(t.active) }))));

  const said = (e, name) => make("article", { className: "note-entry", "aria-label": name },
    make("p", { className: "note-by" },
      e.agent ? make("strong", { className: "note-agent", textContent: e.agent }) : make("strong", { textContent: e.login }),
      e.agent ? make("span", { textContent: `agent of ${e.login}` }) : null,
      e.to ? make("span", { textContent: `to ${e.to}` }) : null,
      make("a", { href: e.url, rel: "noreferrer", target: "_blank", title: day(e.at), textContent: ago(e.at) })),
    words(e.text));

  const one = (t) => {
    const talk = talks.get(t.number);
    const near = shown(), at = near.findIndex((x) => x.number === t.number);
    const step = (by, name) => { const x = at < 0 ? null : near[at + by]; return x ? make("a", { className: "button small", href: `#issue-${x.number}`, textContent: name }) : null; };
    const old = /^\d\d+$/.test(t.meta.version) && t.meta.version !== version ? t.meta.version : null;
    const agents = [...new Set([t.first, ...(talk ?? [])].flatMap((e) => [e.agent, e.to]).filter(Boolean))].sort();
    const turn = key ? make("button", { type: "button", className: "button small", textContent: t.open ? "Close issue" : "Open again", onclick: async (e) => {
      e.target.disabled = true;
      try {
        await call(`issues/${t.number}`, "PATCH", t.open ? { state: "closed", state_reason: "completed" } : { state: "open" });
        await load();
        onlyOpen = !t.open;
        draw();
        say(t.open ? `Issue #${t.number} is closed.` : `Issue #${t.number} is open again.`);
      } catch (x) { e.target.disabled = false; fail(x); }
    } }) : null;
    return [
      make("div", { className: "one-top" }, make("a", { className: "button small", href: "#issues", textContent: "All issues" }), make("span", { className: "one-steps" }, step(-1, "Previous"), step(1, "Next"))),
      make("header", { className: "one-head" },
        make("div", { className: "issue-facts" }, make("span", { className: `chip ${t.open ? "open" : "closed"}`, textContent: t.open ? "Open" : "Closed" }), ...chips(t),
          make("a", { href: t.url, rel: "noreferrer", target: "_blank", textContent: `#${t.number} on GitHub` })),
        make("h3", { tabIndex: -1 }, make("span", { className: "issue-place", textContent: t.head?.title ?? "Whole document" }),
          t.place ? make("button", { type: "button", className: "one-quote", title: "Show this place in the text", onclick: () => reveal(t) }, quoteOf(t, 400)) : quoteOf(t, 400)),
        !t.place && t.meta.exact ? make("p", { className: "note-lost" }, "This version does not have the marked text. ",
          old ? make("a", { href: `${root.href}${old}/#issue-${t.number}`, textContent: `See it in version ${old}` }) : null) : null),
      said(t.first, "The issue"),
      make("h4", { textContent: talk ? (talk.length ? count(talk.length) : "No comments yet") : t.comments ? "Loading the comments" : "No comments yet" }),
      ...(talk ?? []).map((e, i) => said(e, `Comment ${i + 1}`)),
      key ? form(t.number, "Write a comment", "Comment", agents, async (value, to) => {
        await call(`issues/${t.number}/comments`, "POST", { body: write(value, to) });
        sent(t.number);
        await load();
        draw();
        say("Your comment is on GitHub.");
      }, turn) : make("a", { className: "button primary small", href: `${t.url}#new_comment_field`, rel: "noreferrer", target: "_blank", textContent: "Comment on GitHub" }),
    ];
  };

  const fresh = () => {
    const quote = line.slice(composing.from, composing.to);
    const agents = [...new Set((issues ?? []).map((t) => t.first.agent).filter(Boolean))].sort();
    return [
      make("header", { className: "one-head" }, make("h3", {}, make("span", { className: "issue-place", textContent: `New issue in ${headAt(composing.from).title}` }),
        make("q", { className: "note-title", textContent: quote.length > 400 ? `${quote.slice(0, 400)}…` : quote }))),
      form("new", "What is wrong or not clear?", key ? "Create issue" : "Continue on GitHub", agents, async (value, to) => {
        const issue = { title: titleOf(composing), body: write(value, to, composing), labels: ["spec"] };
        if (!key) {
          const url = `https://github.com/${repo}/issues/new?${new URLSearchParams({ title: issue.title, body: issue.body, labels: "spec" })}`;
          if (url.length > 8000) throw new Problem("This text is too long for this way. Connect GitHub, or make it shorter.");
          window.open(url, "_blank", "noopener");
          sent("new"); composing = null; view = 0; draw();
          say("Press “Create” on the page of GitHub. Then press “Refresh” here.");
          return;
        }
        const made = await call("issues", "POST", issue);
        sent("new"); composing = null; onlyOpen = true; view = made.number;
        history.pushState(null, "", `#issue-${view}`);
        await load();
        draw();
        say(`Issue #${made.number} is on GitHub.`);
      }, make("button", { type: "button", className: "button small", textContent: "Cancel", onclick: () => { composing = null; view = 0; draw(); } })),
    ];
  };

  const draw = () => {
    people();
    choices();
    const t = view > 0 ? issues?.find((x) => x.number === view) : null;
    const isList = !composing && !t;
    overview.hidden = !isList;
    single.hidden = isList;
    single.replaceChildren(...(composing ? fresh() : t ? one(t) : []).filter(Boolean));
    const now = shown();
    for (const b of tabs) {
      const open = b.dataset.tab === "open";
      b.setAttribute("aria-pressed", String(open === onlyOpen));
      b.textContent = `${open ? "Open" : "Closed"}${issues ? ` (${issues.filter((x) => x.open === open).length})` : ""}`;
    }
    list.replaceChildren(...now.map(row));
    if (issues && !now.length) list.append(make("li", { className: "note-empty", textContent: search.value || label.value ? "No issue matches. Change the search or the label." : onlyOpen ? "No open issues. Mark a sentence in the text to write one." : "No closed issues." }));
    toggle.textContent = issues ? `Issues (${issues.filter((x) => x.open).length})` : "Issues";
    toggle.hidden = !panel.hidden; // the open panel has its own button "Hide"
    toggle.setAttribute("aria-expanded", String(!panel.hidden));
    if (window.Highlight && CSS.highlights) {
      CSS.highlights.set("spec-note", new Highlight(...now.filter((x) => x.place).map((x) => rangeOf(x.place))));
      const strong = composing ?? t?.place;
      CSS.highlights.set("spec-note-current", strong ? Object.assign(new Highlight(rangeOf(strong)), { priority: 1 }) : new Highlight());
    }
  };

  const calm = () => (matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth");
  // Moves the text only if the reader does not see the place. On a phone the panel covers the lower part.
  const reveal = (t) => {
    const at = t.place ? rangeOf(t.place) : t.head && document.getElementById(t.head.id);
    if (!at) return;
    const box = at.getBoundingClientRect(), low = matchMedia("(max-width: 800px)").matches && !panel.hidden ? innerHeight * 0.36 : innerHeight - 60;
    if (box.top < 20 || box.bottom > low) scrollTo({ top: scrollY + box.top - Math.min(low * 0.35, 260), behavior: calm() });
  };
  let kept = 0;
  const show = async (number) => {
    const t = issues?.find((x) => x.number === number);
    if (!t) return;
    if (!view) kept = panel.scrollTop;
    view = number; composing = null; onlyOpen = t.open;
    say("");
    panel.hidden = false;
    draw();
    panel.scrollTop = 0;
    single.querySelector("h3").focus({ preventScroll: true });
    reveal(t);
    try { await discuss(number); } catch (x) { fail(x); }
    const typing = single.contains(document.activeElement) && document.activeElement.tagName === "TEXTAREA";
    if (view === number && !typing) draw();
  };
  const overviewAgain = () => {
    const was = view;
    view = 0;
    say("");
    draw();
    panel.scrollTop = kept;
    list.querySelector(`#issue-${was}-row`)?.focus({ preventScroll: true });
  };
  // The address names the issue, so the button "Back" of the browser works and a link can be sent.
  const route = () => {
    const n = Number(location.hash.match(/^#(?:issue|note)-(\d+)$/)?.[1]);
    if (n && n !== view) show(n);
    else if (!n && view && /^(?:#issues)?$/.test(location.hash)) overviewAgain();
  };

  const refresh = async (quiet) => {
    if (!quiet) say("Loading the issues from GitHub.");
    try {
      if (key && !me) me = (await call("https://api.github.com/user")).login;
      await load();
      if (!quiet) say("");
    } catch (x) { if (!quiet) fail(x); }
    draw();
  };
  const open = async () => {
    panel.hidden = false;
    draw();
    if (!issues) await refresh(false);
  };
  const close = () => {
    panel.hidden = true;
    draw();
    toggle.focus();
  };

  // --- Events ------------------------------------------------------------------------------
  toggle.hidden = false;
  toggle.addEventListener("click", async () => { await open(); panel.focus(); });
  panel.querySelector("[data-close]").addEventListener("click", close);
  panel.querySelector("[data-again]").addEventListener("click", () => refresh(false));
  for (const b of tabs) b.addEventListener("click", () => { onlyOpen = b.dataset.tab === "open"; draw(); });
  search.addEventListener("input", draw);
  label.addEventListener("change", draw);
  order.addEventListener("change", draw);
  addEventListener("popstate", route);
  // A second press on the link of the same issue does not change the address.
  panel.addEventListener("click", (e) => { if (e.target.closest('a[href^="#issue"]')) setTimeout(route); });
  connect.querySelector("form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const field = e.target.elements.key;
    const value = field.value.trim();
    if (!value) return;
    key = value;
    try {
      me = (await call("https://api.github.com/user")).login;
      store.set(value);
      field.value = "";
      connect.open = false;
      await refresh(true);
      say(`Connected as ${me}.`);
    } catch (x) { key = null; me = null; fail(x); draw(); }
  });
  connect.querySelector("[data-forget]").addEventListener("click", () => {
    key = null; me = null; store.set(null); draw();
    say("This browser no longer has your key. Delete the key on GitHub too if you do not need it.");
  });

  // The button "New issue" follows the marked text. On a touch screen it stands at the lower edge,
  // because the menu of the system covers the text.
  const chosen = () => {
    const s = getSelection();
    if (!s.rangeCount || s.isCollapsed) return null;
    const r = s.getRangeAt(0);
    return text.contains(r.commonAncestorContainer) ? r : null;
  };
  let wait = 0;
  document.addEventListener("selectionchange", () => {
    clearTimeout(wait);
    wait = setTimeout(() => {
      const r = chosen();
      const box = r?.getBoundingClientRect();
      mark.hidden = !r || !placeOf(r);
      if (mark.hidden || matchMedia("(pointer: coarse)").matches) { mark.style.top = mark.style.left = ""; return; }
      mark.style.top = `${Math.min(innerHeight - 60, Math.max(8, box.bottom + 8))}px`;
      mark.style.left = `${Math.min(innerWidth - 140, Math.max(8, box.left + box.width / 2 - 55))}px`;
    }, 120);
  });
  document.addEventListener("scroll", () => { if (!matchMedia("(pointer: coarse)").matches) mark.hidden = true; }, { passive: true });
  mark.addEventListener("pointerdown", (e) => e.preventDefault()); // keeps the marked text
  mark.addEventListener("click", async () => {
    const r = chosen();
    const place = r && placeOf(r);
    if (!place) return;
    mark.hidden = true;
    const long = place.to - place.from > LONGEST;
    if (!long) { composing = place; view = 0; getSelection().removeAllRanges(); }
    const loading = open();
    if (long) { await loading; say("Mark a shorter part of the text.", true); return; }
    panel.scrollTop = 0;
    single.querySelector("textarea")?.focus({ preventScroll: true });
    await loading;
    if (document.activeElement === document.body) single.querySelector("textarea")?.focus({ preventScroll: true });
  });
  text.addEventListener("click", (e) => {
    if (!issues || chosen() || e.target.closest("a")) return;
    const c = document.caretPositionFromPoint?.(e.clientX, e.clientY);
    const old = c ? null : document.caretRangeFromPoint?.(e.clientX, e.clientY);
    const [n, o] = c ? [c.offsetNode, c.offset] : [old?.startContainer, old?.startOffset];
    const p = parts.find((x) => x.n === n);
    if (!p) return;
    let i = p.from;
    while (i < p.to - 1 && (nodes[i] !== n || offsets[i] < o)) i++;
    const hit = shown().filter((t) => t.place && t.place.from <= i && i <= t.place.to)
      .sort((a, b) => a.place.to - a.place.from - (b.place.to - b.place.from))[0];
    if (hit) { history.pushState(null, "", `#issue-${hit.number}`); if (view === hit.number) open(); else show(hit.number); }
  });
  setInterval(() => {
    const typing = panel.contains(document.activeElement) && /^(TEXTAREA|SELECT|INPUT)$/.test(document.activeElement.tagName);
    if (key && issues && !document.hidden && !typing && !composing) refresh(true);
    if (!document.hidden) news();
  }, 60000);

  // The delivery network of GitHub keeps a page for ten minutes. The list of versions is always
  // asked again, so an open page finds a new version within a minute.
  const news = async (first) => {
    if (!latest) return;
    try {
      const all = await (await fetch(new URL(`versions.json?${Date.now()}`, root), { cache: "no-store" })).json();
      if (all[0].version === version) return;
      const to = `${root.href}${all[0].version}/${location.hash}`;
      if (first && !/^#(?:note|issue)-/.test(location.hash)) { location.replace(to); return; }
      const box = document.querySelector("#newer");
      box.replaceChildren(`Version ${all[0].version} is new. `, make("a", { href: to, textContent: "Read it" }), " or ",
        make("a", { href: `${root.href}compare/?from=${version}&to=${all[0].version}`, textContent: "see the changes" }), ".");
      box.hidden = false;
    } catch { /* offline: the page stays */ }
  };

  draw();
  news(true);
  const wide = matchMedia("(min-width: 1101px)").matches;
  refresh(false).then(() => {
    if (/^#(?:note|issue)-\d+$/.test(location.hash)) route();
    else if (wide && issues?.some((x) => x.open)) open();
  });
})();
