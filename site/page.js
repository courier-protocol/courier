// The page of the specification: comments, and the notice about a newer version. Each comment is an
// issue in this repository, and each answer is a comment of this issue. There is no other server:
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
  const who = panel.querySelector("[data-who]");
  const state = panel.querySelector("[data-state]");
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
  let threads = null;
  let composing = null;
  let current = null;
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
  const complete = (got, isIssue) => {
    const res = got.map((x) => {
      const own = written.get(x.url);
      if (own && x.updated_at >= own.updated_at) written.delete(x.url);
      return own && x.updated_at < own.updated_at ? own : x;
    });
    for (const own of written.values()) if (("issue_url" in own) !== isIssue && !res.some((x) => x.url === own.url)) res.push(own);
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
      throw new Problem("This key cannot write comments. Create a key with the permission “Issues: Read and write” for this repository.");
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
  const load = async () => {
    const lists = await Promise.all([all("issues?state=all"), all("issues/comments?sort=created")]);
    const issues = complete(lists[0], true), answers = complete(lists[1], false);
    const next = [];
    for (const i of issues) {
      if (i.pull_request) continue;
      const first = read(i.body);
      if (!first.meta.exact && !i.labels.some((l) => l.name === "spec")) continue;
      const entry = (x) => ({ ...read(x.body), login: x.user?.login ?? "ghost", at: x.created_at, url: x.html_url });
      next.push({
        number: i.number, open: i.state === "open", url: i.html_url, title: i.title, meta: first.meta, place: find(first.meta),
        entries: [entry(i), ...answers.filter((c) => c.issue_url.endsWith(`/issues/${i.number}`)).map(entry)],
      });
    }
    next.sort((a, b) => (a.place?.from ?? Infinity) - (b.place?.from ?? Infinity) || a.number - b.number);
    threads = next;
  };

  // --- The list ----------------------------------------------------------------------------
  const agents = () => [...new Set((threads ?? []).flatMap((t) => t.entries.flatMap((e) => [e.agent, e.to])).filter(Boolean))].sort();
  const say = (words, bad = false) => { status.textContent = words; status.classList.toggle("bad", bad); };
  const day = (iso) => new Date(iso).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
  const shown = () => {
    const w = who.value;
    return (threads ?? []).filter((t) => t.open === (state.value === "open") &&
      (!w || (w === "people" ? t.entries.some((e) => !e.agent) : t.entries.some((e) => `agent:${e.agent}` === w || `agent:${e.to}` === w))));
  };
  const words = (value) => {
    const p = make("div", { className: "note-text" });
    for (const [i, part] of value.split(/(`[^`\n]+`)/).entries()) p.append(i % 2 ? make("code", { textContent: part.slice(1, -1) }) : part);
    return p;
  };
  const people = () => {
    const kept = who.value;
    who.replaceChildren(new Option("Everybody", ""), new Option("People", "people"), ...agents().map((a) => new Option(`Agent ${a}`, `agent:${a}`)));
    who.value = kept;
    if (who.selectedIndex < 0) who.value = "";
    connect.querySelector("[data-off]").hidden = Boolean(key);
    connect.querySelector("[data-on]").hidden = !key;
    connect.querySelector("[data-name]").textContent = me ? `Connected as ${me}` : "Connected to GitHub";
  };
  const form = (id, name, send, cancel) => {
    const area = make("textarea", { rows: 4, value: drafts.get(id) ?? "", "aria-label": name });
    area.addEventListener("input", () => drafts.set(id, area.value));
    const to = make("select", { "aria-label": "For" }, new Option("For everybody", ""), ...agents().map((a) => new Option(`For agent ${a}`, a)));
    to.value = drafts.get(`${id}:to`) ?? "";
    to.addEventListener("change", () => drafts.set(`${id}:to`, to.value));
    const go = make("button", { type: "submit", className: "button primary small", textContent: key ? "Post" : "Continue on GitHub" });
    const f = make("form", { className: "note-form" }, area,
      make("div", { className: "note-actions" }, to, go, make("button", { type: "button", className: "button small", textContent: "Cancel", onclick: cancel })));
    area.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); f.requestSubmit(); }
    });
    f.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!area.value.trim()) { say("Write a comment first.", true); area.focus(); return; }
      go.disabled = true;
      try {
        await send(area.value, to.value);
        drafts.delete(id); drafts.delete(`${id}:to`);
      } catch (x) { fail(x); }
      go.disabled = false;
    });
    return f;
  };
  const fail = (x) => {
    if (!(x instanceof Problem)) console.error(x);
    say(x instanceof Problem ? x.message : "This did not work. Load the page again.", true);
  };
  const act = (work, done) => async () => {
    try { await work(); await load(); draw(); say(done); } catch (x) { fail(x); }
  };

  let answering = null;
  const card = (t) => {
    const quote = t.meta.exact ?? t.title;
    const h = t.place ? headAt(t.place.from) : heads.find((x) => x.id === t.meta.section);
    const c = make("li", { className: "note", id: `note-${t.number}` });
    c.classList.toggle("current", current === t.number);
    c.append(make("button", { type: "button", className: "note-quote", onclick: () => show(t.number, true) },
      make("span", { className: "note-place", textContent: h?.title ?? "Whole document" }), make("q", { textContent: quote.length > 180 ? `${quote.slice(0, 180)}…` : quote })));
    if (!t.place && t.meta.exact) {
      const old = /^\d\d+$/.test(t.meta.version) && t.meta.version !== version ? t.meta.version : null;
      c.append(make("p", { className: "note-lost" }, "This version does not have the marked text. ",
        old ? make("a", { href: `${root.href}${old}/#note-${t.number}`, textContent: `See it in version ${old}` }) : null));
    }
    for (const e of t.entries) {
      c.append(make("article", { className: "note-entry" },
        make("p", { className: "note-by" },
          e.agent ? make("strong", { className: "note-agent", textContent: e.agent }) : make("strong", { textContent: e.login }),
          e.agent ? make("span", { textContent: `agent of ${e.login}` }) : null,
          e.to ? make("span", { textContent: `for ${e.to}` }) : null,
          make("a", { href: e.url, rel: "noreferrer", textContent: day(e.at) })),
        words(e.text)));
    }
    if (answering === t.number) {
      c.append(form(`a${t.number}`, "Your answer", async (value, to) => {
        await call(`issues/${t.number}/comments`, "POST", { body: write(value, to) });
        answering = null;
        await load(); draw(); say("Your answer is on GitHub.");
      }, () => { answering = null; draw(); }));
    } else {
      c.append(make("div", { className: "note-actions" }, ...(key ? [
        make("button", { type: "button", className: "button small", textContent: "Answer", onclick: () => { answering = t.number; draw(); list.querySelector(`#note-${t.number} textarea`)?.focus(); } }),
        make("button", { type: "button", className: "button small", textContent: t.open ? "Resolve" : "Open again",
          onclick: act(() => call(`issues/${t.number}`, "PATCH", t.open ? { state: "closed", state_reason: "completed" } : { state: "open" }), t.open ? "Resolved." : "Open again.") }),
      ] : [make("a", { className: "button small", href: t.url, rel: "noreferrer", target: "_blank", textContent: "Answer on GitHub" })])));
    }
    return c;
  };

  const draw = () => {
    people();
    const now = shown();
    const cards = now.map(card);
    if (composing) {
      const quote = line.slice(composing.from, composing.to);
      const c = make("li", { className: "note current", id: "note-new" },
        make("p", { className: "note-quote" }, make("span", { className: "note-place", textContent: headAt(composing.from).title }), make("q", { textContent: quote.length > 300 ? `${quote.slice(0, 300)}…` : quote })),
        form("new", "Your comment", async (value, to) => {
          const issue = { title: titleOf(composing), body: write(value, to, composing), labels: ["spec"] };
          if (!key) {
            const to = `https://github.com/${repo}/issues/new?${new URLSearchParams({ title: issue.title, body: issue.body, labels: "spec" })}`;
            if (to.length > 8000) throw new Problem("This comment is too long for this way. Connect GitHub, or make it shorter.");
            window.open(to, "_blank", "noopener");
            say("Press “Create” on the page of GitHub. Then press “Load again” here.");
          } else {
            const made = await call("issues", "POST", issue);
            await load();
            current = made.number;
            say("Your comment is on GitHub.");
          }
          composing = null;
          state.value = "open";
          draw();
        }, () => { composing = null; draw(); }));
      cards.unshift(c);
    }
    list.replaceChildren(...cards);
    if (threads && !cards.length) list.append(make("li", { className: "note-empty", textContent: state.value === "open" ? "No open comments. Mark a sentence in the text to write one." : "No resolved comments." }));
    const n = (threads ?? []).filter((t) => t.open).length;
    toggle.textContent = threads ? `Comments (${n})` : "Comments";
    toggle.hidden = !panel.hidden; // the open panel has its own button "Close"
    toggle.setAttribute("aria-expanded", String(!panel.hidden));
    if (window.Highlight && CSS.highlights) {
      const visible = now;
      CSS.highlights.set("spec-note", new Highlight(...visible.filter((t) => t.place).map((t) => rangeOf(t.place))));
      const strong = composing ?? visible.find((t) => t.number === current)?.place;
      CSS.highlights.set("spec-note-current", strong ? Object.assign(new Highlight(rangeOf(strong)), { priority: 1 }) : new Highlight());
    }
  };

  const calm = () => (matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth");
  const show = (number, inText) => {
    current = number;
    draw();
    const t = threads.find((x) => x.number === number);
    if (inText) {
      const at = t.place ? rangeOf(t.place).startContainer.parentElement : document.getElementById(t.meta.section ?? "");
      at?.scrollIntoView({ block: "center", behavior: calm() });
      list.querySelector(`#note-${number} .note-quote`)?.focus({ preventScroll: true });
    } else {
      const c = list.querySelector(`#note-${number}`);
      if (c) panel.scrollTo({ top: c.offsetTop - 12, behavior: calm() });
    }
  };

  const refresh = async (quiet) => {
    if (!quiet) say("Loading comments from GitHub.");
    try {
      if (key && !me) me = (await call("https://api.github.com/user")).login;
      await load();
      if (!quiet) say("");
    } catch (x) { if (!quiet) fail(x); }
    draw();
  };
  const open = async () => {
    panel.hidden = false;
    main.classList.add("with-comments");
    draw();
    if (!threads) await refresh(false);
  };
  const close = () => {
    panel.hidden = true;
    main.classList.remove("with-comments");
    draw();
    toggle.focus();
  };

  // --- Events ------------------------------------------------------------------------------
  toggle.hidden = false;
  toggle.addEventListener("click", async () => { await open(); panel.focus(); });
  panel.querySelector("[data-close]").addEventListener("click", close);
  panel.querySelector("[data-again]").addEventListener("click", () => refresh(false));
  who.addEventListener("change", draw);
  state.addEventListener("change", draw);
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

  // The button "Comment" follows the marked text. On a touch screen it stands at the lower edge,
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
    if (!long) { composing = place; answering = null; getSelection().removeAllRanges(); }
    const loading = open();
    if (long) { await loading; say("Mark a shorter part of the text.", true); return; }
    panel.scrollTop = 0;
    list.querySelector("#note-new textarea")?.focus({ preventScroll: true });
    await loading;
    if (document.activeElement === document.body) list.querySelector("#note-new textarea")?.focus({ preventScroll: true });
  });
  text.addEventListener("click", (e) => {
    if (!threads || chosen() || e.target.closest("a")) return;
    const c = document.caretPositionFromPoint?.(e.clientX, e.clientY);
    const old = c ? null : document.caretRangeFromPoint?.(e.clientX, e.clientY);
    const [n, o] = c ? [c.offsetNode, c.offset] : [old?.startContainer, old?.startOffset];
    const p = parts.find((x) => x.n === n);
    if (!p) return;
    let i = p.from;
    while (i < p.to - 1 && (nodes[i] !== n || offsets[i] < o)) i++;
    const hit = shown().filter((t) => t.place && t.place.from <= i && i <= t.place.to)
      .sort((a, b) => a.place.to - a.place.from - (b.place.to - b.place.from))[0];
    if (hit) { if (panel.hidden) open(); show(hit.number, false); }
  });
  setInterval(() => {
    const typing = panel.contains(document.activeElement) && /^(TEXTAREA|SELECT|INPUT)$/.test(document.activeElement.tagName);
    if (key && threads && !document.hidden && !typing && !composing) refresh(true);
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
      if (first && !location.hash.startsWith("#note-")) { location.replace(to); return; }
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
    const n = Number(location.hash.match(/^#note-(\d+)$/)?.[1]);
    const t = threads?.find((x) => x.number === n);
    if (t) { state.value = t.open ? "open" : "closed"; open(); show(n, true); }
    else if (wide && threads?.some((x) => x.open)) open();
  });
})();
