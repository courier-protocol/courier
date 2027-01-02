// Compares two versions of the specification in the browser. Both are pages of this site.
"use strict";
(async () => {
  const pick = document.querySelector("#pick"), said = document.querySelector("#said"), place = document.querySelector("#changes");
  const asked = new URLSearchParams(location.search);

  // The longest common part of two lists. Equal ends are cut first, so a small change is fast.
  const compare = (a, b, same = (x, y) => x === y) => {
    let head = 0, tail = 0;
    while (head < a.length && head < b.length && same(a[head], b[head])) head++;
    while (tail < a.length - head && tail < b.length - head && same(a.at(-1 - tail), b.at(-1 - tail))) tail++;
    const x = a.slice(head, a.length - tail), y = b.slice(head, b.length - tail), w = y.length + 1;
    const t = new Uint32Array((x.length + 1) * w);
    for (let i = x.length - 1; i >= 0; i--)
      for (let j = y.length - 1; j >= 0; j--)
        t[i * w + j] = same(x[i], y[j]) ? t[(i + 1) * w + j + 1] + 1 : Math.max(t[(i + 1) * w + j], t[i * w + j + 1]);
    const res = a.slice(0, head).map((v, i) => ["=", v, b[i]]);
    let i = 0, j = 0;
    while (i < x.length || j < y.length) {
      if (i < x.length && j < y.length && same(x[i], y[j])) res.push(["=", x[i++], y[j++]]);
      else if (j >= y.length || (i < x.length && t[(i + 1) * w + j] >= t[i * w + j + 1])) res.push(["-", x[i++]]);
      else res.push(["+", y[j++]]);
    }
    for (let k = tail; k > 0; k--) res.push(["=", a.at(-k), b.at(-k)]);
    return res;
  };

  // Lists and tables are compared by item and by row.
  const load = async (v) => {
    const r = await fetch(`../${v}/`);
    if (!r.ok) throw new Error(`version ${v}: ${r.status}`);
    const page = new DOMParser().parseFromString(await r.text(), "text/html");
    const res = [];
    let title = "";
    const add = (kind, e) => {
      const text = kind === "pre" ? e.textContent.trimEnd() : e.textContent.replace(/\s+/g, " ").trim();
      if (text) res.push({ kind, text, title });
    };
    const visit = (parent) => {
      for (const e of parent.children) {
        if (/^H[1-6]$/.test(e.tagName)) { title = e.textContent.trim(); add("h3", e); }
        else if (/^(UL|OL)$/.test(e.tagName)) visit(e);
        else if (e.tagName === "LI" && e.querySelector("ul, ol, pre, p")) {
          const own = e.cloneNode(true);
          own.querySelectorAll("ul, ol, pre, p").forEach((x) => x.remove());
          add("li", own); visit(e);
        } else if (e.tagName === "LI") add("li", e);
        else if (e.classList.contains("wide")) for (const row of e.querySelectorAll("tr")) add("p", { textContent: [...row.cells].map((c) => c.textContent.trim()).join(" | ") });
        else if (e.tagName === "BLOCKQUOTE") visit(e);
        else if (e.tagName === "PRE") add("pre", e);
        else if (e.tagName === "P") add("p", e);
      }
    };
    visit(page.querySelector(".rfc"));
    return res;
  };

  const make = (tag, text = "", name = "") => { const e = document.createElement(tag); e.textContent = text; if (name) e.className = name; return e; };
  const split = (s) => s.match(/\s+|[\w-]+|[^\w\s]/g) ?? [];
  const near = (a, b) => {
    if (a.kind !== b.kind) return 0;
    const only = (s) => (s.toLowerCase().match(/\w+/g) ?? []);
    const x = only(a.text), y = only(b.text), known = new Set(x);
    return (2 * y.filter((v) => known.has(v)).length) / (x.length + y.length || 1);
  };
  const mixed = (a, b) => {
    const e = make(b.kind === "li" ? "p" : b.kind);
    let last = null, sign = "";
    for (const [s, v, w] of compare(split(a.text), split(b.text))) {
      if (s !== sign || !last) { last = make(s === "=" ? "span" : s === "-" ? "del" : "ins"); e.append(last); sign = s; }
      last.textContent += s === "=" ? w : v;
    }
    return e;
  };
  const whole = (b, tag) => { const e = make(b.kind === "li" ? "p" : b.kind); e.append(make(tag, b.text)); return e; };

  try {
    const all = await (await fetch("../versions.json", { cache: "no-cache" })).json();
    const names = all.map((v) => v.version);
    for (const s of pick.querySelectorAll("select")) s.append(...names.map((n) => new Option(n)));
    const to = names.includes(asked.get("to")) ? asked.get("to") : names[0];
    const from = names.includes(asked.get("from")) ? asked.get("from") : names[names.indexOf(to) + 1] ?? to;
    pick.elements.from.value = from;
    pick.elements.to.value = to;
    document.title = `The Courier Protocol: changes from ${from} to ${to}`;
    if (from === to) { said.textContent = "Choose two different versions."; return; }
    const [a, b] = await Promise.all([load(from), load(to)]);
    const steps = compare(a, b, (x, y) => x.kind === y.kind && x.text === y.text);
    let title = null, count = 0;
    const show = (block, e) => {
      if (block.title !== title) { title = block.title; place.append(make("h2", title || "Start of the document")); }
      place.append(e);
      count++;
    };
    for (let i = 0; i < steps.length; ) {
      if (steps[i][0] === "=") { i++; continue; }
      const gone = [], come = [];
      for (; i < steps.length && steps[i][0] !== "="; i++) (steps[i][0] === "-" ? gone : come).push(steps[i][1]);
      // Each new block takes the old block that is nearest to it, in the same order.
      let from = 0;
      for (const n of come) {
        let best = -1, value = 0.5;
        for (let k = from; k < gone.length; k++) { const v = near(gone[k], n); if (v > value) { value = v; best = k; } }
        if (best < 0) { show(n, whole(n, "ins")); continue; }
        for (; from < best; from++) show(gone[from], whole(gone[from], "del"));
        show(n, mixed(gone[best], n));
        from = best + 1;
      }
      for (; from < gone.length; from++) show(gone[from], whole(gone[from], "del"));
    }
    said.textContent = count ? `${count} ${count === 1 ? "paragraph" : "paragraphs"} changed from version ${from} to version ${to}.` : `The text of version ${from} and version ${to} is the same.`;
    const lower = [from, to].sort(), between = all.filter((v) => v.version > lower[0] && v.version <= lower[1]);
    const steps_ = document.querySelector("#steps");
    for (const v of between.reverse()) { const p = make("p", `${v.version}: ${v.change}`); steps_.append(p); }
  } catch (e) {
    console.error(e);
    said.textContent = "The versions did not load. Check your network connection, then load the page again.";
  }
})();
