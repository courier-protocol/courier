#!/usr/bin/env python3
"""Makes the HTML of the specification from spec.md.

    scripts/spec-page.py spec.md [COMMIT]

It reads headings, paragraphs, lists, tables, fenced code and links. It stops at other Markdown.
COMMIT is the version that links to other files of the repository use. `scripts/build-site.py`
calls it for each version of the text.
"""
import html, re, sys

src = open(sys.argv[1], encoding="utf-8").read().split("\n")
ref = sys.argv[2] if len(sys.argv) > 2 else "main"
ids, places = {}, {}


def slug(text):
    # The rule of GitHub, so that the links inside of the document work on both sides.
    s = re.sub(r"[^\w\- ]", "", re.sub(r"[`*]", "", text).lower()).replace(" ", "-")
    n = ids.get(s, -1) + 1
    ids[s] = n
    return s if n == 0 else f"{s}-{n}"


def inline(text, linked=True):
    kept = []

    def keep(h):
        kept.append(h)
        return f"\0{len(kept) - 1}\0"

    def link(m):
        name, to = inline(m[1], False), m[2]
        if to.startswith("#"):
            return keep(f'<a href="{html.escape(to)}">{name}</a>')
        if not to.startswith("http"):
            to = f"https://github.com/courier-protocol/courier/blob/{ref}/{to}"
        return keep(f'<a href="{html.escape(to)}" rel="noreferrer">{name}</a>')

    text = re.sub(r"(`+)(.+?)\1", lambda m: keep(f"<code>{html.escape(m[2].strip())}</code>"), text)
    text = re.sub(r"<(https?://[^>]+)>", lambda m: link([None, m[1], m[1]]), text)
    text = re.sub(r"\[((?:[^\[\]]|\[[^\]]*\])+)\]\(([^)\s]+)\)", link, text)
    text = re.sub(r"\\([\\`*_{}\[\]()#+\-.!|<>])", lambda m: keep(html.escape(m[1])), text)
    # "Section 8.4" and "Appendix B" lead to their place, and "[RFC9528]" to the RFC.
    if linked:
        text = re.sub(r"(?<!\] )(?<!\]\n)\b(Sections? |Appendix )(\d+(?:\.\d+)*|[A-C](?:\.\d+)*)\b(?! of (?:RFC|\[))", lambda m: keep(f'<a href="#{places[m[2]]}">{m[0]}</a>') if m[2] in places else m[0], text)
        text = re.sub(r"\[RFC(\d+)\]", lambda m: keep(f'<a href="https://www.rfc-editor.org/rfc/rfc{m[1]}.html" rel="noreferrer">[RFC{m[1]}]</a>'), text)
    text = html.escape(text, quote=False)
    text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<![\w*])[*_](?!\s)(.+?)(?<!\s)[*_](?![\w*])", r"<em>\1</em>", text)
    words = "MUST NOT|MUST|REQUIRED|SHALL NOT|SHALL|SHOULD NOT|SHOULD|NOT RECOMMENDED|RECOMMENDED|MAY|OPTIONAL"
    text = re.sub(rf"\b({words})\b", r'<b>\1</b>', text)
    while "\0" in text:
        text = re.sub("\0(\\d+)\0", lambda m: kept[int(m[1])], text)
    return text


ITEM = re.compile(r"( *)([-*+]|\d+[.)])( +)(.*)")
START = re.compile(r"#{1,6} |```| *[-*+] | *\d+[.)] |\||>|<!--")


def cells(row):
    return [c.strip().replace(r"\|", "|") for c in re.split(r"(?<!\\)\|", row.strip().strip("|"))]


def blocks(lines):
    res, i = [], 0
    while i < len(lines):
        l = lines[i]
        if not l.strip():
            i += 1
        elif l.lstrip().startswith("```"):
            pad, j = len(l) - len(l.lstrip()), i + 1
            while not lines[j].lstrip().startswith("```"):
                j += 1
            code = "\n".join(x[pad:] if not x[:pad].strip() else x for x in lines[i + 1 : j])
            res.append(f'<pre tabindex="0"><code>{html.escape(code, quote=False)}</code></pre>')
            i = j + 1
        elif m := re.match(r"(#{1,6}) (.*)", l):
            text, level = m[2].strip().rstrip("#").strip(), len(m[1])
            name = slug(text)
            res.append(f'<h{level} id="{name}">{inline(text, False)}</h{level}>')
            i += 1
        elif l.lstrip().startswith("<!--"):
            while "-->" not in lines[i]:
                i += 1
            i += 1
        elif re.fullmatch(r" *(-{3,}|\*{3,}) *", l):
            i += 1
        elif l.lstrip().startswith("|"):
            j = i
            while j < len(lines) and lines[j].lstrip().startswith("|"):
                j += 1
            head, body = cells(lines[i]), [cells(x) for x in lines[i + 2 : j]]
            row = lambda c, t: "<tr>" + "".join(f"<{t}>{inline(x)}</{t}>" for x in c) + "</tr>"
            top = "".join(f'<th scope="col">{inline(x)}</th>' for x in head)
            top = f"<thead><tr>{top}</tr></thead>\n" if any(head) else ""
            res.append(f'<div class="wide" tabindex="0"><table>{top}<tbody>\n' + "\n".join(row(b, "td") for b in body) + "\n</tbody></table></div>")
            i = j
        elif m := ITEM.match(l):
            base, kind = len(m[1]), m[2][-1] in ".)"
            items, first = [], m[2]
            while i < len(lines) and (m := ITEM.match(lines[i])) and len(m[1]) == base and (m[2][-1] in ".)") == kind:
                pad = base + len(m[2]) + len(m[3])
                part, i = [m[4]], i + 1
                while i < len(lines):
                    x = lines[i]
                    if not x.strip():
                        nxt = next((y for y in lines[i:] if y.strip()), "")
                        if len(nxt) - len(nxt.lstrip()) < pad:
                            break
                    elif len(x) - len(x.lstrip()) < pad and START.match(x):
                        break
                    part.append(x[pad:] if not x[:pad].strip() else x.strip())
                    i += 1
                items.append(part)
                k = i
                while k < len(lines) and not lines[k].strip():
                    k += 1
                if k < len(lines) and (n := ITEM.match(lines[k])) and len(n[1]) == base:
                    i = k
            tag = "ol" if kind else "ul"
            start = f' start="{first[:-1]}"' if kind and first[:-1] != "1" else ""
            text = "\n".join("<li>" + re.sub(r"^<p>(.*?)</p>", r"\1", blocks(p), count=1, flags=re.S) + "</li>" for p in items)
            res.append(f"<{tag}{start}>\n{text}\n</{tag}>")
        elif l.lstrip().startswith(">"):
            j = i
            while j < len(lines) and lines[j].lstrip().startswith(">"):
                j += 1
            res.append("<blockquote>" + blocks([re.sub(r"^ *> ?", "", x) for x in lines[i:j]]) + "</blockquote>")
            i = j
        else:
            j = i + 1
            while j < len(lines) and lines[j].strip() and not START.match(lines[j]):
                j += 1
            part = [x.rstrip("\\") + ("\1" if x.endswith(("  ", "\\")) else "") for x in lines[i:j]]
            res.append("<p>" + inline("\n".join(x.strip(" ") for x in part)).replace("\1", "<br>") + "</p>")
            i = j
    return "\n".join(res)


# The first pass finds the places of the sections.
fenced = False
for line in src:
    fenced ^= line.lstrip().startswith("```")
    if not fenced and (m := re.match(r"#{1,6} (.*)", line)):
        name = slug(m[1].strip())
        if n := re.match(r"(?:Appendix )?(\d+(?:\.\d+)*|[A-C](?:\.\d+)*)\.? ", m[1]):
            places[n[1]] = name
ids.clear()
body = blocks(src)
missing = {m for m in re.findall(r'href="#([^"]+)"', body)} - set(re.findall(r' id="([^"]+)"', body))
print(body)
if missing:
    sys.exit(f"links to nothing: {sorted(missing)}")
