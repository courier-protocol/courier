"""Renders ../spec.md as courier-spec.html (one file) and courier-spec.pdf.

Needs: pip install markdown pillow, and Google Chrome for the PDF.
"""
import base64, html, io, os, re, subprocess
import markdown
from PIL import Image

H = os.path.dirname(os.path.abspath(__file__))
R = os.path.join(H, "..")
uri = lambda b, m: f"data:{m};base64," + base64.b64encode(b).decode()
font = lambda n: uri(open(f"{R}/brand/fonts/Homing-{n}.woff2", "rb").read(), "font/woff2")
im = Image.open(f"{R}/logo.png").convert("RGB").crop((60, 65, 430, 435)).resize((138, 138), Image.LANCZOS)
buf = io.BytesIO(); im.save(buf, "PNG", optimize=True)

src = open(f"{R}/spec.md").read()
start = src.index("\n## ")
front, text = src[:start], src[start:]
# the page has its own navigation
text = re.sub(r"\n## Table of Contents\n.*?(?=\n## )", "\n", text, flags=re.S)
meta = [(k, re.sub(r"\s+", " ", v).strip()) for k, v in re.findall(r"\*\*(.+?):\*\*(.*?)(?=\n\n|\Z)", front, re.S)]
body = markdown.markdown(text, extensions=["tables", "fenced_code", "sane_lists"])

ids, toc = {}, []


def heading(m):
    lvl, inner = int(m[1]), m[2]
    plain = html.unescape(re.sub("<[^>]+>", "", inner))
    n = re.match(r"(?:Appendix ([A-Z])|(\d+(?:\.\d+)*))\.", plain)
    key = (n[1] or n[2]) if n else None
    hid = "s-" + key.replace(".", "-").lower() if key else "h-" + re.sub(r"[^a-z0-9]+", "-", plain.lower()).strip("-")
    if key:
        ids[key] = hid
    if lvl <= 3:
        toc.append((lvl, hid, inner))
    return f'<h{lvl} id="{hid}">{inner}</h{lvl}>'


body = re.sub(r"<h([2-6])>(.*?)</h\1>", heading, body, flags=re.S)
# reference entries become link targets
refs = {}


def ref_target(m):
    rid = "ref-" + m[1].lower()
    refs[m[1]] = rid
    rest = m[2]
    rfc = re.fullmatch(r"RFC(\d+)", m[1])
    ext = f' <a href="https://www.rfc-editor.org/rfc/rfc{rfc[1]}">rfc-editor.org</a>' if rfc else ""
    return f'<li id="{rid}"><strong>[{m[1]}]</strong>{rest}{ext}</li>'


body = re.sub(r"<li>\s*(?:<p>)?<strong>\[([^\]]+)\]</strong>(.*?)(?:</p>\s*)?</li>", ref_target, body, flags=re.S)
unresolved = set()


def link_text(t):
    def foreign(before, after):
        # "[RFC9528] Section 5.4.3" and "Section 5 of [RFC1234]" name another document
        return re.search(r"\]\s*(?:Sections?|Appendix)?[\s\d.,and]*$", before) or re.match(r"\s+of\s+\[", after)

    out, pos = [], 0
    for m in re.finditer(r"(?<![\w.])(\d+\.\d+(?:\.\d+)?|(?<=Section )\d+|(?<=Section\n)\d+|(?<=Appendix )[A-Z])(?![\w%]|\.\d)|\[([A-Z][A-Za-z0-9-]+)\]", t):
        out.append(t[pos:m.start()])
        pos = m.end()
        if m[2]:
            out.append(f'<a href="#{refs[m[2]]}">[{m[2]}]</a>' if m[2] in refs else m[0])
            continue
        before = t[max(0, m.start() - 90):m.start()]
        named = re.search(r"(?:Sections?|Appendix)\s+(?:[\d.]+(?:,\s+|\s+and\s+|\s+to\s+|,\s+and\s+))*$", before)
        if not named or foreign(before[:named.start()] , t[m.end():m.end() + 12]):
            out.append(m[0])
        elif m[1] in ids:
            out.append(f'<a href="#{ids[m[1]]}">{m[1]}</a>')
        else:
            unresolved.add(m[1]); out.append(m[0])
    return "".join(out) + t[pos:]


# join text across <a>-free inline runs; skip code, headings and existing links
parts = re.split(r"(<pre>.*?</pre>|<code>.*?</code>|<h\d.*?</h\d>|<a .*?</a>|<[^>]+>)", body, flags=re.S)
body = "".join(p if p.startswith("<") else link_text(p) for p in parts)
body = re.sub(r"\b(MUST NOT|MUST|SHALL NOT|SHALL|SHOULD NOT|SHOULD|NOT RECOMMENDED|RECOMMENDED|REQUIRED|OPTIONAL|MAY)\b(?![^<]*</(?:code|pre|h\d)>)", r'<b class="k">\1</b>', body)
body = body.replace("<table>", '<div class="scroll"><table>').replace("</table>", "</table></div>")
nav = "".join(f'<a class="l{l}" href="#{i}">{t}</a>' for l, i, t in toc)
nav_print = "".join(f'<a class="l{l}" href="#{i}">{t}</a>' for l, i, t in toc if l <= 2)
version = dict(meta)
if version.get("Status"):
    version["Status"] = version["Status"][0].upper() + version["Status"][1:]
facts = "".join(f"<div><dt>{html.escape(k)}</dt><dd>{html.escape(v)}</dd></div>" for k, v in meta if k in ("Protocol version", "Intended status", "Date", "Author", "Licence"))
page = f'''<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Courier protocol specification</title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Hanken+Grotesk:ital,wght@0,400;0,600;0,700;1,400&family=JetBrains+Mono:wght@400&display=swap">
<style>
@font-face{{font-family:Homing;font-weight:400;src:url({font("Regular")}) format("woff2")}}@font-face{{font-family:Homing;font-weight:500;src:url({font("Medium")}) format("woff2")}}
:root{{color-scheme:light dark;--bg:light-dark(#fff,#0d1320);--ink:light-dark(#121a2b,#e6eef2);--soft:light-dark(#46546a,#a9b8c7);--teal:light-dark(#00747a,#4fdcdd);--mist:light-dark(#edf7f7,#15233a);--line:light-dark(#c9d6dc,#2c3f56)}}
:root[data-theme=light]{{color-scheme:light}}:root[data-theme=dark]{{color-scheme:dark}}
*{{box-sizing:border-box;min-width:0}}html{{scroll-padding-top:20px}}body{{margin:0;background:var(--bg);color:var(--ink);font:16px/1.6 "Hanken Grotesk",Arial,sans-serif;overflow-x:clip}}
h1,h2,h3,h4,h5,dt,.d{{font-family:Homing,"Hanken Grotesk",sans-serif;font-weight:500;letter-spacing:-.012em;line-height:1.15;text-wrap:balance}}
header{{background:#121a2b;color:#fff;padding:22px 28px 40px}}.top{{display:flex;gap:12px;align-items:center;font-size:21px}}.top img{{width:46px;border-radius:10px}}
h1{{font-size:clamp(38px,6vw,66px);letter-spacing:-.022em;line-height:1.04;margin:52px 0 18px}}header p{{max-width:66ch;font-size:18px;color:#d5e1e8;margin:0 0 26px}}
dl{{display:flex;flex-wrap:wrap;gap:14px 44px;margin:0}}dt{{color:#23cdcf;font-size:15px}}dd{{margin:3px 0 0}}
.g{{display:grid;grid-template-columns:300px minmax(0,1fr)}}nav{{position:sticky;top:0;height:100vh;overflow-y:auto;padding:26px 18px 40px 28px;border-right:1px solid var(--line);font-size:14px;line-height:1.35}}
nav a,.toc a{{display:block;color:var(--soft);text-decoration:none;padding:4px 0}}nav a:hover{{color:var(--teal)}}.l2{{color:var(--ink)!important;font-weight:600;margin-top:9px}}.l3{{padding-left:14px!important}}
main{{padding:34px 40px 90px;max-width:940px}}main>p,main>ul,main>ol{{max-width:72ch}}h2{{font-size:29px;margin:58px 0 16px;padding-top:20px;border-top:3px solid #23cdcf}}h2:first-child{{margin-top:0}}h3{{font-size:21px;margin:38px 0 10px}}h4{{font-size:18px;margin:26px 0 8px}}
a{{color:var(--teal);text-underline-offset:3px}}b.k{{font-weight:700;font-size:.93em}}li{{margin:5px 0}}
code,pre{{font-family:"JetBrains Mono",Menlo,monospace;font-size:13.5px}}code{{background:var(--mist);padding:1px 5px;border-radius:4px;overflow-wrap:anywhere}}pre{{background:var(--mist);padding:16px 18px;border-radius:8px;overflow-x:auto;line-height:1.5}}pre code{{background:none;padding:0;overflow-wrap:normal}}
.scroll{{overflow-x:auto;margin:18px 0}}table{{border-collapse:collapse;width:100%;font-size:14.5px;line-height:1.45}}th,td{{text-align:left;vertical-align:top;padding:8px 12px 8px 0;border-bottom:1px solid var(--line)}}th{{border-bottom:2px solid var(--ink)}}
:target{{background:var(--mist)}}.toc{{display:none}}
@media(max-width:900px){{.g{{grid-template-columns:1fr}}nav{{position:static;height:290px;border-right:0;border-bottom:1px solid var(--line);padding-inline:20px}}main{{padding:26px 20px 70px}}header{{padding-inline:20px}}h1{{margin-top:36px}}}}
@media print{{:root{{color-scheme:light}}@page{{size:A4;margin:17mm 0 16mm;@bottom-center{{content:counter(page);font:9pt "Hanken Grotesk",Arial;color:#46546a}}}}@page:first{{margin:0;@bottom-center{{content:""}}}}*{{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
nav{{display:none}}.g{{display:block}}header{{padding:16mm 18mm;height:128mm}}h1{{font-size:38pt;margin-top:26mm}}.toc{{display:block;columns:2;column-gap:12mm;padding:9mm 18mm 0;height:165mm;break-after:page;font-size:10.5pt}}.toc a{{break-inside:avoid;padding:1.2mm 0;margin:0!important}}
body{{font-size:9.8pt;line-height:1.46}}main{{padding:0 18mm;max-width:none}}main>p,main>ul,main>ol{{max-width:none}}h2{{font-size:17pt;margin:9mm 0 4mm;padding-top:4mm}}h3{{font-size:12.5pt;margin:6mm 0 2mm}}h4{{font-size:11pt}}h2,h3,h4,h5{{break-after:avoid}}
code,pre{{font-size:7.9pt}}pre{{padding:3mm;white-space:pre;overflow:hidden}}pre,tr,li{{break-inside:avoid}}pre.long{{break-inside:auto}}.scroll{{overflow:visible}}table{{font-size:8.7pt}}th,td{{padding:1.3mm 3mm 1.3mm 0}}main a{{text-decoration:none}}p{{orphans:3;widows:3}}}}
</style></head><body>
<header><div class="top"><img src="{uri(buf.getvalue(), "image/png")}" alt=""><span class="d">Courier</span></div><h1>Protocol specification</h1><p>{html.escape(version.get("Status", ""))}</p><dl>{facts}</dl></header>
<div class="toc">{nav_print}</div><div class="g"><nav aria-label="Contents">{nav}</nav><main>{body}</main></div></body></html>'''
page = re.sub(r"<pre>(?=(?:(?!</pre>).)*?(?:\n(?:(?!</pre>)[^\n])*){45})", '<pre class="long">', page, flags=re.S)
out = os.path.join(H, "courier-spec.html")
open(out, "w").write(page)
hrefs = set(re.findall(r'href="#([^"]+)"', page)); targets = set(re.findall(r'\bid="([^"]+)"', page))
print("links to sections and references:", len(re.findall(r'href="#', body)), "| broken:", sorted(hrefs - targets), "| unresolved sections:", sorted(unresolved))
print("reference tags without entry:", sorted(set(re.findall(r"(?<!>)\[([A-Z][A-Z]+[A-Z0-9-]*\d[A-Z0-9-]*)\](?!<)", body))))
subprocess.run(["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "--headless", "--disable-gpu", "--no-pdf-header-footer", "--virtual-time-budget=8000",
                "--print-to-pdf=" + os.path.join(H, "courier-spec.pdf"), "file://" + out], stderr=subprocess.DEVNULL, check=True, timeout=60)
