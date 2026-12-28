#!/usr/bin/env python3
"""Makes the website of the specification from the history of spec.md.

    scripts/build-site.py DIRECTORY

Each commit that changed spec.md is one version. The numbers start at 00, as the versions of an
Internet-Draft do. The first page is always the newest version. The directory contains only static
files. The workflow `pages.yml` calls this script after each push to main.
"""
import html, json, pathlib, re, shutil, subprocess, sys, tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
REPO = "courier-protocol/courier"


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True, text=True).stdout


def versions():
    if git("rev-parse", "--is-shallow-repository").strip() == "true":
        sys.exit("The complete history is necessary: git fetch --unshallow")
    res = []
    for line in git("log", "--reverse", "--first-parent", "--format=%H%x09%cs%x09%s", "HEAD", "--", "spec.md").splitlines():
        sha, day, subject = line.split("\t", 2)
        res.append({"version": f"{len(res):02}", "commit": sha, "date": day, "change": subject, "releases": []})
    for tag in git("tag", "--sort=creatordate", "--merged", "HEAD").split():
        last = git("log", "-1", "--first-parent", "--format=%H", tag, "--", "spec.md").strip()
        for v in res:
            if v["commit"] == last:
                v["releases"].append(tag.removeprefix("v"))
    return res


MONTHS = "January February March April May June July August September October November December".split()
day = lambda iso: f"{int(iso[8:])} {MONTHS[int(iso[5:7]) - 1]} {iso[:4]}"
esc = lambda s: html.escape(s, quote=True)


def fill(name, values):
    text = (ROOT / "site" / name).read_text(encoding="utf-8")
    return re.sub(r"\{\{(\w+)\}\}", lambda m: values[m[1]], text)


def record(all_, v, up):
    """The versions at the top of the document."""
    links = " ".join(
        f'<a href="{up}{x["version"]}/"{" aria-current=page" if x is v else ""} title="{esc(day(x["date"]) + ": " + x["change"])}">{x["version"]}</a>' for x in all_
    )
    before = all_[int(v["version"]) - 1] if int(v["version"]) else None
    newest = v is all_[-1]
    release = f' Release {", ".join(v["releases"])}.' if v["releases"] else ""
    rows = "\n".join(
        f'<tr><td><a href="{up}{x["version"]}/">{x["version"]}</a></td><td>{day(x["date"])}</td>'
        f'<td>{esc(x["change"])}{"".join(f" <span>{esc(r)}</span>" for r in x["releases"])}</td>'
        f'<td>{f"""<a href="{up}compare/?from={int(x["version"]) - 1:02}&amp;to={x["version"]}" aria-label="Changes in version {x["version"]}">Changes</a>""" if int(x["version"]) else ""}</td></tr>'
        for x in reversed(all_)
    )
    options = lambda chosen: "".join(f'<option{" selected" if x["version"] == chosen else ""}>{x["version"]}</option>' for x in reversed(all_))
    old = "" if newest else f'<p class="old">This is an old version. <a href="{up}">Read the current version {all_[-1]["version"]}</a>.</p>'
    return f"""<header class="record" aria-label="Versions">
{old}<p class="old" id="newer" role="status" hidden></p>
<nav aria-label="Versions" class="versions"><span>Versions:</span> {links}</nav>
<dl>
<div><dt>Document</dt><dd>courier-protocol-spec-{v["version"]}{" (current)" if newest else ""}</dd></div>
<div><dt>Date</dt><dd>{day(v["date"])}</dd></div>
<div><dt>Change</dt><dd>{esc(v["change"])}.{release}</dd></div>
<div><dt>Source</dt><dd><a href="https://github.com/{REPO}/blob/{v["commit"]}/spec.md">spec.md at {v["commit"][:7]}</a></dd></div>
</dl>
<form action="{up}compare/" class="compare"><label>Compare <select name="from">{options(before["version"] if before else v["version"])}</select></label> <label>with <select name="to">{options(v["version"])}</select></label> <button class="button small">Show changes</button>{f'<a class="button small" href="https://github.com/{REPO}/edit/main/spec.md">Edit the text</a>' if newest else ""}</form>
<details><summary>All {len(all_)} versions</summary><div class="wide" tabindex="0"><table><thead><tr><th scope="col">Version</th><th scope="col">Date</th><th scope="col">Change</th><th scope="col"><span class="hidden">Compare</span></th></tr></thead><tbody>
{rows}
</tbody></table></div></details>
</header>"""


def main():
    out = pathlib.Path(sys.argv[1])
    if out.exists() and any(out.iterdir()):
        sys.exit(f"{out} is not empty")
    out.mkdir(parents=True, exist_ok=True)
    all_ = versions()
    for f in ("page.js", "compare.js", "site.css", "icon.png"):
        shutil.copy(ROOT / "site" / f, out / f)
    shutil.copytree(ROOT / "site" / "fonts", out / "fonts")
    with tempfile.TemporaryDirectory() as tmp:
        source = pathlib.Path(tmp) / "spec.md"
        for v in all_:
            source.write_text(git("show", f"{v['commit']}:spec.md"), encoding="utf-8")
            made = subprocess.run([sys.executable, str(HERE / "spec-page.py"), str(source), v["commit"]], capture_output=True, text=True)
            newest = v is all_[-1]
            # An old version can have a broken link. It stays as it was.
            if made.returncode and (newest or "links to nothing" not in made.stderr):
                sys.exit(f"version {v['version']}: {made.stderr.strip()}")
            for at, up in [(out / v["version"], "../"), *([(out, "./")] if newest else [])]:
                at.mkdir(exist_ok=True)
                (at / "index.html").write_text(
                    fill("page.html", {"up": up, "version": v["version"], "latest": str(newest).lower(), "record": record(all_, v, up), "body": made.stdout,
                                       "robots": "" if newest and up == "./" else '<meta name="robots" content="noindex">'}), encoding="utf-8")
    (out / "compare").mkdir()
    (out / "compare" / "index.html").write_text(fill("compare.html", {"up": "../"}), encoding="utf-8")
    (out / "versions.json").write_text(json.dumps(all_[::-1], ensure_ascii=False), encoding="utf-8")
    print(f"{len(all_)} versions, the newest is {all_[-1]['version']} ({all_[-1]['commit'][:7]})")


main()
