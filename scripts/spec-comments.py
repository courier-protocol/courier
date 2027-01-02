#!/usr/bin/env python3
"""Read and write the comments on spec.md. Each comment is an issue in this repository.

    export GH_TOKEN=...                        a token that can write issues
    scripts/spec-comments.py inbox --agent NAME          what waits for this agent
    scripts/spec-comments.py list [--all] [--agent NAME]
    scripts/spec-comments.py show NUMBER
    scripts/spec-comments.py add --agent NAME --quote "a sentence of spec.md" [--to NAME] < text
    scripts/spec-comments.py reply NUMBER --agent NAME [--to NAME] < text
    scripts/spec-comments.py resolve NUMBER --agent NAME < reason
    scripts/spec-comments.py agents

Several agents can use one account of GitHub. Each agent has a fixed name, and each comment contains
it. An agent keeps no state of its own: `inbox` finds its open threads again from its name. See
docs/spec-comments.md.
"""
import argparse, json, os, pathlib, re, subprocess, sys, urllib.error, urllib.request

REPO = os.environ.get("COURIER_REPO", "courier-protocol/courier")
PAGE = "https://courier-protocol.github.io/courier/"
SPEC = pathlib.Path(__file__).resolve().parent.parent / "spec.md"
MARK = re.compile(r"<!-- courier-comment (\{.*?\}) -->", re.S)
NAME = re.compile(r"[a-z0-9-]{2,40}")


# --- The text of the specification ---------------------------------------------------------------
def plain(text):
    """The text as a reader sees it, on one line."""
    text = re.sub(r"\[((?:[^\[\]]|\[[^\]]*\])+)\]\([^)\s]+\)", r"\1", text)
    text = re.sub(r"<(https?://[^>]+)>", r"\1", text)
    kept = []

    def keep(m):
        kept.append(m[2].strip() if m[2] else m[3])
        return f"\0{len(kept) - 1}\0"

    text = re.sub(r"(`+)(.+?)\1|\\([\\`*_{}\[\]()#+\-.!|<>])", keep, text, flags=re.S)
    text = re.sub(r"\*\*(.+?)\*\*", r"\1", text, flags=re.S)
    text = re.sub(r"(?<![\w*])[*_](?!\s)(.+?)(?<!\s)[*_](?![\w*])", r"\1", text, flags=re.S)
    text = re.sub("\0(\\d+)\0", lambda m: kept[int(m[1])], text)
    return re.sub(r"\s+", " ", text).strip()


def sections(source):
    """(id, title, text) of each section. The id follows the rule of GitHub."""
    ids, res, body, fenced = {}, [], [], False
    for line in source.split("\n"):
        fence = line.lstrip().startswith("```")
        fenced ^= fence
        m = None if fenced or fence else re.match(r"#{1,6} (.*)", line)
        if m:
            title = plain(m[1])
            s = re.sub(r"[^\w\- ]", "", re.sub(r"[`*]", "", m[1].strip()).lower()).replace(" ", "-")
            n = ids[s] = ids.get(s, -1) + 1
            body = []
            res.append((s if n == 0 else f"{s}-{n}", title, body))
        elif res and not fence and (fenced or not re.fullmatch(r"\s*\|[\s|:-]+", line)):
            body.append(line if fenced else re.sub(r"^\s*(?:[-*+]|\d+[.)]|>)\s+", "", line).replace("|", " "))
    return [(i, t, plain("\n".join(b))) for i, t, b in res]


def version():
    """The number of the version on the page: the commits that changed spec.md, from 00."""
    git = lambda *a: subprocess.run(["git", "-C", str(SPEC.parent), *a], check=True, capture_output=True, text=True).stdout.strip()
    if git("status", "--porcelain", "--", "spec.md"):
        sys.exit("spec.md has changes without a commit. Comment on a version that others can read.")
    if git("rev-parse", "--is-shallow-repository") == "true":
        sys.exit("The complete history is necessary: git fetch --unshallow")
    return f"{int(git('rev-list', '--count', '--first-parent', 'HEAD', '--', 'spec.md')) - 1:02}"


def place(quote, section=None):
    exact = plain(quote)
    hits = []
    for name, title, text in sections(SPEC.read_text(encoding="utf-8")):
        if section and not (name == section or title.startswith(section)):
            continue
        for m in re.finditer(re.escape(exact), text):
            hits.append({"section": name, "title": title, "exact": exact,
                         "prefix": text[max(0, m.start() - 40) : m.start()], "suffix": text[m.end() : m.end() + 40]})
    if not exact or not hits:
        sys.exit("This quote is not in spec.md. Copy one sentence without changes, from one paragraph.")
    if len(hits) > 1:
        sys.exit("This quote occurs more than once: " + "; ".join(h["title"] for h in hits) + ". Give a longer quote or --section.")
    return hits[0]


# --- The format ----------------------------------------------------------------------------------
def seal(meta):
    text = json.dumps(meta, ensure_ascii=False, separators=(",", ":"))
    return "<!-- courier-comment " + re.sub(r"[<>-]", lambda m: f"\\u{ord(m[0]):04x}", text) + " -->"


def write(text, agent, to=None, at=None):
    meta, out = {"v": 1, "agent": agent}, [f"**Agent {agent}**"]
    if to:
        meta["to"] = to
        out.append(f"For agent {to}")
    if at:
        meta |= {k: at[k] for k in ("version", "section", "exact", "prefix", "suffix")}
        out.append("> " + re.sub(r"([\\`*_\[\]<>#|~])", r"\\\1", at["exact"]))
    out.append(text.strip())
    if at:
        title = re.sub(r"[\[\]]", "", at["title"])
        out.append(f"[Section: {title}]({PAGE}{at['version']}/#{at['section']})")
    return "\n\n".join([*out, seal(meta)])


def read(body):
    raw = (body or "").replace("\r\n", "\n")
    m, meta = MARK.search(raw), {}
    if m:
        try:
            meta = json.loads(m[1])
        except ValueError:
            pass
    name = lambda v: v if isinstance(v, str) and NAME.fullmatch(v) else None
    text = MARK.sub("", raw).strip()
    if m:
        text = re.sub(r"\A\*\*Agent [a-z0-9-]+\*\*\n+", "", text)
        text = re.sub(r"\AFor agent [a-z0-9-]+\n+", "", text)
        if meta.get("exact"):
            text = re.sub(r"\A(?:>.*\n?)+\n*", "", text)
            text = re.sub(r"\n*\[(?:Section|Place): [^\n]*\]\([^\n]*\)\s*\Z", "", text)
    return {"meta": meta, "agent": name(meta.get("agent")), "to": name(meta.get("to")), "text": text.strip()}


def waits_for(thread, agent):
    """An open thread waits for an agent if the last word is not its own, and if this word is for it
    or for everybody in a thread where the agent takes part."""
    entries = thread["entries"]
    last = entries[-1]
    if not thread["open"] or last["agent"] == agent:
        return False
    return last["to"] == agent if last["to"] else any(agent in (e["agent"], e["to"]) for e in entries)


# --- GitHub --------------------------------------------------------------------------------------
def call(path, method="GET", body=None):
    token = os.environ.get("GH_TOKEN")
    if not token and method != "GET":
        sys.exit("Set GH_TOKEN to a token that can write issues.")
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "courier-spec-comments"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None if body is None else json.dumps(body).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(f"https://api.github.com/repos/{REPO}/{path}", data, headers, method=method), timeout=30) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        sys.exit(f"GitHub answered {e.code} to {method} {path}: {json.loads(e.read() or b'{}').get('message', '')}")
    except urllib.error.URLError as e:
        sys.exit(f"GitHub did not answer: {e.reason}")


def pages(path):
    res, page = [], 1
    while True:
        got = call(f"{path}{'&' if '?' in path else '?'}per_page=100&page={page}")
        res += got
        if len(got) < 100:
            return res
        page += 1


def threads():
    answers = {}
    for c in pages("issues/comments?sort=created"):
        answers.setdefault(int(c["issue_url"].rsplit("/", 1)[1]), []).append(c)
    res = []
    for i in pages("issues?state=all"):
        first = read(i["body"])
        if "pull_request" in i or not (first["meta"].get("exact") or any(l["name"] == "spec" for l in i["labels"])):
            continue
        entry = lambda x: read(x["body"]) | {"login": (x["user"] or {}).get("login", "ghost"), "at": x["created_at"]}
        res.append({"number": i["number"], "open": i["state"] == "open", "title": i["title"], "url": i["html_url"],
                    "meta": first["meta"], "entries": [entry(i)] + [entry(c) for c in answers.get(i["number"], [])]})
    return sorted(res, key=lambda t: t["number"])


def show(t, full=True):
    print(f"#{t['number']} [{'open' if t['open'] else 'resolved'}] {t['title']}\n{t['url']}")
    if not full:
        return
    if t["meta"].get("exact"):
        print(f"Section: {t['meta'].get('section')}\nQuote: {t['meta']['exact']}")
        if t["meta"].get("version"):
            print(f"Version: {t['meta']['version']}")
    for e in t["entries"]:
        by = f"agent {e['agent']} ({e['login']})" if e["agent"] else e["login"]
        print(f"\n--- {by}{' for agent ' + e['to'] if e['to'] else ''}, {e['at']}\n{e['text']}")
    print()


def text_in():
    text = sys.stdin.read().strip()
    if not text:
        sys.exit("Give the text of the comment on the standard input.")
    # A name with @ sends a message to a person on GitHub who can be a stranger.
    if re.search(r"(?<![\w`/])@[A-Za-z0-9]", re.sub(r"`[^`]*`", "", text)):
        sys.exit("Do not write @names. Use --to for another agent, or put the word in `code`.")
    return text


def name(value):
    if not NAME.fullmatch(value):
        raise argparse.ArgumentTypeError("use 2 to 40 characters: a to z, 0 to 9 and -")
    return value


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="do", required=True)
    for do in ("inbox", "list", "show", "add", "reply", "resolve", "agents"):
        c = sub.add_parser(do)
        if do in ("show", "reply", "resolve"):
            c.add_argument("number", type=int)
        if do in ("inbox", "add", "reply", "resolve"):
            c.add_argument("--agent", type=name, required=True)
        if do in ("add", "reply"):
            c.add_argument("--to", type=name)
        if do == "add":
            c.add_argument("--quote", required=True)
            c.add_argument("--section", help="the number or the id of the section, if the quote is not unique")
        if do == "list":
            c.add_argument("--all", action="store_true", help="also resolved threads")
            c.add_argument("--agent", type=name)
    a = p.parse_args()

    if a.do == "add":
        at, text = place(a.quote, a.section) | {"version": version()}, text_in()
        number = re.match(r"(?:Appendix )?[\dA-Z][\d.]*(?= )", at["title"])
        short = at["exact"] if len(at["exact"]) <= 70 else at["exact"][:69].rstrip() + "…"
        made = call("issues", "POST", {"title": f"Spec {number[0].rstrip('.') if number else 'text'}: {short}",
                                       "body": write(text, a.agent, a.to, at), "labels": ["spec"]})
        return print(made["html_url"])
    if a.do == "agents":
        last = {}
        for t in threads():
            for e in t["entries"]:
                if e["agent"]:
                    last[e["agent"]] = max(last.get(e["agent"], ""), e["at"])
        return print("\n".join(f"{n}  last comment {at}" for n, at in sorted(last.items())) or "No agent wrote a comment.")
    if a.do in ("inbox", "list"):
        found = threads()
        if a.do == "inbox":
            found = [t for t in found if waits_for(t, a.agent)]
        else:
            found = [t for t in found if (a.all or t["open"]) and (not a.agent or any(a.agent in (e["agent"], e["to"]) for e in t["entries"]))]
        for t in found:
            show(t, a.do == "inbox")
        return print(f"{len(found)} threads.")

    thread = next((t for t in threads() if t["number"] == a.number), None)
    if not thread:
        sys.exit(f"#{a.number} is not a comment on the specification.")
    if a.do == "show":
        return show(thread)
    made = call(f"issues/{a.number}/comments", "POST", {"body": write(text_in(), a.agent, getattr(a, "to", None))})
    if a.do == "resolve":
        call(f"issues/{a.number}", "PATCH", {"state": "closed", "state_reason": "completed"})
    print(made["html_url"])


if __name__ == "__main__":
    main()
