"""cbh kb — offline knowledge-base lookups for any agent harness.

The same three lookups PentAGI exposes to its agents as `kb_search`, `kb_read`
and `cve_lookup`, for harnesses that only have a shell (Claude Code, OpenCode,
Codex CLI, Hermes): skills say "kb_search, or `cbh kb search`" and work in both.

The corpus is the cyber_kb JSON Lines export (HackerOne disclosed reports,
Pentester Land write-ups, security blogs, CVE list + CISA KEV, Exploit-DB,
PoC-in-GitHub, nuclei templates, Sigma, ATT&CK, Atomic Red Team). `cbh kb
index` loads it once into a SQLite FTS5 file; every other command reads only
that file. Stdlib only.
"""
from __future__ import annotations

import gzip
import json
import os
import re
import sqlite3
import sys

DEFAULT_DB = os.environ.get(
    "CBH_KB_DB", os.path.join(os.path.expanduser("~"), ".cache", "cbh", "kb.sqlite"))
CVE_RX = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
COLUMNS = ("uid", "source", "kind", "title", "url", "published", "platforms",
           "tactics", "techniques", "cves", "tags", "body")


def _join(value):
    if isinstance(value, list):
        return " ".join(str(v) for v in value if v)
    return value or ""


def build_index(src: str, db_path: str = DEFAULT_DB, batch: int = 5000) -> int:
    """Load a cyber_kb JSON Lines export (.gz accepted) into an FTS5 database.

    Rebuilds from scratch into a temporary file and renames it over the old
    one, so a failed load never leaves a half-written index behind."""
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    tmp = db_path + ".tmp"
    if os.path.exists(tmp):
        os.remove(tmp)
    con = sqlite3.connect(tmp)
    con.execute("CREATE TABLE docs (" + ", ".join(f"{c} TEXT" for c in COLUMNS) + ")")
    con.execute("CREATE VIRTUAL TABLE docs_fts USING fts5(title, body, tags, "
                "content='docs', content_rowid='rowid', tokenize='porter unicode61')")
    opener = gzip.open if src.endswith(".gz") else open
    rows, n = [], 0
    with opener(src, "rt", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            d = json.loads(line)
            rows.append(tuple(_join(d.get(c if c != "body" else "text")) for c in COLUMNS))
            if len(rows) >= batch:
                n += _flush(con, rows)
    n += _flush(con, rows)
    con.execute("INSERT INTO docs_fts(rowid, title, body, tags) SELECT rowid, title, body, tags FROM docs")
    con.execute("CREATE INDEX docs_uid ON docs(uid)")
    con.execute("CREATE INDEX docs_url ON docs(url)")
    con.commit()
    con.close()
    os.replace(tmp, db_path)
    return n


def _flush(con, rows):
    con.executemany(f"INSERT INTO docs VALUES ({','.join('?' * len(COLUMNS))})", rows)
    n = len(rows)
    rows.clear()
    return n


def _connect(db_path):
    if not os.path.exists(db_path):
        raise SystemExit(f"no knowledge-base index at {db_path}: run `cbh kb index --from <cyber_kb.jsonl.gz>` "
                         "or set CBH_KB_DB")
    return sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)


def _fts_query(text, any_term=False):
    """Plain words become quoted terms, so user input never reaches FTS5's own
    query syntax (a stray `-` or `:` would otherwise be an error)."""
    terms = ['"' + t.replace('"', "") + '"' for t in re.findall(r"[\w.@/-]+", text)]
    return (" OR " if any_term else " ").join(terms)


def search(query, kind=None, source=None, limit=10, db_path=DEFAULT_DB):
    con = _connect(db_path)
    sql = ("SELECT d.uid, d.kind, d.source, d.title, d.url, d.tags, "
           "snippet(docs_fts, 1, '[', ']', ' … ', 24) "
           "FROM docs_fts JOIN docs d ON d.rowid = docs_fts.rowid WHERE docs_fts MATCH ?")
    args = [_fts_query(query)]
    if kind:
        sql += " AND d.kind = ?"
        args.append(kind)
    if source:
        sql += " AND d.source = ?"
        args.append(source)
    sql += " ORDER BY bm25(docs_fts, 5.0, 1.0, 2.0) LIMIT ?"
    args.append(limit)
    rows = con.execute(sql, args).fetchall()
    if not rows:
        # every term at once is often too strict for a long question: fall back
        # to any term, still ranked by relevance
        args[0] = _fts_query(query, any_term=True)
        rows = con.execute(sql, args).fetchall()
    con.close()
    return [dict(zip(("uid", "kind", "source", "title", "url", "tags", "snippet"), r)) for r in rows]


def read(ref, max_chars=20000, db_path=DEFAULT_DB):
    con = _connect(db_path)
    h1 = re.search(r"(?:hackerone\.com/reports/|^)(\d{3,})/?$", ref.strip())
    if h1:
        # one report sits in up to three feeds, with or without a scheme in its
        # url: serve the feed that carries the most text
        row = con.execute("SELECT " + ", ".join(COLUMNS) + " FROM docs WHERE url LIKE ? AND kind = 'report' "
                          "ORDER BY length(body) DESC LIMIT 1",
                          (f"%hackerone.com/reports/{h1.group(1)}",)).fetchone()
    else:
        row = con.execute("SELECT " + ", ".join(COLUMNS) + " FROM docs WHERE uid = ? OR url = ? LIMIT 1",
                          (ref, ref)).fetchone()
    con.close()
    if not row:
        return None
    doc = dict(zip(COLUMNS, row))
    if len(doc["body"]) > max_chars:
        doc["body"] = doc["body"][:max_chars] + f"\n… [truncated at {max_chars} chars]"
    return doc


def cve(cve_id, limit=15, db_path=DEFAULT_DB):
    """A CVE's own records (CVE list, KEV) first, then every other document
    that mentions it, most actionable first: exploits, nuclei templates, Sigma
    rules, reports, write-ups, technique pages, threat intel, related CVEs."""
    cve_id = cve_id.upper()
    if not CVE_RX.match(cve_id):
        raise SystemExit(f"not a CVE id: {cve_id}")
    con = _connect(db_path)
    own = con.execute("SELECT uid, kind, source, title, url, published, tags, substr(body, 1, 1500) FROM docs "
                      "WHERE kind = 'cve' AND (title LIKE ? OR cves LIKE ?)",
                      (f"%{cve_id}:%", f"%{cve_id}%")).fetchall()
    refs = con.execute("SELECT d.uid, d.kind, d.source, d.title, d.url, d.published, d.tags, '' "
                       "FROM docs_fts JOIN docs d ON d.rowid = docs_fts.rowid "
                       "WHERE docs_fts MATCH ? AND d.uid NOT IN (SELECT uid FROM docs WHERE kind = 'cve' "
                       "AND title LIKE ?) ORDER BY CASE d.kind WHEN 'exploit' THEN 0 WHEN 'template' THEN 1 "
                       "WHEN 'detection' THEN 2 WHEN 'report' THEN 3 WHEN 'writeup' THEN 4 WHEN 'technique' "
                       "THEN 5 WHEN 'threat_intel' THEN 6 ELSE 7 END, bm25(docs_fts) LIMIT ?",
                       (_fts_query(cve_id), f"%{cve_id}:%", limit)).fetchall()
    con.close()
    keys = ("uid", "kind", "source", "title", "url", "published", "tags", "body")
    return {"cve": cve_id, "records": [dict(zip(keys, r)) for r in own],
            "referenced_by": [dict(zip(keys, r)) for r in refs]}


def _print_hits(hits):
    for i, h in enumerate(hits, 1):
        print(f"{i:>2}. [{h['kind']}/{h['source']}] {h['title'][:110]}")
        print(f"    {h['url']}   uid={h['uid']}")
        if h.get("tags"):
            print(f"    tags: {h['tags'][:120]}")
        if h.get("snippet"):
            print("    " + " ".join(h["snippet"].split())[:300])


def cmd_kb(args) -> int:
    db = args.db or DEFAULT_DB
    if args.kb_command == "index":
        n = build_index(args.src, db)
        print(f"cbh kb: indexed {n} documents into {db}")
        return 0
    if args.kb_command == "search":
        hits = search(" ".join(args.query), args.kind, args.source, args.limit, db)
        if args.json:
            print(json.dumps(hits, indent=1))
        elif not hits:
            print("no matches")
        else:
            _print_hits(hits)
        return 0
    if args.kb_command == "read":
        doc = read(args.ref, args.max_chars, db)
        if not doc:
            print(f"not found: {args.ref}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(doc, indent=1))
        else:
            print(f"# {doc['title']}\n{doc['url']}\nkind={doc['kind']} source={doc['source']} "
                  f"published={doc['published']} tags={doc['tags']}\n")
            print(doc["body"])
        return 0
    if args.kb_command == "cve":
        res = cve(args.cve, args.limit, db)
        if args.json:
            print(json.dumps(res, indent=1))
            return 0
        if not res["records"] and not res["referenced_by"]:
            print(f"{res['cve']}: nothing in the knowledge base")
            return 1
        for r in res["records"]:
            print(f"[{r['source']}] {r['title']}\n  {r['url']}  published={r['published']}  tags={r['tags']}")
            print("  " + " ".join((r["body"] or "").split())[:600] + "\n")
        print(f"referenced by {len(res['referenced_by'])} document(s):")
        _print_hits(res["referenced_by"])
        return 0
    return 2


def add_parser(sub) -> None:
    p = sub.add_parser("kb", help="offline knowledge base: disclosed reports, CVEs, exploits, detections")
    p.add_argument("--db", help=f"index file (default {DEFAULT_DB}, or $CBH_KB_DB)")
    ks = p.add_subparsers(dest="kb_command", required=True)
    pi = ks.add_parser("index", help="build the search index from a cyber_kb JSON Lines export")
    pi.add_argument("--from", dest="src", required=True, help="cyber_kb.jsonl or .jsonl.gz")
    ps = ks.add_parser("search", help="full-text search, best match first")
    ps.add_argument("query", nargs="+")
    ps.add_argument("--kind", help="report, writeup, technique, cve, exploit, template, detection, "
                                   "emulation, threat_intel")
    ps.add_argument("--source", help="e.g. hackerone_hf, hackerone_fulltext, pentesterland_writeups, sigma")
    ps.add_argument("--limit", type=int, default=10)
    ps.add_argument("--json", action="store_true")
    pr = ks.add_parser("read", help="full text of one document by uid or url")
    pr.add_argument("ref")
    pr.add_argument("--max-chars", type=int, default=20000)
    pr.add_argument("--json", action="store_true")
    pc = ks.add_parser("cve", help="a CVE's records, then the exploits, templates and reports that mention it")
    pc.add_argument("cve")
    pc.add_argument("--limit", type=int, default=15)
    pc.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_kb)
