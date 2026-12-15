#!/usr/bin/env python3
"""
harvest_kb.py — feed the disclosed-report pipeline from the offline knowledge base.

The COLLECT step for research/reports/, from a local corpus instead of the live
HackerOne GraphQL: writes one record per report to research/reports/raw/kb/ in
the exact shape harvest_h1.py writes (id, url, title, severity, bounty, cwe,
program, summary, body, source), so classify_reports.py, report_coverage.py and
draft_patterns.py run unchanged over ~15.5k HackerOne reports and ~6.5k
Pentester Land write-ups instead of a few hundred summaries.

`cwe` carries the HackerOne weakness label, which is what classify_reports.py
matches on. Bodies are kept only for the gitignored raw corpus; nothing here
writes into skills/ or docs/.

Usage:
  python3 research/kb/harvest_kb.py --kb /path/to/cyber_kb.jsonl.gz
  python3 research/kb/harvest_kb.py --kb ... --no-body       # metadata + summary only

Stdlib only. Network-free.
"""
import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import kb_common as K  # noqa: E402

RAW_DIR = os.path.join(K.REPO, "research", "reports", "raw", "kb")


def summary(text, limit=400):
    return " ".join((text or "").split())[:limit]


def h1_record(rec, keep_body):
    return {
        "id": rec["id"], "url": rec["url"], "title": rec["title"],
        "severity": rec["severity"] or None, "bounty": rec["bounty"] or None, "currency": "usd",
        "cwe": rec["weakness"] or None, "cve_ids": None, "votes": None,
        "program": rec["program"] or None, "reporter": None,
        "summary": summary(rec["body"]), "body": rec["body"] if keep_body and rec["full"] else "",
        "source": "kb:hackerone",
    }


def writeup_record(doc, keep_body):
    tags = K.split_tags(doc.get("tags"))
    rid = "pl-" + hashlib.sha1(doc["uid"].encode()).hexdigest()[:12]
    return {
        "id": rid, "url": doc.get("url"), "title": doc.get("title"),
        "severity": None, "bounty": None, "currency": None,
        "cwe": tags[0] if tags else None, "cve_ids": None, "votes": None,
        "program": None, "reporter": None,
        "summary": summary(doc.get("text")), "body": doc.get("text", "") if keep_body else "",
        "source": "kb:" + doc["source"],
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--kb", default=K.DEFAULT_KB, help="cyber_kb JSON Lines export (.gz accepted)")
    ap.add_argument("--out", default=RAW_DIR)
    ap.add_argument("--no-body", action="store_true", help="omit full bodies from the raw corpus")
    a = ap.parse_args(argv)

    h1_docs, writeups = [], []
    for doc in K.iter_kb(a.kb, kinds={"report"}):
        if doc["source"] in K.H1_SOURCES or K.H1_ID.search(doc.get("url") or ""):
            h1_docs.append(doc)
        elif doc["source"] == "pentesterland_writeups":
            writeups.append(doc)
    reports = K.merge_hackerone(h1_docs)

    os.makedirs(a.out, exist_ok=True)
    keep = not a.no_body
    for rec in reports.values():
        if not rec["title"]:
            continue
        with open(os.path.join(a.out, f"{rec['id']}.json"), "w", encoding="utf-8") as fh:
            json.dump(h1_record(rec, keep), fh, indent=1)
    for doc in writeups:
        rec = writeup_record(doc, keep)
        with open(os.path.join(a.out, f"{rec['id']}.json"), "w", encoding="utf-8") as fh:
            json.dump(rec, fh, indent=1)
    full = sum(1 for r in reports.values() if r["full"])
    print(f"harvest_kb: {len(reports)} HackerOne reports ({full} with full write-up) and "
          f"{len(writeups)} Pentester Land write-ups -> {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
