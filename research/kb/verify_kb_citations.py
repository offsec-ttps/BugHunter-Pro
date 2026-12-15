#!/usr/bin/env python3
"""
verify_kb_citations.py — every cited HackerOne report must exist in the knowledge base.

The VERIFY step for skills grounded on the knowledge base. For each skill it collects the
hackerone.com/reports/<id> URLs cited in skills/<name>/SKILL.md, skills/<name>/references/
and docs/disclosed-reports/<name>.md, then checks:

  missing  — the id is not in the corpus (a typo or an invented citation): error
  weak     — the report exists but neither its weakness label nor its title matches the
             skill's profile; read it and confirm the citation is deliberate (cross-cutting
             skills cite across classes, so they report `weak` as information only)

Complements research/reports/verify_citations.py, which checks the live public subject
of each cited report; this check is offline and runs over the whole corpus in seconds.

Usage:
  python3 research/kb/verify_kb_citations.py --kb cyber_kb.jsonl.gz            # every skill with a profile
  python3 research/kb/verify_kb_citations.py --kb ... --skill hunt-app-dos

Exit status 1 when any citation is missing. Stdlib only. Network-free.
"""
import argparse
import glob
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import kb_common as K  # noqa: E402

SKILLS = os.path.join(K.REPO, "skills")
DISCLOSED = os.path.join(K.REPO, "docs", "disclosed-reports")
CITE = re.compile(r"hackerone\.com/reports/(\d+)")


def cited_ids(skill):
    files = [os.path.join(SKILLS, skill, "SKILL.md"), os.path.join(DISCLOSED, f"{skill}.md")]
    files += glob.glob(os.path.join(SKILLS, skill, "references", "*.md"))
    ids = set()
    for f in files:
        if os.path.exists(f):
            with open(f, encoding="utf-8") as fh:
                ids.update(CITE.findall(fh.read()))
    return ids


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--kb", default=K.DEFAULT_KB)
    ap.add_argument("--skill", action="append", default=[])
    a = ap.parse_args(argv)
    names = a.skill or sorted(n for n in K.PROFILES if os.path.isdir(os.path.join(SKILLS, n)))
    reports = K.merge_hackerone(d for d in K.iter_kb(a.kb, kinds={"report"})
                                if d["source"] in K.H1_SOURCES or K.H1_ID.search(d.get("url") or ""))
    missing_total = 0
    for name in names:
        p = K.compile_profile(name)
        cross_cutting = bool(p.get("mode"))
        ids = cited_ids(name)
        missing = sorted(i for i in ids if i not in reports)
        weak = [] if cross_cutting else sorted(
            i for i in ids if i in reports and not K.matches_report(p, reports[i]))
        missing_total += len(missing)
        status = "FAIL" if missing else "ok"
        print(f"{status:4} {name}: {len(ids)} cited, {len(missing)} missing, {len(weak)} weak")
        for i in missing:
            print(f"     missing  https://hackerone.com/reports/{i}")
        for i in weak:
            r = reports[i]
            print(f"     weak     https://hackerone.com/reports/{i} — {r['weakness'] or '—'} — {r['title'][:90]}")
    return 1 if missing_total else 0


if __name__ == "__main__":
    sys.exit(main())
