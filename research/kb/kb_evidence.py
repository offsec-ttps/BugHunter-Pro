#!/usr/bin/env python3
"""
kb_evidence.py — build a curation evidence pack for a skill from the knowledge base.

The DRAFT step for skills grounded on the offline knowledge base. For one skill
profile (kb_common.PROFILES) it gathers, in one pass over the corpus:

  - the HackerOne reports of the class, ranked (full write-up, bounty, severity),
    with their Steps / Impact / Root cause / Fix sections cut out;
  - Pentester Land write-ups, technique pages and blog posts on the class;
  - the CVE count per CWE, the CISA KEV entries of those CWEs, and how many
    have a public exploit or a nuclei template;
  - Sigma rules and Atomic Red Team tests for the class's ATT&CK techniques.

Cross-cutting profiles (`mode`) aggregate over every report instead: fix
sections per weakness (remediation), Sigma/Atomic coverage (detection),
fix-bypass reports (retest), KEV x exploit x template overlap (cve), corpus
shape (kb), threat-intel technique frequency (emulation).

Packs are written to research/kb/packs/ (gitignored): they quote report text
verbatim so the curator can read it. Skills distill and cite; they never copy.

Usage:
  python3 research/kb/kb_evidence.py --kb cyber_kb.jsonl.gz --skill hunt-app-dos
  python3 research/kb/kb_evidence.py --kb cyber_kb.jsonl.gz --all
  python3 research/kb/kb_evidence.py --list

Stdlib only. Network-free.
"""
import argparse
import collections
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import kb_common as K  # noqa: E402

PACKS = os.path.join(HERE, "packs")
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
FIX_BYPASS = re.compile(
    r"(bypass(es|ing)? (of )?(the )?(previous |prior |earlier |recent )?(fix|patch|mitigation))|"
    r"(incomplete|insufficient|partial) (fix|patch)|fix (was|is) (incomplete|insufficient)|"
    r"(regression|re-?introduced)|still (vulnerable|exploitable|possible)", re.I)


class Corpus:
    """One streaming pass, keeping only what the requested profiles need."""

    def __init__(self, path, profiles):
        self.profiles = profiles
        self.h1_docs, self.other_reports = [], []
        self.refs = collections.defaultdict(list)
        self.sigma, self.atomic, self.intel, self.templates = [], [], [], []
        self.cve_cwe = {}
        self.kev = []
        self.exploit_cves = collections.Counter()
        self.template_cves = set()
        self.kind_source = collections.Counter()
        wanted_cwe = set().union(*(p["cwe"] for p in profiles.values())) if profiles else set()
        cve_mode = any(p.get("mode") == "cve" for p in profiles.values())
        for d in K.iter_kb(path):
            kind, src = d.get("kind"), d.get("source")
            self.kind_source[(kind, src)] += 1
            if kind == "report":
                if src in K.H1_SOURCES or K.H1_ID.search(d.get("url") or ""):
                    self.h1_docs.append(d)
                else:
                    self.other_reports.append(_slim(d))
            elif kind in ("technique", "writeup", "threat_intel"):
                for name, p in profiles.items():
                    rx = p.get("ref_rx")
                    if rx and rx.search(d.get("title") or ""):
                        self.refs[name].append(_slim(d))
                if kind == "threat_intel":
                    self.intel.append(_slim(d, techniques=True))
            elif kind == "detection":
                self.sigma.append(_slim(d, techniques=True, text=400))
            elif kind == "emulation":
                self.atomic.append(_slim(d, techniques=True))
            elif kind == "template":
                t = _slim(d, text=200)
                self.templates.append(t)
                self.template_cves.update(c.upper() for c in CVE_ID.findall(d.get("title", "") + " " + d.get("url", "")))
            elif kind == "exploit":
                for c in set(CVE_ID.findall((d.get("title") or "") + " " + (d.get("url") or "") + " " +
                                            " ".join(d.get("cves") or []))):
                    self.exploit_cves[c.upper()] += 1
            elif kind == "cve":
                cid = CVE_ID.search(d.get("title") or "")
                if not cid:
                    continue
                cid = cid.group(0).upper()
                if src == "cisa_kev":
                    self.kev.append((cid, d.get("title", ""), K.split_tags(d.get("tags")), d.get("published") or ""))
                else:
                    cwes = re.findall(r"CWE-\d+", d.get("tags") if isinstance(d.get("tags"), str) else
                                      " ".join(d.get("tags") or []))
                    if cve_mode or wanted_cwe.intersection(cwes):
                        self.cve_cwe[cid] = cwes
        self.reports = K.merge_hackerone(self.h1_docs)
        self.h1_docs = None


def _slim(d, techniques=False, text=300):
    out = {"title": d.get("title") or "", "url": d.get("url") or "", "source": d.get("source"),
           "tags": K.split_tags(d.get("tags")), "text": (d.get("text") or "")[:text]}
    if techniques:
        out["techniques"] = d.get("techniques") or []
    return out


def _md_link(title, url):
    return f"[{title.strip()[:110]}]({url})" if url else title.strip()[:110]


def _report_block(rec, n_sections=("steps", "impact", "root_cause", "fix")):
    lines = [f"### {rec['title'][:140]}",
             f"- {rec['url']} · weakness: {rec['weakness'] or '—'} · program: {rec['program'] or '—'} · "
             f"bounty: {int(rec['bounty']) if rec['bounty'] else '—'} · severity: {rec['severity'] or '—'} · "
             f"full write-up: {'yes' if rec['full'] else 'no'}"]
    secs = K.sections(rec["body"]) if rec["full"] else {}
    if not secs:
        lines.append("> " + " ".join(rec["body"].split())[:500])
    for kind in n_sections:
        if kind in secs:
            lines.append(f"**{kind}:**")
            lines.append("> " + secs[kind].replace("\n", "\n> "))
    return "\n".join(lines) + "\n"


def pack_class(name, p, c, top):
    recs = [r for r in c.reports.values() if r["title"] and K.matches_report(p, r)]
    recs.sort(key=K.score, reverse=True)
    out = [f"# Evidence pack: {name}\n"]
    by_weak = collections.Counter(r["weakness"] or "(none)" for r in recs)
    full = sum(r["full"] for r in recs)
    paid = [r["bounty"] for r in recs if r["bounty"]]
    out.append("## Corpus\n")
    out.append(f"- HackerOne reports in class: **{len(recs)}** ({full} with full write-up, {len(paid)} paid, "
               f"max bounty {int(max(paid)) if paid else 0}, median paid "
               f"{int(sorted(paid)[len(paid) // 2]) if paid else 0})")
    out.append("- by weakness label: " + ", ".join(f"{w} {n}" for w, n in by_weak.most_common(12)))
    progs = collections.Counter(r["program"] for r in recs if r["program"])
    out.append("- programs (curation context only, never cite by name in skills): " +
               ", ".join(f"{pr} {n}" for pr, n in progs.most_common(15)))
    words = collections.Counter()
    for r in recs:
        toks = re.findall(r"[a-z][a-z0-9_.-]{2,}", r["title"].lower())
        words.update(" ".join(toks[i:i + 2]) for i in range(len(toks) - 1))
    out.append("- frequent title bigrams: " + ", ".join(f"{w} ({n})" for w, n in words.most_common(40)))

    others = [d for d in c.other_reports
              if (p.get("title_rx") and p["title_rx"].search(d["title"] + " " + " ".join(d["tags"])))
              or d["source"] in p.get("sources_extra", [])]
    out.append(f"- Pentester Land / other write-ups in class: {len(others)}\n")

    out.append(f"## Top {top} reports\n")
    for r in recs[:top]:
        out.append(_report_block(r))

    out.append("## Write-ups (Pentester Land, Android reports)\n")
    for d in others[:60]:
        out.append(f"- {_md_link(d['title'], d['url'])} — {', '.join(d['tags'][:3])}")
    out.append("\n## Technique pages and blog posts\n")
    for d in c.refs.get(name, [])[:80]:
        out.append(f"- [{d['source']}] {_md_link(d['title'], d['url'])}")

    if p["cwe"]:
        out.append("\n## CVE / KEV / exploit join\n")
        per_cwe = collections.Counter()
        class_cves = set()
        for cid, cwes in c.cve_cwe.items():
            hit = p["cwe"].intersection(cwes)
            if hit:
                class_cves.add(cid)
                per_cwe.update(hit)
        out.append("- CVEs per CWE: " + ", ".join(f"{w} {n}" for w, n in per_cwe.most_common()))
        kev = [k for k in c.kev if k[0] in class_cves]
        with_exp = [k for k in kev if c.exploit_cves.get(k[0])]
        with_tpl = [k for k in kev if k[0] in c.template_cves]
        out.append(f"- KEV entries in class: {len(kev)} · with public exploit: {len(with_exp)} · "
                   f"with nuclei template: {len(with_tpl)}")
        for cid, title, tags, pub in sorted(kev, key=lambda k: k[3], reverse=True)[:30]:
            out.append(f"  - {title[:120]} ({pub[:10]}; exploits {c.exploit_cves.get(cid, 0)}; "
                       f"template {'yes' if cid in c.template_cves else 'no'})")
        tpl = [t for t in c.templates if p.get("ref_rx") and p["ref_rx"].search(t["title"] + " " + " ".join(t["tags"]))]
        out.append(f"- nuclei templates matching the class: {len(tpl)}")
        for t in tpl[:15]:
            out.append(f"  - {_md_link(t['title'], t['url'])}")

    out.append("\n## Detection: Sigma and Atomic Red Team\n")
    sig = [s for s in c.sigma
           if (p.get("detect_rx") and p["detect_rx"].search(s["title"] + " " + s["text"]))
           or p["attack"].intersection(t.upper() for t in s.get("techniques", []))]
    out.append(f"- Sigma rules: {len(sig)}")
    for s in sig[:40]:
        out.append(f"  - {_md_link(s['title'], s['url'])} — {', '.join(s.get('techniques', [])[:4])}")
    atom = [a for a in c.atomic if p["attack"].intersection(t.upper() for t in a.get("techniques", []))]
    out.append(f"- Atomic Red Team tests for {', '.join(sorted(p['attack'])) or '—'}: {len(atom)}")
    for a in atom[:25]:
        out.append(f"  - {_md_link(a['title'], a['url'])}")
    return "\n".join(out) + "\n"


def pack_remediation(name, p, c, top):
    groups = collections.defaultdict(list)
    for r in c.reports.values():
        if r["full"] and r["weakness"]:
            secs = K.sections(r["body"], limit=500)
            if "fix" in secs or "root_cause" in secs:
                groups[r["weakness"]].append((K.score(r), r, secs))
    out = [f"# Evidence pack: {name}\n",
           "Fix and root-cause sections of full HackerOne write-ups, per weakness label.\n"]
    total = sum(len(v) for v in groups.values())
    out.append(f"- reports with a fix or root-cause section: **{total}** across {len(groups)} weakness labels\n")
    for weak, items in sorted(groups.items(), key=lambda kv: -len(kv[1]))[:35]:
        items.sort(key=lambda t: t[0], reverse=True)
        out.append(f"## {weak} — {len(items)} reports with fix guidance\n")
        for _, r, secs in items[:6]:
            out.append(f"- {r['title'][:110]} — {r['url']}")
            for kind in ("root_cause", "fix"):
                if kind in secs:
                    out.append(f"  - **{kind}:** " + " ".join(secs[kind].split())[:420])
        out.append("")
    return "\n".join(out) + "\n"


def pack_detection(name, p, c, top):
    out = [f"# Evidence pack: {name}\n"]
    cat = collections.Counter()
    tac = collections.Counter()
    for s in c.sigma:
        for t in s["tags"]:
            if t.startswith("attack.") and not re.match(r"attack\.t\d", t):
                tac[t[7:]] += 1
            elif "." not in t and not t.startswith("cve") and not t.startswith("detection"):
                cat[t] += 1
    out.append(f"- Sigma rules: **{len(c.sigma)}**; by tactic: " + ", ".join(f"{k} {n}" for k, n in tac.most_common()))
    out.append("- by product/category tag: " + ", ".join(f"{k} {n}" for k, n in cat.most_common(25)))
    web = [s for s in c.sigma if re.search(r"web|proxy|apache|nginx|iis|tomcat|sql injection|xss|path traversal|"
                                          r"ssrf|exploit|cve-", s["title"] + " " + s["text"] + " " + " ".join(s["tags"]), re.I)]
    out.append(f"\n## Web-facing Sigma rules ({len(web)})\n")
    for s in web[:120]:
        out.append(f"- {_md_link(s['title'], s['url'])} — {', '.join(s.get('techniques', [])[:3])} — "
                   f"{' '.join(s['text'].split())[:160]}")
    at = collections.Counter(t.upper() for a in c.atomic for t in a.get("techniques", []))
    out.append(f"\n## Atomic Red Team: {len(c.atomic)} tests over {len(at)} techniques\n")
    out.append("- most covered: " + ", ".join(f"{k} {n}" for k, n in at.most_common(40)))
    return "\n".join(out) + "\n"


def pack_retest(name, p, c, top):
    recs = []
    for r in c.reports.values():
        if not r["title"]:
            continue
        if p["title_rx"].search(r["title"]) or (r["full"] and FIX_BYPASS.search(r["body"][:4000])):
            recs.append(r)
    recs.sort(key=K.score, reverse=True)
    by_weak = collections.Counter(r["weakness"] or "(none)" for r in recs)
    out = [f"# Evidence pack: {name}\n",
           f"- fix-bypass / regression / incomplete-fix reports: **{len(recs)}**",
           "- by weakness: " + ", ".join(f"{w} {n}" for w, n in by_weak.most_common(20)) + "\n",
           f"## Top {top}\n"]
    for r in recs[:top]:
        out.append(_report_block(r))
    return "\n".join(out) + "\n"


def pack_cve(name, p, c, top):
    kev_ids = {k[0] for k in c.kev}
    vend = collections.Counter(k[2][0] if k[2] else "?" for k in c.kev)
    ransom = sum(1 for k in c.kev if any(t == "ransomware=Known" for t in k[2]))
    years = collections.Counter(k[3][:4] for k in c.kev)
    kev_cwe = collections.Counter(w for cid in kev_ids for w in c.cve_cwe.get(cid, []))
    exp = {cid for cid in kev_ids if c.exploit_cves.get(cid)}
    tpl = kev_ids & c.template_cves
    all_cwe = collections.Counter(w for ws in c.cve_cwe.values() for w in ws)
    out = [f"# Evidence pack: {name}\n",
           f"- CVE records: **{len(c.cve_cwe)}**; with CWE: {sum(1 for w in c.cve_cwe.values() if w)}",
           f"- CVEs referenced by a public exploit (Exploit-DB / PoC-in-GitHub): {len(c.exploit_cves)}",
           f"- CVEs with a nuclei template: {len(c.template_cves)}",
           f"- KEV: **{len(c.kev)}**; known ransomware use {ransom}; with public exploit {len(exp)}; "
           f"with nuclei template {len(tpl)}; with both {len(exp & tpl)}",
           "- KEV by year added: " + ", ".join(f"{y} {n}" for y, n in sorted(years.items())),
           "- KEV top vendors: " + ", ".join(f"{v} {n}" for v, n in vend.most_common(25)),
           "- KEV top CWEs: " + ", ".join(f"{w} {n}" for w, n in kev_cwe.most_common(25)),
           "- all-CVE top CWEs: " + ", ".join(f"{w} {n}" for w, n in all_cwe.most_common(25)),
           "\n## Most recent KEV entries\n"]
    for cid, title, tags, pub in sorted(c.kev, key=lambda k: k[3], reverse=True)[:40]:
        out.append(f"- {title[:120]} ({pub[:10]}; exploits {c.exploit_cves.get(cid, 0)}; "
                   f"template {'yes' if cid in c.template_cves else 'no'}; {';'.join(tags[1:2])})")
    return "\n".join(out) + "\n"


def pack_kb(name, p, c, top):
    out = [f"# Evidence pack: {name}\n", "| kind | source | documents |", "|---|---|---|"]
    for (kind, src), n in sorted(c.kind_source.items(), key=lambda kv: (kv[0][0], -kv[1])):
        out.append(f"| {kind} | {src} | {n} |")
    out.append(f"\nHackerOne unique reports: {len(c.reports)}; with full write-up: "
               f"{sum(r['full'] for r in c.reports.values())}")
    weak = collections.Counter(r["weakness"] for r in c.reports.values() if r["weakness"])
    out.append("\nTop weakness labels: " + ", ".join(f"{w} {n}" for w, n in weak.most_common(40)))
    return "\n".join(out) + "\n"


def pack_emulation(name, p, c, top):
    tech = collections.Counter(t.upper() for d in c.intel for t in d.get("techniques", []))
    plat = collections.Counter()
    for a in c.atomic:
        plat.update(a["tags"][:1])
    out = [f"# Evidence pack: {name}\n",
           f"- threat-intel posts: **{len(c.intel)}**; techniques referenced: {len(tech)}",
           "- most referenced techniques in threat intel: " + ", ".join(f"{k} {n}" for k, n in tech.most_common(50)),
           f"- Atomic Red Team tests: {len(c.atomic)}; by platform tag: " + ", ".join(f"{k} {n}" for k, n in plat.most_common()),
           "\n## Recent threat-intel posts\n"]
    for d in c.intel[-80:]:
        out.append(f"- {_md_link(d['title'], d['url'])} — {', '.join(d.get('techniques', [])[:6])}")
    return "\n".join(out) + "\n"


MODES = {None: pack_class, "remediation": pack_remediation, "detection": pack_detection,
         "retest": pack_retest, "cve": pack_cve, "kb": pack_kb, "emulation": pack_emulation}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--kb", default=K.DEFAULT_KB)
    ap.add_argument("--skill", action="append", default=[], help="profile name; repeatable")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--top", type=int, default=40, help="reports quoted per pack")
    ap.add_argument("--out", default=PACKS)
    a = ap.parse_args(argv)
    if a.list:
        print("\n".join(sorted(K.PROFILES)))
        return 0
    names = sorted(K.PROFILES) if a.all else a.skill
    unknown = [n for n in names if n not in K.PROFILES]
    if not names or unknown:
        ap.error(f"unknown or missing --skill {unknown or ''}; see --list")
    profiles = {n: K.compile_profile(n) for n in names}
    corpus = Corpus(a.kb, profiles)
    os.makedirs(a.out, exist_ok=True)
    for n, p in profiles.items():
        text = MODES[p.get("mode")](n, p, corpus, a.top)
        path = os.path.join(a.out, f"{n}.md")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"kb_evidence: {n} -> {path} ({len(text) // 1024} KiB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
