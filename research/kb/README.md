# Knowledge-base pipeline

Grounds skills on an offline knowledge base instead of the live HackerOne site, and feeds the same corpus to the existing disclosed-report pipeline in `research/reports/`.

The knowledge base is a JSON Lines export (`cyber_kb.jsonl.gz`, one document per line: `uid, source, kind, title, url, published, platforms, tactics, techniques, cves, tags, text`) built from public sources: HackerOne disclosed reports (three overlapping feeds), Pentester Land write-ups, security blogs, the CVE list and CISA KEV, Exploit-DB and PoC-in-GitHub, nuclei templates, Sigma, MITRE ATT&CK and Atomic Red Team. Point the tools at it with `--kb` or `CBH_KB`; the default is `research/kb/data/cyber_kb.jsonl.gz` (gitignored).

## The loop

```bash
# 1. collect: write the corpus in harvest_h1.py's shape, then use the existing tools
python3 research/kb/harvest_kb.py --kb cyber_kb.jsonl.gz
python3 research/reports/report_coverage.py            # gaps over ~22k reports

# 2. evidence: one pack per skill profile (gitignored; quotes report text)
python3 research/kb/kb_evidence.py --kb cyber_kb.jsonl.gz --list
python3 research/kb/kb_evidence.py --kb cyber_kb.jsonl.gz --skill hunt-app-dos

# 3. curate (you): read the pack, write skills/<name>/SKILL.md, references/ and
#    docs/disclosed-reports/<name>.md — distilled, cited, targets genericized

# 4. verify
python3 research/kb/verify_kb_citations.py --kb cyber_kb.jsonl.gz
python3 scripts/lint_skills.py && python3 scripts/scan_identifiers.py
```

## Files

| File | Role |
|---|---|
| `kb_common.py` | corpus loader, HackerOne feed merge, report section cutter, the skill profiles |
| `harvest_kb.py` | COLLECT — corpus → `research/reports/raw/kb/` |
| `kb_evidence.py` | DRAFT — evidence pack per skill profile |
| `verify_kb_citations.py` | VERIFY — cited reports exist in the corpus and match the class |

At run time agents query the same corpus with `cbh kb` (see `skills/kb-precedent-search`) or, inside PentAGI, with its `kb_search`, `kb_read` and `cve_lookup` tools.

## Rules

- Never copy report text into skills or docs: distill the technique and cite the URL. Report text belongs to its author.
- Genericize targets (`target.com`); program names in packs are curation context only.
- Packs, raw corpus and the knowledge base itself stay out of git.

Stdlib only, network-free.
