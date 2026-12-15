---
name: kb-precedent-search
description: Use when you need real precedent instead of memory — "has this bug been found on this framework before", "how did others exploit or bypass this", "what did the fix look like", "is there an exploit, template or Sigma rule for this CVE", finding disclosed reports similar to a candidate finding, or grounding a report, a payload choice or a remediation in cited sources. Explains the offline knowledge base (15,541 HackerOne disclosed reports with 8,454 full write-ups, 6,527 Pentester Land write-ups, 7,165 blog and CTF write-ups, 425,944 CVEs and the CISA KEV list, 59,618 exploits, 14,728 nuclei templates, 3,806 Sigma rules, ATT&CK, Atomic Red Team) and how to query it from any harness — PentAGI's kb_search / kb_read / cve_lookup tools or the `cbh kb` CLI — with query patterns, how to read a report, and the citation rules.
sources: kb_corpus, hackerone_public, pentesterland, cvelist, cisa_kev, exploitdb, poc_in_github, nuclei_templates, sigma, mitre_attack, atomic_red_team
---

# Knowledge-Base Precedent Search

Every `hunt-*` skill is a distillation, frozen when it was written. The knowledge base is
the corpus those distillations come from, queryable live: when a target runs a framework
the skill never mentions, when a filter blocks the payloads the skill lists, or when a
finding needs a cited precedent, search it.

## What is in it

| Kind | Documents | Sources | Use it for |
|---|---|---|---|
| `report` | 38,681 | HackerOne disclosed reports (15,541 unique; 8,454 with the full write-up), Pentester Land write-ups, Android reports | how a class was found on a stack, steps, impact, fixes, fix bypasses |
| `writeup` | 7,165 | security blogs, CTF and lab write-ups | technique walk-throughs, chains |
| `technique` | 8,941 | HackTricks, PayloadsAllTheThings, The Hacker Recipes, GTFOBins, LOLBAS, ATT&CK, research blogs | payloads, bypass tables, tool usage |
| `cve` | 427,769 | CVE list (with CWE), CISA KEV | affected versions, weakness, known exploitation |
| `exploit` | 59,618 | Exploit-DB, PoC-in-GitHub | public exploit availability per CVE |
| `template` | 14,728 | nuclei templates | detection checks per CVE and misconfiguration |
| `detection` | 3,806 | Sigma | detection rules per technique and CVE |
| `emulation` | 1,950 | Atomic Red Team | technique tests for purple teaming |
| `threat_intel` | 1,265 | threat-research blogs | actor tradecraft and campaigns |

A HackerOne report appears in up to three feeds (index, dataset, crawl); reading one by its
report URL returns the version with the most text.

## How to query

| Need | PentAGI tool | Any shell (`cbh`) |
|---|---|---|
| Search | `kb_search` (query, kind, platform, tactic filters) | `cbh kb search <words> [--kind K] [--source S] [--limit N]` |
| Read one document | `kb_read` (uid or url) | `cbh kb read <uid / url / hackerone report id>` |
| Everything about a CVE | `cve_lookup` | `cbh kb cve CVE-YYYY-NNNNN` |

`cbh kb` needs a one-time index build from the corpus export:
`cbh kb index --from cyber_kb.jsonl.gz` (writes `~/.cache/cbh/kb.sqlite`, or `$CBH_KB_DB`).
Searches match every word first and fall back to any word, ranked by relevance; titles
weigh most.

## Query patterns

**Precedent for a class on a stack** — the most useful single query:
```bash
cbh kb search "<framework or product> <bug class>" --kind report --limit 15
#   e.g. "graphql batching rate limit", "laravel mass assignment", "electron openExternal"
```

**How filters for this class were bypassed:**
```bash
cbh kb search "<class> bypass <filter or WAF name>" --kind report
cbh kb search "<class> bypass" --kind technique          # payload/bypass tables
```

**How it was fixed, and whether the fix held:**
```bash
cbh kb search "<class> incomplete fix" --kind report
cbh kb read <report url>        # read its "Fix", "Root cause", "Remediation" sections
```

**A CVE, end to end** — record, KEV status, exploits, templates, Sigma rules, reports, in
that order:
```bash
cbh kb cve CVE-2021-44228
```

**Detection and emulation for a technique:**
```bash
cbh kb search "T1190 <product>" --kind detection
cbh kb search "<technique id>" --kind emulation
```

**Impact framing for a report** — how similar findings were rated and paid:
```bash
cbh kb search "<class> <feature>" --source hackerone_reddelexc --limit 20   # tags carry weakness;program;bounty
```

## Reading a report efficiently

Full write-ups usually carry `## Summary`, `## Steps To Reproduce`, `## Impact`, and
sometimes `## Root cause` / `## Fix` / `## Remediation`. Read in this order:

1. **Summary and Impact** — is this the same class and the same preconditions as your case?
2. **Steps** — the entry point, the request shape, what made it work.
3. **Fix / Root cause** — what was wrong in the code; feeds `remediation-advisor`.
4. Look for "bypass of #NNNN" or "incomplete fix" in the title — the pair shows what the
   first fix missed.

Disclosed reports are often redacted (`████`) and sometimes summarized only; treat a short
index entry (title, weakness, bounty) as a pointer, not as evidence.

## Using precedent well

- **Precedent is a hypothesis generator, not a proof.** A similar report means "test this
  here"; the finding still needs its own evidence and verification (`triage-validation`,
  `verify_finding` in PentAGI).
- **Match preconditions,** not just the class name: authentication level, configuration,
  version and the feature involved.
- **Prefer full write-ups** over index entries, recent over old, and fixed-and-retested
  over unconfirmed.
- **Duplicates:** a disclosed report of the same bug on the same program is a duplicate
  risk — check before reporting (the HackerOne MCP's disclosed-report search covers the live
  site).

## Citation rules

These keep reports and skills publishable:

- **Cite, never copy.** Link the report or source URL and restate the technique in your own
  words. Report text belongs to its author.
- **Genericize targets** in anything public: `target.com`, "a large e-commerce program" —
  the repo's leak guard (`scripts/scan_identifiers.py`) enforces it for skills and docs.
- **No personal data** from reports (names, emails, account IDs) in your output.
- In a client deliverable, cite public precedent only where it supports severity or the
  remediation argument.

## Related skills

- Every `hunt-*` skill — use this when its patterns run out on the target in front of you.
- `remediation-advisor`, `fix-retest` — fix and fix-bypass precedent.
- `cve-exposure-triage` — the CVE, KEV, exploit and template side of the corpus.
- `detection-mapping`, `adversary-emulation-planner` — Sigma, ATT&CK, Atomic, threat intel.
- `report-writing` — where cited precedent supports impact and severity.
