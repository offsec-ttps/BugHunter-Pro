# Knowledge-base grounded skills — plan

**Goal.** Close the coverage gaps of the bundle with skills grounded on an offline knowledge base far larger than the 633 cited reports the `hunt-*` skills were curated from, and make the knowledge base queryable from every harness the skills run in.

**Corpus.** 15,541 unique HackerOne disclosed reports (8,454 with the full write-up), 6,527 Pentester Land write-ups, 7,165 blog and CTF write-ups, 8,941 technique pages, 425,944 CVEs with CWE, 1,825 CISA KEV entries, 59,618 exploits, 14,728 nuclei templates, 3,806 Sigma rules, 1,950 Atomic Red Team tests, ATT&CK.

## Pipeline (follows research/reports/)

| Step | Tool | Output |
|---|---|---|
| Collect | `research/kb/harvest_kb.py` | `research/reports/raw/kb/*.json` in the `harvest_h1.py` shape — the existing `classify_reports.py`, `report_coverage.py`, `draft_patterns.py` run on it unchanged |
| Evidence | `research/kb/kb_evidence.py --skill <name>` | `research/kb/packs/<name>.md` (gitignored): ranked reports with Steps/Impact/Root cause/Fix sections, write-ups, CVE×KEV×exploit×template join, Sigma and Atomic coverage |
| Curate | a person (or an agent under review) | `skills/<name>/SKILL.md`, `references/`, `docs/disclosed-reports/<name>.md` — distilled, cited, genericized; never verbatim |
| Verify | `research/kb/verify_kb_citations.py` | every cited report exists in the corpus and matches the class |
| Query at run time | `cbh kb index / search / read / cve` | the same lookups PentAGI exposes as `kb_search`, `kb_read`, `cve_lookup` |

Skill profiles (weakness labels, title patterns, CWE ids, ATT&CK ids, Sigma patterns) live in `research/kb/kb_common.py`.

## Waves

1. **Cross-cutting, for every finding** — `remediation-advisor`, `fix-retest`, `detection-mapping`, `cve-exposure-triage`, `kb-precedent-search`.
2. **Largest under-covered classes** — `hunt-info-disclosure` (2,049 reports), `hunt-access-control-matrix` (1,502).
3. **Web classes** — `hunt-app-dos` (724), `hunt-crypto-misuse` (694), `hunt-email-abuse` (308), `hunt-file-processing` (297), `hunt-crlf-injection` (192), `hunt-prototype-pollution` (55).
4. **Other surfaces** — `hunt-mobile-webview-deeplink` (218), `hunt-electron-desktop` (50), `hunt-browser-extension` (8 — research-grounded), `audit-oss-library` (1,196).
5. **Red team** — `internal-ad-methodology`, `adversary-emulation-planner` (authorized engagements; each paired with detection).
6. **Business logic and ARTEX/artex-oc gaps** — backfill `hunt-business-logic` (603 reports in class); `hunt-entitlement-paywall` (164), `hunt-workflow-bypass` (76), `hunt-parser-differential` (103), `hunt-expression-injection` (29 + CodeQL sink catalogues), `hunt-waf-bypass` (59 + 68 write-ups), `hunt-django` (29); methods `patch-diff-analysis`, `whitebox-code-audit`. The ARTEX and artex-oc skill lists (AGPL-3.0, one source unlicensed) are a topic checklist only; nothing is copied.

## Definition of done, per skill

- `SKILL.md` frontmatter: `name`, `description` ≤ 1,024 chars, `sources:`; `hunt-*` also `report_count:` equal to the unique report URLs in `docs/disclosed-reports/<name>.md`.
- Body ≤ 500 lines; overflow in `references/`.
- Wired where the bundle routes: `research/reports/classify_reports.py` rules, `engine/skill_map.py` `CLASS_SKILL` and `CLASS_PROBE`, `hunt-dispatch`'s full hunt-* set.
- Gates: `scripts/lint_skills.py`, `scripts/gen_skill_index.py --check`, `scripts/scan_identifiers.py`, `scripts/check_doc_counts.py`, `verify_kb_citations.py`, both unit-test suites.

## Documentation

README "What this fork adds" with the coverage comparison, `docs/skills.md` regenerated, `docs/architecture.md`, `docs/credits.md`, `CHANGELOG.md`, `USAGE.md` decision tree, manifest skill counts.
