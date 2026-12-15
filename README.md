![claude-bughunter banner](assets/banner-v2.svg)

# BugHunter-Pro 3.0

> **Knowledge-base edition** of [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) by Sachin Sharma (v2.1). Version 3.0 adds 27 skills grounded on an offline knowledge base of public disclosures, CVE/KEV, exploits and detections, plus `cbh kb`; see [what the fork adds](#what-the-kb-skills-fork-adds). MIT and CC BY 4.0 licensing and the original credits are kept.

> A self-contained Claude skill bundle for bug hunting and external red-team work · **112 skills** · 16 slash commands · **681 disclosed-report patterns** (633 now individually cited & auditable) across 24 core vulnerability classes · enterprise identity + infrastructure attack matrices · engagement-folder scaffolding · Burp MCP integration · battle-tested across authorized red-team and bug-hunting engagements, plus public training platforms (DVWA, OWASP Juice Shop, Hacker101, testphp.vulnweb.com).

Built by **[Sachin Sharma](https://www.linkedin.com/in/sachinsharma8080/)** — Bug Hunting & GenAI Security Research.

<p align="center">
  <sub>SPONSORED BY</sub>
  <br/>
  <br/>
  <a href="https://www.apismart.ai/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/sponsors/apismart-dark.png">
      <img alt="ApiSmart" src="assets/sponsors/apismart-light.png" height="28" align="middle">
    </picture>
  </a>
  &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
  <a href="https://threatwatch360.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/sponsors/tw360-badge-dark.svg">
      <img alt="ThreatWatch360" src="assets/sponsors/tw360-badge-light.svg" height="26" align="middle">
    </picture>
  </a>
</p>

---

## BugHunter-Pro 3.0 — what changed from Claude-BugHunter 2.1

BugHunter-Pro is a fork of [Claude-BugHunter 2.1](https://github.com/elementalsouls/Claude-BugHunter). Everything from 2.1 is still here and works the same way. Version 3.0 **adds** skills, a knowledge-base search command and the pipeline that builds them, **extends** one existing skill, and **updates** the routing and documentation so the new skills plug into the same framework. This section lists each change; [What the `kb-skills` fork adds](#what-the-kb-skills-fork-adds) below has the detail.

### At a glance

| | Claude-BugHunter 2.1 (existing) | BugHunter-Pro 3.0 (now) |
|---|---|---|
| Skills | 85 | **112** (+27) |
| `hunt-*` vulnerability-class skills | 58 | **75** (+17) |
| Slash commands | 16 | 16 (unchanged) |
| HackerOne reports cited across the skills | 654 | **1,147** (+493 not cited before) |
| Where report evidence comes from | HackerOne Hacktivity API, live | the same, **plus** an offline knowledge base: 15,541 HackerOne reports, Pentester Land write-ups, CVE/KEV, exploits, nuclei templates, Sigma, ATT&CK, Atomic Red Team |
| Search for precedent while hunting | — | **`cbh kb search / read / cve`** |
| After a finding | triage and report | triage and report, **plus** remediation, fix retest, detection mapping |
| Plugin / package name | `claude-bughunter` 2.1.0 | **`bughunter-pro` 3.0.0** |

### What was already there (kept unchanged)

- All 85 original skills, including the 58 `hunt-*` classes, the enterprise attack chains (M365/Entra, Okta, vCenter, SSL-VPN, cloud IAM, APK/iOS), recon and OSINT, `triage-validation`, `evidence-hygiene` and `report-writing`. Only `hunt-business-logic` and `hunt-dispatch` were edited (see below).
- The 16 slash commands, the `cbh` CLI commands (`recon`, `classify`, `triage`, `report`, `scope`, `diff` and the rest), the engine, the Burp and HackerOne MCP integrations, and the installers.
- The `research/reports/` pipeline (harvest, classify, coverage, draft) and the repository gates (skill lint, identifier leak guard, documentation counts, generated index and catalog).
- Authorship, licenses (MIT for code, CC BY 4.0 for content) and the original credits.

### What was added

| Area | Added |
|---|---|
| New `hunt-*` skills (17) | `hunt-info-disclosure`, `hunt-access-control-matrix`, `hunt-app-dos`, `hunt-crlf-injection`, `hunt-email-abuse`, `hunt-prototype-pollution`, `hunt-file-processing`, `hunt-crypto-misuse`, `hunt-mobile-webview-deeplink`, `hunt-electron-desktop`, `hunt-browser-extension`, `hunt-entitlement-paywall`, `hunt-workflow-bypass`, `hunt-parser-differential`, `hunt-expression-injection`, `hunt-waf-bypass`, `hunt-django`, each with a cited pattern library in `docs/disclosed-reports/` |
| Finding lifecycle (5) | `kb-precedent-search`, `remediation-advisor`, `fix-retest`, `detection-mapping`, `cve-exposure-triage` |
| Research and methods (3) | `patch-diff-analysis`, `whitebox-code-audit`, `audit-oss-library` |
| Red team, authorized only (2) | `internal-ad-methodology`, `adversary-emulation-planner` (each starts with an authorization gate and pairs every step with detections) |
| Reference files | `skills/hunt-business-logic/references/business-logic-matrix.md`, `skills/remediation-advisor/references/fix-catalog.md`, `skills/detection-mapping/references/class-detection-matrix.md` |
| CLI | `cbh kb index / search / read / cve` (`cbh/kb.py`) — offline SQLite FTS5 search over the knowledge base |
| Pipeline | `research/kb/`: `harvest_kb.py` (feeds the knowledge base into the existing report pipeline), `kb_evidence.py` (evidence pack per skill), `verify_kb_citations.py` (every cited report exists and matches the class), `kb_common.py` (skill profiles) |
| Tests | `tests/test_cbh_kb.py`, `tests/test_kb_pipeline.py` (15 tests) |
| Docs | this section, the fork section below, `research/kb/README.md`, the build plan in `docs/superpowers/plans/` |

### What was updated (existing files)

| File | Change |
|---|---|
| `skills/hunt-business-logic/SKILL.md` and its pattern library | knowledge-base backfill: 25 → 53 cited reports, seven new patterns (client-supplied price or payee, validate-one-persist-another, rounding, rewards on unpaid states, ledgers, claims, abuse of automated thresholds) |
| `skills/hunt-dispatch/SKILL.md` | the new web `hunt-*` skills added to the full WAPT load list |
| `engine/skill_map.py` | new attack classes mapped to skills, a starter probe per class, Django/Struts/Confluence technology routing |
| `engine/engine.py` | priority weights for the new classes |
| `research/reports/classify_reports.py` | classifier rules for the new classes; the business-logic rule widened |
| `cbh/cli.py` | registers `cbh kb`; version 3.0.0 |
| `.claude-plugin/plugin.json`, `marketplace.json`, `pyproject.toml`, `cbh/__init__.py`, `.github/workflows/publish.yml` | renamed to `bughunter-pro`, version 3.0.0, repository links to this fork |
| `scripts/check_doc_counts.py` | manifest description pattern follows the new wording |
| `.gitignore` | the local knowledge-base corpus and evidence packs are never committed |
| `README.md`, `USAGE.md`, `INSTALL.md`, `SECURITY.md`, `CHANGELOG.md`, `docs/` (credits, architecture, CLI, skills catalog, site pages), banner and diagram SVGs | skill counts (112 / 75), new skills in the inventories and decision tree, install commands for this fork, the 3.0.0 changelog entry |
| `cbh/data/skill_index.json`, `docs/skills.md` | regenerated from the skills |

In total: 56 files added and 33 existing files updated; nothing was deleted.

### What was deliberately not included

- **The knowledge base itself.** It is built from public sources but is not redistributed; only the pipeline that uses it ships. `cbh kb index --from <corpus>` builds your own index.
- **Report text.** Skills describe the technique and cite the report URL; targets are genericized.
- **Content from ARTEX and artex-oc.** Their skill lists were used as a checklist of missing topics only (both are AGPL-3.0); see the comparison below.
- **EDR bypass and other detection-evasion content.**

### Not measured yet

Whether the new skills find more or better bugs has not been measured on a real target. `eval/` is where that comparison belongs.

---

## What is this?

`claude-bughunter` is a drop-in skill bundle for the [Claude Code skills system](https://docs.claude.com/en/docs/claude-code/skills). Install once and Claude Code stops being a chatbot and starts behaving like a senior bug-hunting researcher or red-team operator: it knows the techniques, the chain templates, the VRT mappings, the platform CVE chains, and the hygiene — and it stays in scope.

Four layers stack:

- **Think** — `bb-methodology` + `redteam-mindset`: the 5-phase non-linear workflow, critical-thinking framework, and red-team operator discipline.
- **Hunt webapps** — 75 `hunt-*` skills curated from 681 disclosed HackerOne reports: per-class detection patterns, payloads, bypass tables, and chain templates.
- **Hit the perimeter** — enterprise platform chains (M365/Entra, Okta, vCenter, SSL-VPN appliances, SharePoint, cloud IAM): current 2024–2026 CVE chains + post-credential escalation.
- **Ship it** — `triage-validation` + reporting + `evidence-hygiene`: the 7-Question Gate, VRT-aware severity, OOS rebuttals, PII redaction, and red-team deliverables.

All triggered automatically by topic — describe what you're testing in plain English and the relevant skill loads. No invocation by name.

---

## Quickstart

**Option A — install as a Claude Code plugin (recommended).** From inside Claude Code:

```text
/plugin marketplace add offsec-ttps/BugHunter-Pro
/plugin install bughunter-pro@bughunter-pro
```

All 85 skills + 16 commands load namespaced under `claude-bughunter:` and update when you bump the plugin version — no files copied into `~/.claude/`.

**A HackerOne account is optional.** The install asks for a HackerOne API username and token. They only let the HackerOne MCP read your private programs and your own reports; leave both blank if you don't need that. Every skill, command and the MCP's public tools (duplicate search, program scope) work without them.

**Option B — copy install (no plugin system / pin to a clone):**

```bash
git clone https://github.com/offsec-ttps/BugHunter-Pro.git
cd BugHunter-Pro
```

```bash
# macOS / Linux
bash scripts/install.sh

# Windows (PowerShell)
pwsh ./scripts/install.ps1
```

Both copy the skills + commands into `~/.claude/` (macOS/Linux) or `%USERPROFILE%\.claude\` (Windows) and wire the `hunt` engagement scaffolder.

**What each install path gives you:**

| Path | 112 skills + 16 slash commands | `cbh` CLI | `hunt` scaffolder |
|---|---|---|---|
| **A — plugin** | ✅ namespaced under `claude-bughunter:` | ➕ separate `pipx install` | ❌ clone-only |
| **B — copy install** | ✅ copied into `~/.claude/` | ✅ from the clone | ✅ from the clone |

The plugin is the fastest path to the skills + slash commands. The terminal-native
`cbh` runner installs standalone — `pipx install claude-bughunter` (or `pipx install git+https://github.com/elementalsouls/Claude-BugHunter` for the tip of main)
— so plugin users can add it without a full clone (see [`cbh` CLI](docs/cbh-cli.md)).
The `hunt` engagement scaffolder ships with the clone (Option B).

That's it. Open Claude Code and describe what you're testing in plain English — the right skill loads automatically, no invocation by name:

```text
> Testing acme.com — an in-scope HackerOne target. Run recon and rank the surface.

  ⟳ loading skills: web2-recon, offensive-osint, bb-methodology …
    → subdomain enum (subfinder + crt.sh) … 47 hosts
    → live hosts (httpx) … 12 · tech fingerprint … 6 distinct stacks
    → ranked surface: api.acme.com (GraphQL, introspection ON)  ← start here
                      auth.acme.com (OAuth, SSO)               ← hunt-oauth

  Next: want me to probe the GraphQL introspection + OAuth redirect_uri?
```

→ Full [Installation guide](INSTALL.md) · [Usage guide](USAGE.md) · [searchable skill catalog](docs/skills.md).

> The block above is an illustrative transcript. To record a real demo of your own session: `asciinema rec demo.cast` → upload to [asciinema.org](https://asciinema.org) and drop the badge here.

---

## Runs on multiple agent harnesses

![One install, agent harnesses — Claude Code, OpenCode, Codex CLI, Hermes Agent, Google AntiGravity](assets/harness-routing.svg)

The skills are plain [Agent Skills](https://docs.claude.com/en/docs/claude-code/skills) — the same `SKILL.md` format that **Claude Code · OpenCode · OpenAI Codex CLI · Hermes Agent · Google AntiGravity** all load. One command installs them everywhere:

```bash
# macOS / Linux
bash scripts/install.sh --all --burp-mcp

# Windows (PowerShell)
pwsh ./scripts/install.ps1 -All -BurpMcp
```

| Harness | Target Skill Directory | Flag |
|---|---|---|
| **Claude Code** (baseline) | `~/.claude/skills/` | *(default)* |
| **OpenCode** | reads `~/.claude/skills/` & `~/.agents/skills/` | *(default)* / `--agents` |
| **OpenAI Codex CLI** | `~/.agents/skills/` | `--agents` |
| **Hermes Agent** | `~/.hermes/skills/` | `--hermes` |
| **Google AntiGravity** | `~/.gemini/config/skills/` | `--antigravity` |

`--all` (`-All`) detects installed harnesses and copies skills to each harness's path (`~/.claude/skills`, `~/.agents/skills`, `~/.hermes/skills`, `~/.gemini/config/skills`); `--burp-mcp` (`-BurpMcp`) wires the Burp MCP server into each. The full *knowledge* layer ports to all five — the slash commands and `/hunt` engine stay Claude-Code-only by design.

→ [Multi-harness guide](docs/multi-harness.md)

---

## Star History

<a href="https://github.com/elementalsouls/Claude-BugHunter/stargazers">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="assets/star-history-dark.svg" />
   <source media="(prefers-color-scheme: light)" srcset="assets/star-history-light.svg" />
   <img alt="Star history chart for Claude-BugHunter" src="assets/star-history-light.svg" width="840" />
 </picture>
</a>

<sub>Chart is self-hosted — regenerate with `python3 scripts/gen_star_history.py` (needs `gh auth login`).
Refreshes automatically each day via `.github/workflows/star-history.yml`.</sub>

---


## Scope — what this bundle is for, and what it isn't

This bundle covers the **external attack surface** — anything reachable from the internet without first compromising an internal endpoint.

### In scope

- **Bug bounty hunting** — web apps, APIs, SaaS, GraphQL, OAuth, JWT, file upload, IDOR, SSRF, RCE chains
- **Web application pentesting** — full hunt-* coverage of OWASP-mapped bug classes + discipline rules
- **External red-team engagements** — initial-access against internet-facing enterprise estate: M365 / Entra ID, Okta-as-IdP, SharePoint on-prem (ToolShell + legacy SOAP), VMware vCenter / Workspace ONE, SSL VPN appliances (Cisco / Fortinet / Citrix / Palo Alto / Pulse / SonicWall / F5), Android APK red-team, supply-chain recon
- **Cloud misconfig + post-credential escalation** — public S3, IMDS chains, STS AssumeRole, cross-account confused-deputy
- **Recon + OSINT** — subdomain enum, identity-fabric mapping, certificate transparency, JS analysis, secret scanning
- **Reporting** — H1, Bugcrowd (VRT-aware), Intigriti, Immunefi, plus client-facing red-team deliverable format

### Out of scope (deliberate — not gaps, design decisions)

- **Internal Active Directory attacks** — BloodHound, Kerberoasting, ASREProast, DCSync, Pass-the-Hash, AD CS abuse, ntlmrelayx, Responder, PetitPotam, etc. Different operational risk profile; needs different tooling and judgment. **Future bundle, not this one.**
- **C2 frameworks** — Cobalt Strike, Sliver, Mythic, Havoc, BRC4 tradecraft. Out of scope for external-only engagement model.
- **Post-exploit / persistence / lateral** — Mimikatz/comsvcs LSASS dumping, golden/silver tickets, named-pipe impersonation, persistence (registry, scheduled tasks, WMI events, COM hijacking), token theft. These start after the perimeter has already broken — different bundle territory.
- **Evasion** — AMSI bypass, ETW patching, AV/EDR bypass. Tied to C2 tradecraft above.
- **iOS pentesting / hardware / RF / ICS** — out of scope by design.
- **Binary exploitation / kernel pwn / browser internals** — different skill universe.

If you're running an internal red team that includes domain-takeover chains via Kerberos or lateral movement, **this bundle won't help you in those phases** — and we'd rather say that up front than have you find out mid-engagement. The external surface handoff to internal-RT tooling (Impacket, NetExec, CrackMapExec, Rubeus, Certify, BloodHound) is intentionally outside our scope. **Coverage for internal AD and post-exploit may come in a future update.**

---

## What's inside

**112 skills**, auto-loaded by topic — no invocation by name. Coverage across the external attack surface:

| Category | # | Examples |
|---|---|---|
| Hunt — web app vuln classes | 75 | XSS, SQLi, SSRF, IDOR, LFI, SSTI, XXE, CSRF, CORS, open-redirect, SharePoint, ASP.NET/NTLM, business logic, entitlement/paywall, workflow bypass, parser differentials, expression injection, WAF bypass, Django, info disclosure, access-control matrix, app DoS, CRLF, email, prototype pollution, file processing, crypto, mobile, Electron, extensions |
| Enterprise platform attack ★ | 10 | M365/Entra, Okta, cloud-IAM-deep, vCenter, enterprise VPN, APK/iOS red-team pipelines, supply-chain recon |
| Reporting & validation | 7 | triage-validation, evidence-hygiene, report-writing, bugcrowd-reporting |
| Recon & OSINT | 5 | web2-recon, offensive-osint, osint-methodology, recon-scope-triage |
| Methodology & mindset | 5 | bb-methodology, bug-bounty, redteam-mindset, bb-local-toolkit |
| Knowledge base & finding lifecycle ★ | 10 | kb-precedent-search, remediation-advisor, fix-retest, detection-mapping, cve-exposure-triage, patch-diff-analysis, whitebox-code-audit, audit-oss-library, internal-ad-methodology, adversary-emulation-planner |

Full searchable catalog → **[docs/skills.md](docs/skills.md)**. Also ships **16 slash commands** (`/hunt`, `/recon`, `/report`, …) and a deterministic **engagement engine** (`engine/`) that maps a target's attack surface and routes each finding to the skill that handles it.

## What the `kb-skills` fork adds

This fork grounds 27 new skills, and a backfill of `hunt-business-logic`, on an **offline knowledge base** instead of the live HackerOne site, and adds `cbh kb` to query that knowledge base at run time. The upstream skills are unchanged except `hunt-business-logic`, which gains a cited backfill section and a test matrix; the new ones follow the same format, frontmatter, citation and leak-guard rules, and are routed by the same engine.

**The knowledge base** (built from public sources, not redistributed): 15,541 unique HackerOne disclosed reports (8,454 with the full write-up), 6,527 Pentester Land write-ups, 7,165 blog and CTF write-ups, 425,944 CVEs with CWE, 1,825 CISA KEV entries, 59,618 exploits, 14,728 nuclei templates, 3,806 Sigma rules, 1,950 Atomic Red Team tests and MITRE ATT&CK.

| | Upstream | This fork |
|---|---|---|
| Skills | 85 (58 `hunt-*`) | **112 (75 `hunt-*`)** |
| Disclosed reports behind the skills | 654 individually cited | **1,147 cited (+493 new)**, selected from 15,541, plus Pentester Land write-ups by URL |
| Report source | HackerOne Hacktivity API, live | Offline corpus: three HackerOne feeds + Pentester Land, reproducible |
| After the finding | Triage and report | **+ remediation, fix retest, detection mapping** |
| Version-driven risk | Per-platform CVE chains in some skills | **`cve-exposure-triage`**: fingerprint → CVE → KEV / exploit / nuclei → priority |
| Precedent at run time | — | **`cbh kb search / read / cve`** (SQLite FTS5, offline) |
| Classes with no or thin coverage upstream | — | business logic beyond coupons (603 reports in class; 25 cited upstream → 53), entitlement and paywall, workflow and revocation, parser differentials, expression injection (OGNL, SpEL, JNDI, XSLT), WAF bypass, Django, info disclosure (2,049 reports in class), vertical access control (1,502), app DoS, CRLF, email trust, prototype pollution, file processing, application crypto, mobile WebView/deep links, Electron, browser extensions |
| Beyond web | Enterprise perimeter | **+ OSS library audit, white-box code audit, patch diffing, internal AD methodology, adversary emulation** (authorized engagements) |
| Defender output | — | Sigma / ATT&CK / Atomic mapping for every finding (`detection-mapping`) |

### Business logic: what changed

Upstream `hunt-business-logic` cites 25 reports, mostly coupon races and negative quantities. The knowledge base holds 603 HackerOne reports in the class (401 labelled Business Logic Errors) and 77 write-ups tagged payment tampering or bypass. The fork splits the class three ways:

| Skill | Covers | Cited |
|---|---|---|
| `hunt-business-logic` (backfilled) | client-supplied price, amount, currency or payee; validate one value and persist another; rounding and split payments; rewards on unpaid states; ledger totals over duplicates; claiming unowned listings or namespaces; abuse of automated thresholds. New `references/business-logic-matrix.md` test matrix | 25 → 53 |
| `hunt-entitlement-paywall` | plan-gated features reachable from a free account, seat and quota limits enforced at the wrong moment, trials and retention offers, premium content and licence services | 21 |
| `hunt-workflow-bypass` | approval and review steps, verification enforced by screens only, re-authentication prompts, and state that does not end after a ban, removal or deletion | 26 |

### Compared with ARTEX and artex-oc

[ARTEX](https://github.com/BaaRai/ARTEX) is a self-hosted agent platform (Go server, sandboxed runners, egress guard) whose 15 scenario skills drive its own toolchain; [artex-oc](https://github.com/xaccefy/artex-oc) ports those skills to OpenCode and adds 81 web-testing manuals taken from a third repository. Both are AGPL-3.0, and artex-oc's web manuals come from a repository with no license, so **no text was copied from either**: their skill lists were used as a checklist of topics, and every new skill here is written from the knowledge base and cites public reports.

| Their skill | Here |
|---|---|
| business-logic manuals | `hunt-business-logic` (backfilled), `hunt-entitlement-paywall`, `hunt-workflow-bypass` |
| HTTP parameter pollution, type juggling, Java char-narrowing ("ghost bits") | `hunt-parser-differential` |
| expression language, JNDI, XSLT injection, Java web frameworks | `hunt-expression-injection` (with `hunt-springboot`, `hunt-deserialization`) |
| WAF bypass techniques | `hunt-waf-bypass` |
| Django / DRF pentest | `hunt-django` |
| patch-diff | `patch-diff-analysis` |
| codeaudit, third-party code review, SAST | `whitebox-code-audit` (with `audit-oss-library`) |
| 401/403 bypass, CSP bypass, dangling markup, DNS rebinding, cache deception, HTTP/2, smuggling, CRLF, email header injection, prototype pollution, source-code management leaks, SSO/SAML/OAuth, GraphQL, WebSocket, LLM prompt injection | already covered by upstream or earlier fork skills (`hunt-auth-bypass`, `hunt-xss`, `hunt-html-injection`, `hunt-ssrf`, `hunt-cache-poison`, `hunt-http-smuggling`, `hunt-crlf-injection`, `hunt-email-abuse`, `hunt-prototype-pollution`, `hunt-source-leak`, …) |
| finding evidence, Android surface, API and SPA recon | `evidence-hygiene`, `apk-redteam-pipeline`, `hunt-mobile-webview-deeplink`, `hunt-shadow-api`, `hunt-spa-api`, `web2-recon` |
| bbot, nuclei, ScopeSentry, Playwright, Ghidra, rea wrappers | not ported: they drive ARTEX's own services; `bb-local-toolkit` and `security-arsenal` cover the tools generically |
| login-crypto replication, authenticated-session acquisition | not ported yet |
| EDR bypass | intentionally not included |

What this fork has that they do not: cited public reports behind every hunt skill, the offline knowledge base and `cbh kb`, the remediation / retest / detection lifecycle, and the engine routing and gates (lint, leak guard, doc counts, citation check) that keep the skills consistent.

New skills: `hunt-info-disclosure`, `hunt-access-control-matrix`, `hunt-app-dos`, `hunt-crlf-injection`, `hunt-email-abuse`, `hunt-prototype-pollution`, `hunt-file-processing`, `hunt-crypto-misuse`, `hunt-mobile-webview-deeplink`, `hunt-electron-desktop`, `hunt-browser-extension`, `hunt-entitlement-paywall`, `hunt-workflow-bypass`, `hunt-parser-differential`, `hunt-expression-injection`, `hunt-waf-bypass`, `hunt-django`, `kb-precedent-search`, `remediation-advisor`, `fix-retest`, `detection-mapping`, `cve-exposure-triage`, `patch-diff-analysis`, `whitebox-code-audit`, `audit-oss-library`, `internal-ad-methodology`, `adversary-emulation-planner`.

How they were built — the same COLLECT → CLASSIFY → COVERAGE → DRAFT → CURATE → VERIFY loop as `research/reports/`, fed from the knowledge base:

```bash
python3 research/kb/harvest_kb.py --kb cyber_kb.jsonl.gz      # corpus → research/reports/raw/kb/ (harvest_h1 shape)
python3 research/reports/report_coverage.py                   # gaps per class
python3 research/kb/kb_evidence.py --skill hunt-app-dos       # evidence pack: reports, fixes, CVE×KEV, Sigma, Atomic
python3 research/kb/verify_kb_citations.py                    # every cited report exists and matches the class
cbh kb index --from cyber_kb.jsonl.gz && cbh kb search "graphql exposes email" --kind report
```

The skills are plain Agent Skills (`SKILL.md` + `references/`) and load in any harness that reads them — Claude Code, OpenCode and the others in [docs/multi-harness.md](docs/multi-harness.md). Agents without a shell can use the same knowledge base through PentAGI's `kb_search`, `kb_read` and `cve_lookup` tools. As with the upstream skills, the effect on real hunting has not been measured yet; `eval/` is the place to do it.

Details: [research/kb/README.md](research/kb/README.md) · [docs/credits.md](docs/credits.md#knowledge-base-grounded-skills-kb-skills) · [CHANGELOG.md](CHANGELOG.md).

---

## How it works

A 6-phase, non-linear workflow — **recon → map & rank → hunt → validate → report** — with scope enforced in code and a **7-Question Gate** before anything is submitted. Two ways to drive it:

- **Plain English** — describe what you're testing and the relevant skill loads automatically.
- **`/hunt` scaffold + `cbh` CLI** — engagement-folder structure, state, and orchestration.

→ [Usage guide & worked example](USAGE.md) · [6-phase architecture & skill-to-phase map](docs/architecture.md) · [`cbh` CLI](docs/cbh-cli.md)

---
## Authorization

These skills are intended for assets you **own** or have **written authorization to assess** (bug-bounty in-scope assets, pentest engagement letters, CTF challenges, your own infrastructure).

The skills include validation gates that auto-trigger when you point Claude at unverified third-party targets — `triage-validation`'s 7-Question Gate explicitly asks whether the asset is in scope (Q3) and on the program's accepted-impact list (Q2). The `bugcrowd-reporting` skill includes researcher-side hygiene (Bugcrowdninja alias, account-state restoration, friendly-tester posture) that signals legitimate authorized testing to the target's fraud team.

The bundle explicitly **excludes**: weaponizing 0-days against unauthorized targets, post-exploitation tooling, malware development, mass-targeting infrastructure. See [`SECURITY.md`](SECURITY.md) for the full posture.

> **Heads-up — Anthropic runtime cyber safeguards.** Anthropic's models apply real-time safeguards that **block "vulnerability exploitation or offensive security tooling development" by default** — so even *authorized, in-scope* work can hit a refusal that isn't this bundle's doing. If you do authorized offensive security (pentest / bug bounty / red team), enroll in Anthropic's **free, application-based [Cyber Verification Program (CVP)](https://claude.com/form/cyber-use-case)** to get safeguards adjusted for legitimate dual-use work. (Mass data exfiltration and ransomware development stay prohibited and are *not* adjustable.) Details: [Anthropic — real-time cyber safeguards](https://support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude).

### Why your model switched mid-session

Separate from refusals, and easy to miss. On **Opus 5**, a narrow set of higher-risk cyber requests —
Anthropic names *exploit generation*, *binary-based vulnerability scanning* and *penetration testing* —
**fall back to Opus 4.8** rather than being refused. You get a notice and the response is labelled with
the model that answered, but in a long agentic run that is easy to scroll past, so it can look like
Opus 5 quietly got worse. See [why Claude switched models](https://support.claude.com/en/articles/16049681-why-claude-switched-models-in-your-conversation-with-opus-5).

What to do depends on what you are actually doing:

| Situation | What helps |
|---|---|
| **Auditing your own code** — reviewing a repo you own for defects | Say so. "Defensive review of my own repo", "check this against the OWASP Top 10", "secure refactor to remediate" describe the work accurately and read as remediation. This is not a workaround; the work genuinely is defensive. |
| **Authorized offensive work** — live engagement, PoC for a bounty submission | This is what the bundle is for, and the supported route is [CVP](https://claude.com/form/cyber-use-case). Do not reword an offensive engagement to look defensive to get past a classifier — enroll instead. |
| **You just want the switching off** | Settings → Capabilities disables automatic model switching. |

`/hunt` states the engagement frame (authorized, scope-bounded, remediable finding) on its first turn
for exactly this reason — engagement context belongs in the session explicitly, not implied.

---

## Documentation

| Doc | Contents |
|---|---|
| [`README.md`](README.md) | This file — overview, quickstart, scope, skill summary |
| [`INSTALL.md`](INSTALL.md) | Full setup with Burp MCP integration and optional skill regenerator |
| [`USAGE.md`](USAGE.md) | Workflow walkthrough · decision tree · worked engagement example |
| [`docs/architecture.md`](docs/architecture.md) | 6-phase architecture · skill-to-phase mapping · engagement composition |
| [`docs/cbh-cli.md`](docs/cbh-cli.md) | `cbh` CLI — native runner orchestrating recon + classify + triage + report |
| [`docs/cve-coverage.md`](docs/cve-coverage.md) | CISA KEV coverage snapshot — refreshed weekly via the workflow template at `docs/automation/cve-refresh.yml.template` |
| [`docs/credits.md`](docs/credits.md) | Full attribution: 57 original + 20 community + 8 vendored skills |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | PR guidelines · skill quality standards · scope |
| [`SECURITY.md`](SECURITY.md) | Authorized-use posture · responsible disclosure · what's excluded |
| [`LICENSE`](LICENSE) | MIT |
| [`NOTICE`](NOTICE) | Upstream-skills attribution · no-redistribution note |
| [`LICENSE-CONTENT`](LICENSE-CONTENT) | CC BY 4.0 (skill methodology, wordlists, docs) |

---

## Why this exists

Most bug-hunting Claude setups are either too generic (one big "security" prompt) or too fragmented (you bookmark 30 disclosed reports and re-read them every engagement). Neither scales past the second target.

This bundle was built and validated through authorized engagements that exposed different capability gaps:

**Bug-bounty engagement** — surfaced four gaps a starter 3-skill stack could not close:

1. **No hypothesis discipline** — drafts written before validation → wasted hours, hurt validity ratio
2. **No per-program reporting tactics** — VRT defaults auto-downgraded P3-worthy findings to P4
3. **No engagement coordination** — findings, evidence, and submission IDs scattered across folders
4. **No evidence hygiene** — screenshots leaked cookies and victim PII

**External red-team engagement** — exposed five additional gaps that bug-bounty defaults made worse:

1. **Conservative defaults retracted real findings** — WAPT mindset stopped tests early on defended targets where red-team continuation would have surfaced bypass chains → `redteam-mindset`
2. **No mid-engagement situational awareness** — client SOC patched confirmed SQLi within 30 min; external attacker locked 14 accounts during a live test session — both invisible without explicit detection methodology → `mid-engagement-ir-detection`
3. **No enterprise-platform attack chains** — M365 + Entra ID, on-prem SharePoint, Cisco SSL VPN, vCenter, and 7 Android APKs all needed current 2024-2026 CVE knowledge and platform-specific tradecraft → `m365-entra-attack`, `okta-attack`, `hunt-sharepoint`, `hunt-aspnet`, `hunt-ntlm-info`, `vmware-vcenter-attack`, `enterprise-vpn-attack`, `apk-redteam-pipeline`
4. **No client-facing deliverable format** — bug-bounty report templates don't fit enterprise red-team where output is a 50KB+ MD + DOCX with embedded screenshots → `redteam-report-template`
5. **No post-credential escalation model** — when recon yielded credentials (AWS keys, JWTs, GCP JSON), it was unclear what they granted or how to escalate → `cloud-iam-deep`

The per-class `hunt-*` skills address gap-zero (*"what should I look for in webapps"*) — the original 24 codifying patterns from 681 disclosed HackerOne reports, with 20+ framework/surface skills added by the community v3 expansion — Claude knows the actual chain templates real triagers paid for, not abstract OWASP Top 10. The enterprise-platform and red-team-tradecraft layers address what bug-bounty alone cannot: external red-team engagements against monitored enterprise targets.

---

## Roadmap

- [x] HackerOne MCP integration — [`mcp/hackerone/`](mcp/hackerone/README.md): disclosed-report duplicate search, program stats and scope; optional logged-in mode for private programs and your own reports
- [ ] Per-engagement memory layer — pattern recall across targets
- [x] Industry-specific hunt skills — `hunt-fintech-graphql` shipped; `hunt-healthcare-fhir`, `hunt-gov-compliance` still open
- [x] Program-scope importer — `cbh scope import` builds `scope.md` from a program's published scope (HackerOne, Bugcrowd, Intigriti, YesWeHack via [bounty-targets-data](https://github.com/arkadiyt/bounty-targets-data); HackerOne MCP output for private programs; or pasted program text), failing closed on anything ambiguous — see [`cbh` CLI](docs/cbh-cli.md)
- [ ] Refresh `hunt-*` skills with newer disclosed reports (re-run `public-skills-builder`)
- [ ] Additional enterprise-platform skills — `citrix-netscaler-deep`, `f5-bigip-attack`, `ad-cs-attack` (AD Certificate Services)
- [ ] Refresh enterprise-VPN CVE matrix quarterly to track 2026 advisories
- [ ] Update architecture SVG to include the 7-skill enterprise-platform layer

---

## Sponsors

<p align="center">
  <a href="https://www.apismart.ai/"><picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/sponsors/apismart-dark.png">
    <img alt="ApiSmart" src="assets/sponsors/apismart-light.png" width="210">
  </picture></a>
</p>

**[ApiSmart](https://www.apismart.ai/)** unifies leading LLM, image, and video models through one OpenAI-compatible API. Use one key to switch models, simplify billing, and improve reliability with automatic failover.

<p align="center">
  <a href="https://threatwatch360.com"><picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/sponsors/tw360-dark.svg">
    <img alt="ThreatWatch360" src="assets/sponsors/tw360-light.svg" width="430">
  </picture></a>
</p>

**[ThreatWatch360](https://threatwatch360.com)** is an AI-powered offensive-security platform: continuous Attack Surface Management, AI-assisted penetration testing, brand protection, dark-web monitoring, and Cyber Threat Intelligence in one platform. Validated findings with proof-of-concept and business-impact prioritization — signal over alert fatigue.


---

## About

Operational tradecraft accumulated across bug-bounty engagements and authorized pentests, codified into Claude skills. Platform-agnostic — slot into any engagement workflow you already use, or none.

**Author:** [ElementalSoul](https://github.com/elementalsouls) · GenAI Security Research

**Sister project:** [Claude-OSINT](https://github.com/elementalsouls/Claude-OSINT) — paired skills for the recon phase that this bundle picks up after. Its two recon skills (`offensive-osint`, `osint-methodology`) are **canonically maintained here** and re-exported there, so the two are byte-identical. **Installing both is safe:** each bundle's installer (`install.sh` on macOS/Linux, `install.ps1` on Windows) records a manifest, the script skips re-copying an identical skill, and `--uninstall` keeps any skill the other bundle still owns — uninstalling one never breaks the other.

**Vendored foundation:** [shuvonsec/claude-bug-bounty](https://github.com/shuvonsec/claude-bug-bounty) — methodology, validation, reporting, payload library (8 of 112 skills + 16 slash commands)

**Generator tool used (not vendored):** [shuvonsec/public-skills-builder](https://github.com/shuvonsec/public-skills-builder) — used to scaffold per-class skills from H1 disclosed reports

**Inspirations:**
- [archangel / douglasday](https://hackerone.com/) — top-10 H1 hunter; per-class skill pattern
- [Trail of Bits — `trailofbits/skills`](https://github.com/trailofbits/skills) — skill-authoring discipline
- [SecSkills — `trilwu/secskills`](https://github.com/trilwu/secskills) — subagent pattern

**Tool inventory:**
- [PortSwigger Burp Suite + MCP Server extension](https://portswigger.net/burp)
- [ProjectDiscovery](https://github.com/projectdiscovery) — subfinder · dnsx · httpx · katana · nuclei
- [SecLists](https://github.com/danielmiessler/SecLists) · [Assetnote Wordlists](https://wordlists.assetnote.io/)

## License

This project is dual-licensed:

- **Code** (Python helpers, shell scripts) — [MIT](LICENSE).
- **Content** (skill methodology, wordlists, regex catalogs, severity rubrics, docs) — [Creative Commons Attribution 4.0 International](LICENSE-CONTENT) (CC BY 4.0).

To be precise about the boundary: **`*.py`, `*.sh`, and other source files are MIT; `*.md` documentation, wordlists, regex catalogs, and rubrics are CC BY 4.0.**

Reuse the content freely — including commercially — as long as you credit **Sachin Sharma / Claude-BugHunter** and link back to this repository. See [`NOTICE`](NOTICE) for upstream-skills attribution.

---

> *"Give Claude the right skill and it stops being a chatbot. It becomes an operator."*
