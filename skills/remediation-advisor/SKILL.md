---
name: remediation-advisor
description: Use when a vulnerability is confirmed and the next question is how the organization fixes it — writing the remediation section of a report or pentest deliverable, answering "how do we fix this", reviewing a developer's proposed patch, choosing between a quick mitigation and a root-cause fix, or mapping a finding to its CWE. Turns a finding into root cause, the fix that removes the bug class (not the payload), framework-specific idioms, defense in depth, the incomplete fixes that get bypassed, and the regression test that proves it. Grounded on the fix and root-cause sections of 1,779 full HackerOne write-ups across 197 weakness labels and 239 fix-bypass reports. Composes with fix-retest (prove the fix holds), detection-mapping (catch exploitation while the fix ships) and the hunt-* skill of the class.
sources: hackerone_public, kb_corpus, owasp_cheatsheets, cwe
---

# Remediation Advisor: from finding to a fix that holds

A report that proves a bug and then says "sanitize user input" has done half the job.
The organization needs to know **why the code was wrong, what change removes the whole
class, and how to tell the fix worked**. Reporters' own fix advice in disclosed reports is
often the weakest part of the write-up: "escape special characters", "put it behind a WAF",
"block 127.0.0.1". Each of those has a disclosed bypass in the corpus.

This skill writes the remediation section a developer can act on and a reviewer can check.

## Remediation output contract

Every finding gets these six parts, in this order. Keep each short; link, don't lecture.

1. **Root cause, one sentence, in code terms.** Name the trust boundary and the missing
   check: "the export handler fetches a user-supplied URL with the server's network
   position and validates the hostname with a different parser than the HTTP client uses."
   Not "SSRF exists".
2. **CWE** (the most specific one that fits) and the class it belongs to. Use
   `references/fix-catalog.md` for the mapping.
3. **The fix** — the change that removes the bug class at its root, for the stack in use.
   Prefer a structural fix (parameterized query, allowlist of actions, authorization in one
   middleware, safe API) over a filter. Give the idiom for the framework you saw.
4. **Quick mitigation**, only if the real fix takes longer than a release: what reduces
   exposure today (feature flag, WAF rule as a stopgap, config change, credential
   rotation). Label it as temporary.
5. **What not to do** — the incomplete fix this class is famous for (see the catalog's
   "bypassed fixes" column). Developers reach for it first.
6. **Verification** — the regression test to add and the retest the hunter will run
   (hand to `fix-retest`). A fix without a test is a fix that regresses.

Add **cleanup** when the bug exposed data or credentials: rotate what leaked, invalidate
sessions/tokens, review logs for prior exploitation (use `detection-mapping`).

## The four rules that separate fixes from patches

**1. Fix the class, not the payload.** A blocklist of the reported payload is the single
most common incomplete fix. `..` gets stripped, then `....//` works. `<script>` gets
removed, then `<svg onload>` works. `127.0.0.1` is blocked, then `0x7f.1` works. In the
corpus, fix-bypass reports cluster exactly here: path traversal (the Apache 2.4.49 fix was
bypassed in 2.4.50 by double encoding — CVE-2021-41773 → CVE-2021-42013), sanitizers
(a Rails HTML sanitizer fix shipped incomplete and got a second CVE), redirect
validation, and SSRF filters.

**2. Validate with the same component that acts.** Parser differentials are a root cause
in their own right: a URL checked with one parser and fetched with another
(<https://hackerone.com/reports/3887969>); a hostname validated, then re-resolved at fetch
time so DNS rebinding swaps the address (<https://hackerone.com/reports/3473145>); an IDN
decoder whose output is not re-validated by the URL parser that consumes it
(<https://hackerone.com/reports/4129950>). The fix is to check the value the sink will use,
after every decode, normalization and resolution — and for network fetches, to connect to
the IP you validated.

**3. Put the check where every path passes.** Authorization added to the one endpoint the
report named leaves the GraphQL mutation, the mobile API and the export job open. Fix
access control in the shared layer (policy object, middleware, query scope tied to the
session's tenant) and add a test that enumerates every route. The corpus' largest
fix-bypass group is improper access control (18 of 239).

**4. Remove the capability if nobody needs it.** The most robust fixes in the corpus
delete the dangerous surface: drop the free-form `sort_query` string in favour of a typed
input (<https://hackerone.com/reports/3694007>), stop passing an untrusted GraphQL filter
to an evaluator that supports `$where` (<https://hackerone.com/reports/3782701>), disable
custom JS tracers on a public RPC (<https://hackerone.com/reports/3966160>), use
`SafeConstructor` for YAML (<https://hackerone.com/reports/1807214>). Ask whether the
feature needs to accept that input at all before designing a filter for it.

## Choosing the fix: decision order

```
Can the dangerous capability be removed or made typed?        → remove / type it
Is there a safe API that cannot express the attack?            → use it (parameterized SQL,
                                                                  execFile with argv, safe YAML,
                                                                  context-aware template escaping)
Must arbitrary input reach the sink?                           → allowlist (schemes, hosts,
                                                                  actions, fields), validated
                                                                  at the sink, after decoding
Is the risk in who may call it, not what is sent?              → authorization in the shared
                                                                  layer + tenant-scoped queries
Is it an exposure (secret, debug, data) rather than a flaw?    → remove + rotate + prevent
                                                                  (build/CI check)
None of the above ships this release?                          → temporary mitigation, labelled,
                                                                  with an owner and a date
```

## Severity of the remediation itself

Say which fix is **sufficient** and which is **defense in depth**. Example for SSRF:
allowlisting destinations and connecting to the validated IP is sufficient; IMDSv2,
egress firewalling and a dedicated fetcher service are defense in depth that also cap the
next bug. Never present a defense-in-depth control (WAF, CSP, rate limit) as the fix for a
flaw it only makes harder to exploit.

## Framework idioms

Give the developer the line they will type. The catalog has the table; the patterns that
cover most findings:

| Class | Root-cause fix (generic) | Idiom examples |
|---|---|---|
| SQL injection | parameterized queries; allowlist identifiers (sort/column names) | `cursor.execute(sql, params)`, JPA `setParameter`, Django ORM without `extra()`/`raw()` concatenation, allowlist dict for `ORDER BY` |
| XSS | context-aware output encoding by the template engine; sanitizer for rich text; CSP as depth | React/Vue/Jinja autoescape left on, no `dangerouslySetInnerHTML`/`v-html`/`|safe` on user data; DOMPurify for HTML; Trusted Types |
| SSRF | allowlist destinations; resolve once, connect to the validated IP; block redirects or re-validate each hop | dedicated egress proxy with allowlist; IMDSv2; no raw `fetch(userUrl)` |
| IDOR / BOLA | authorize object access against the session principal and tenant on every read and write | query scoped by owner (`current_user.documents.find(id)`), policy objects (Pundit, CanCanCan, Django object permissions, Spring `@PreAuthorize` with a domain check) |
| Path traversal | map user input to an ID, never to a path; else canonicalize then verify prefix | `realpath` + `startswith(base + sep)`, `Path.resolve().is_relative_to(base)`, generated filenames |
| Command injection | no shell; argv arrays; allowlist the program and options; `--` before user args | `subprocess.run([...], shell=False)`, `execFile`, `ProcessBuilder(list)` |
| Deserialization | never deserialize untrusted data with a type-polymorphic format; use data-only formats | JSON with schema; `yaml.safe_load`; Jackson without default typing; signed + typed payloads |
| CSRF | SameSite cookies + per-request token on state change; no state change on GET | framework CSRF middleware left on; `SameSite=Lax/Strict` |
| Open redirect | redirect to an allowlisted path or ID, not a URL | relative-path only, parsed and compared, scheme fixed |
| Secrets / info disclosure | remove from responses and artifacts; rotate; prevent in CI | secret scanning in CI, production error pages, debug off, source maps not public |

## When the reporter's suggested fix is wrong

Review the fix proposed in a report (or in a developer's PR) against the bypass history of
its class before endorsing it. Red flags:

- a regex or blocklist on the payload ("strip `../`", "reject `<script>`", "block private
  IPs by string compare");
- validation in the client, or only in the endpoint that was reported;
- "add a WAF rule" as the fix;
- a check before a decode, a redirect, a DNS resolution or a second parser;
- a fix that hides the symptom (generic error message) while the flaw remains
  (the query still runs, the file is still read).

Rewrite these as structural fixes and keep the stopgap only as the temporary mitigation.

## Ground the advice in precedent

Before writing the remediation, look up how the same class was fixed — and bypassed —
elsewhere. Use the knowledge-base tools your harness exposes (`kb_search`, `kb_read`), or
the CLI:

```bash
cbh kb search "<class> incomplete fix bypass" --kind report --limit 10
cbh kb search "<framework> <class> fix" --kind report
cbh kb read <hackerone report url>      # read its Fix / Root cause sections
```

Cite one or two precedents in the deliverable when they make the case for the structural
fix ("this exact filter was bypassed in …").

## Report section template

```markdown
### Remediation

**Root cause.** <one sentence: trust boundary + missing/incorrect check, in code terms>
**Weakness.** CWE-<id> <name>

**Fix (required).** <the structural change for this stack, with the idiom>
**Temporary mitigation (until the fix ships).** <stopgap, owner, date> — optional
**Avoid.** <the incomplete fix this class is known for, and why it fails>
**Defense in depth.** <controls that cap the next bug of this class>

**Cleanup.** <rotate / invalidate / review logs> — when data or credentials were exposed
**Verification.** <regression test to add> · retest: <what the hunter will replay>
```

## References

- `references/fix-catalog.md` — per class: CWE, root cause, required fix, framework
  idioms, the bypassed fixes, defense in depth, the regression test. Thirty classes.

## Related skills

- `fix-retest` — replay the finding and its known bypasses against the patched build.
- `detection-mapping` — what exploitation looks like in logs, while the fix ships.
- `cve-exposure-triage` — when the fix is "upgrade", decide what to patch first.
- `report-writing`, `redteam-report-template` — where the remediation section goes.
- The `hunt-*` skill of the class — its "Common Root Causes" section feeds part 1.
