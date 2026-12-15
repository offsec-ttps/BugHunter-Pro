---
name: fix-retest
description: Use when a reported vulnerability has been marked fixed and must be verified — a retest request from a client or program, a "please confirm the fix" ticket, a remediation-validation phase of a pentest, a re-opened report, or checking whether a patch is complete before disclosure. Replays the original proof, then the bypass variants that broke incomplete fixes of the same class, across every entry point and deployment, and returns a verdict (fixed, partially fixed, not fixed, cannot verify) with evidence. Grounded on 239 disclosed fix-bypass, incomplete-fix and regression reports. Composes with remediation-advisor (what a complete fix looks like), regression-hunting (what changed since), triage-validation and the hunt-* skill of the class.
sources: hackerone_public, kb_corpus, cve
---

# Fix Retest: prove the fix holds

A fix is a hypothesis: "this change removes the bug". The retest is the experiment. The
original payload failing proves only that **that payload** fails. The corpus holds 239
disclosed reports titled "bypass of the fix for #…", "incomplete fix for CVE-…",
"regression", "still vulnerable" — the fix stopped the reported string and left the class
open. Each of those was a retest that someone else ran later, and paid for.

## Verdicts

| Verdict | Meaning | Evidence required |
|---|---|---|
| **Fixed** | Original proof and every applicable bypass variant fail, on every entry point in scope, in the deployed build | The replay transcript with the failing responses, the variant list, the build/version tested |
| **Partially fixed** | Original proof fails; a variant, another entry point, or another environment still works | The working variant's request and response — this is a new finding, report it as a bypass |
| **Not fixed** | The original proof still works | Same request, same response as the original report, with the date and build |
| **Cannot verify** | The fix cannot be reached (feature removed, environment down, credentials revoked, out of scope now) | What blocked the test; what would be needed |

"Feature removed" is a valid **Fixed** only when the removed surface was the only path to
the vulnerable code — confirm the code path is gone, not just the button.

## Retest protocol

### 1. Re-establish the baseline
- Read the original report and its reproduction steps; note the exact request, the account
  roles involved and the observed impact.
- Identify **what the fix changed**: release notes, commit, advisory, or the developer's
  description. If none is available, ask — a retest against an unknown change is a guess.
- Confirm the environment runs the fixed build (version header, changelog, a behaviour the
  fix introduced).

### 2. Replay the original proof, exactly
Same method, path, parameters, headers, account roles and ordering. If it still works:
**Not fixed** — stop and report. If it fails, record **how** it fails (validation error,
403, generic error, different content). "A generic error" can mean the payload is still
processed and only the message changed — check the side effect, not the message.

### 3. Attack the fix, not the payload
Use the class's bypass matrix below. Select the variants that defeat the kind of fix that
was applied: a blocklist invites encodings; a check in one handler invites sibling handlers;
a check before a transformation invites the transformation.

### 4. Sweep the siblings
The same flaw usually lives in more than one place. Retest:
- every entry point to the same function — REST, GraphQL, mobile API, legacy `/v1/`, bulk and
  export endpoints, webhooks, background jobs;
- the same pattern elsewhere in the code base (other parameters with the same parser, other
  protocols in the same library — CRLF fixed in one protocol of a client library while three
  others stayed open: <https://hackerone.com/reports/3963494>, <https://hackerone.com/reports/3481595>);
- every environment and client in scope (web, iOS, Android, desktop, regional deployments).

### 5. Check for regressions the fix introduced
A fix can break neighbouring security controls: a new redirect handler that loses scheme
validation (<https://hackerone.com/reports/1962951>), a new cache that ignores identity
(<https://hackerone.com/reports/3761647>), a refactor that drops a connection-reuse check
(<https://hackerone.com/reports/3788506>).

### 6. Record and report
Use the retest record template below. A **Partially fixed** verdict is a new report: title
it "Bypass of fix for <original>", include the original reference, and hand the root cause
to `remediation-advisor` — the first fix usually filtered the payload.

## Bypass matrix: the incomplete fixes the corpus has seen

| Class | Typical incomplete fix | Variants to retest |
|---|---|---|
| Path traversal | strip or block `../` once; check before decoding | `....//`, `..%2f`, `%2e%2e/`, double encoding `%252e`, `..\`, absolute paths, Unicode dots, `;` path parameters (Apache CVE-2021-41773 → CVE-2021-42013: <https://hackerone.com/reports/1400238>) |
| XSS / HTML injection | tag or keyword blocklist; sanitizer config tweak | other tags/events (`svg`, `math`, `details ontoggle`), attribute and JS contexts, mutation XSS, the sanitizer's allowed-tag interplay (Rails sanitizer CVE-2022-32209 → CVE-2022-23520: <https://hackerone.com/reports/1805893>), stored path when only reflected was fixed (<https://hackerone.com/reports/1428207>) |
| SSRF | blocklist of internal IPs or hostnames; DNS check before fetch | decimal/octal/hex/IPv6/`0`, DNS names resolving internally, redirects to internal, DNS rebinding (<https://hackerone.com/reports/3473145>), other fetchers (SVG, PDF renderers: <https://hackerone.com/reports/223203>), IDN/parser differentials (<https://hackerone.com/reports/4129950>) |
| Open redirect | prefix or substring check on the URL | `target.com.evil.com`, `evil.com\@target.com`, `//evil.com`, `/\evil.com`, missing scheme check (`javascript:`) |
| Access control / IDOR | check added on the reported route | sibling routes, GraphQL, bulk/batch, export, older API versions, other HTTP methods, other roles (read-only, invited, removed member: <https://hackerone.com/reports/118718>), "bypass of fix #…" reports on SaaS programs (<https://hackerone.com/reports/1489077>) |
| Rate limit / brute force | limit on one endpoint or keyed on one attribute | alternate endpoints (mobile, API, GraphQL), IP rotation headers, case/whitespace variants of the key, parallel requests (<https://hackerone.com/reports/1363672>) |
| Token / reset / session | expiry added in UI; token deleted lazily | expired tokens, reused tokens, tokens across accounts, old sessions after password change (<https://hackerone.com/reports/1615790>) |
| Referrer / data leak | header on one page | other pages and flows leaking the same token (<https://hackerone.com/reports/997350> → <https://hackerone.com/reports/1015283>) |
| Command / argument injection | escape shell metacharacters | option injection (`--upload-pack`, `-o`), trailing whitespace or dots on Windows (<https://hackerone.com/reports/2721478>), other call sites (<https://hackerone.com/reports/682442>, <https://hackerone.com/reports/3874004>) |
| DNS rebinding / local services | host check on one interface | other platforms (macOS vs Linux), alternate host forms; Node `--inspect` was fixed and bypassed twice (<https://hackerone.com/reports/1069487>, <https://hackerone.com/reports/1714979>) |
| DoS | limit on one input dimension | decompressed size vs body size, nesting depth, other parsers, async paths that escape the handler's try/catch (<https://hackerone.com/reports/3781015>) |
| Memory safety | patch at the crash site | reentrancy and other call orders, variants of the same pattern (<https://hackerone.com/reports/197719> "still heap overflow"), sanitizer run over the fuzz corpus |

For classes not listed, read the class's `hunt-*` skill "Bypass Techniques" section and
search the corpus for its fix bypasses:

```bash
cbh kb search "<class> bypass fix" --kind report --limit 15
cbh kb search "incomplete fix <CVE or component>" --limit 10
cbh kb cve <CVE-ID>        # incomplete-fix CVEs often reference their predecessor
```

## Safety while retesting

Retests run against production more often than original testing does, and often months
later when scope may have changed. Before replaying:

- confirm the asset is still in scope and the retest is authorized (`triage-validation` Q3);
- prefer the least-impact proof that distinguishes fixed from not fixed — a read of your own
  test object instead of another user's data, a timing or OOB signal instead of a full exploit;
- use the test accounts from the original report, not new victims;
- stop at the first working variant: the verdict is already **Partially fixed**.

## Retest record template

```markdown
## Retest — <original report title> (<id / link>)

- **Date / tester:** <date> · <name>
- **Build tested:** <version, commit, header that proves it>
- **What the fix changed:** <summary from release notes / developer>
- **Verdict:** Fixed | Partially fixed | Not fixed | Cannot verify

### Original proof
<request> → <response, showing it no longer works and how it fails>

### Variants tried
| # | Variant | Entry point | Result |
|---|---|---|---|
| 1 | <encoding / sibling / role / environment> | <route> | blocked / works |

### Evidence
<the working variant in full, if any — this is the new finding>

### Notes for remediation
<what the fix filtered vs. what the root cause is; hand to remediation-advisor>
```

## Automation hooks

- **PentAGI:** the `verify_finding` tool runs an independent verifier agent that replays a
  claim and returns `confirmed`, `not_reproduced` or `inconclusive`. Feed it the original
  proof and then each variant as separate claims; any `confirmed` variant means
  **Partially fixed**.
- **cbh:** `cbh diff <target>` after the fix deploys shows status-code flips and changed
  surface worth retesting (see `regression-hunting`).
- Keep the retest record next to the original finding so the next retest starts from it.

## Related skills

- `remediation-advisor` — what a complete fix looks like, and the bypassed-fix catalog.
- `regression-hunting` — continuous retesting of what changed between recon runs.
- `triage-validation` — scope and authorization gates before any retest.
- `detection-mapping` — check whether attempts during the exposure window were logged.
- The `hunt-*` skill of the class — its bypass section extends the matrix above.
