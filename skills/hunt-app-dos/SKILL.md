---
name: hunt-app-dos
description: Hunting skill for application-level denial of service that a program will accept — single-request asymmetric work, not flooding. Covers ReDoS in sanitizers, parsers and header handling, rendering/preview expansions, deep nesting and recursion in JSON/XML/YAML/templates, HTTP/2 protocol exhaustion by version, cache-poisoned DoS, persistent per-user or per-object denial from stored data, image and decompression bombs, GraphQL depth/alias cost, and unbounded fan-out parameters. Includes a measurement method that proves the growth curve without degrading the service, and the scope rules that decide whether DoS is reportable at all. Built from 39 cited HackerOne reports out of 724 in the class.
sources: hackerone_public, kb_corpus, owasp_api_top10
report_count: 39
---

## Crown Jewel Targets

Check scope first: many programs exclude DoS entirely, and nearly all exclude volumetric
or network-layer attacks. Where application DoS is in scope, the paid reports
($2,000–$10,000 in disclosed data) share one property: **a single request, or a handful,
causes disproportionate or persistent harm**.

- **Persistent denial** — stored data that breaks a page for a victim, an organization or
  every viewer. No load needed; the best DoS finding.
- **Asymmetric CPU** — ReDoS, deep nesting, rendering expansions: milliseconds to send,
  seconds to minutes to process.
- **Shared infrastructure** — cache-poisoned errors served to everyone, protocol bugs that
  crash a worker for all tenants.
- **Language runtimes and parsers** in open-source scope (see `audit-oss-library`).

## Rules of Engagement (Read First)

1. **Confirm DoS is in scope** in the program policy. If it says "no DoS", stop.
2. **Never flood.** Prove the curve with small, spaced requests (below) or on your own
   instance of the same software and version.
3. **Persistent DoS: only against your own accounts and objects** — two test accounts,
   victim = your second account. Clean up afterwards.
4. **Stop at the first measurable effect.** A 5-second response at size N and 10 seconds at
   2N is proof; a crashed production worker is not required and may get you banned.

## Attack Surface Signals

- Inputs parsed by regex: email, URL, colour, date/time, user agent, `Accept` headers,
  markdown, syntax highlighting, sanitizers.
- Structured bodies: JSON, XML, YAML, GraphQL, template syntax, search query languages.
- Server-side rendering of user content: previews, mentions, references (`#123`), embeds.
- Uploads that are decoded: images, archives, PDFs, office documents.
- Parameters controlling work: `limit`, `per_page`, `depth`, `from/to`, `ids[]`,
  `recipients[]`, `expand=`, `include=`.
- Server and framework versions with known DoS CVEs (`cve-exposure-triage`).

## Step-by-Step Hunting Methodology

1. **Scope and baseline.** Confirm policy; record the normal response time of each
   candidate endpoint (median of 5).
2. **Fingerprint libraries.** Identify the sanitizer, markdown, date and URL libraries and
   their versions from errors, headers, JS bundles and docs; look up regex and parser CVEs
   with `cbh kb search "<library> redos" ` and `cbh kb cve`.
3. **Regex inputs.** For each regex-parsed field, send the library's known evil input, or
   a generic one (`aaaa…!`, `a@a.a` repeated, nested parentheses), at lengths 1k, 2k, 4k.
   Doubling time per doubling length (or worse) is the signal.
4. **Nesting.** Send nested structures at depth 100, 1,000, 10,000 in every structured body.
   Look for 500s with stack overflow, timeouts, or worker restarts — one request each,
   spaced out.
5. **Expansion.** In rendered content, multiply references, mentions and embeds; measure
   render time as the count grows.
6. **Persistence.** Store oversize or malformed values (names, settings, titles) on your
   own object, then load every page that displays it — as yourself and as your second
   account.
7. **Cache.** If a CDN is present, test unkeyed headers and oversize requests that make the
   origin error, with a cache-buster so only your own key is poisoned (`hunt-cache-poison`).
8. **Uploads.** Images with huge declared dimensions, archives with high compression
   ratios — small files only.
9. **GraphQL.** Measure circular relations at depth 3/5/7 and alias batching
   (`hunt-graphql`).
10. **Report the curve,** not the outage.

## Payload & Detection Patterns

### Growth measurement (safe)
```bash
for n in 1000 2000 4000 8000; do
  p=$(python3 -c "print('a'*$n + '!')")
  t=$(curl -s -o /dev/null -w '%{time_total}' --data-urlencode "q=$p" https://target.com/api/validate)
  echo "$n $t"; sleep 5
done
# exponential: time doubles (or worse) per +N; polynomial: ×4 per doubling (quadratic)
```

### Nesting
```bash
python3 -c "print('['*5000 + ']'*5000)" > nested.json
python3 -c "print('{\"a\":'*5000 + '1' + '}'*5000)" > nested-obj.json
```

### Classic ReDoS inputs by context
```
email      : 'a'*N + '@' + 'a'*N            (on (\w+)+@ style validators)
url        : 'http://' + 'a.'*N + '!'
markdown   : '[' * N, '*' * N, '`' * N      (emphasis and link parsers)
user agent : 'Mozilla/5.0 (' + ' '*N + ')'
html attr  : 'a'*N + '=' inside a sanitized attribute
```

### Billion laughs (XML) — send only to your own instance
```xml
<!DOCTYPE l [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;"> ...]><l>&e;</l>
```

## Common Root Causes

- Backtracking regex engines (PCRE, JavaScript, Python `re`, Ruby before 3.2) with nested
  quantifiers on untrusted input.
- Recursive parsers without depth limits; JSON/YAML/XML libraries with defaults tuned for
  trusted input.
- Server-side expansion without per-request budgets.
- Limits applied after allocation (HTTP/2 headers, decompression).
- Caches storing error responses.
- Stored values used in every page render without length or shape validation.

## Bypass Techniques

- **Length limit on the field** → apply it to the unvalidated alternate path (API vs form,
  import, bulk update).
- **Fixed regex** → the same library usually has sibling patterns (two CVEs for the same
  URL helper, one after the other).
- **Body size limit** → compression (`Content-Encoding: gzip`) expands after the check.
- **Depth limit in JSON** → YAML anchors/aliases, XML entities, GraphQL fragments.
- **Rate limit** → one request is enough when the cost is asymmetric.

## Gate 0 Validation

1. **In scope?** Quote the policy line.
2. **Asymmetry shown?** Request size and count vs. server time, as a table of 3–4 points.
3. **Effect on others?** For persistence, a second account; for shared workers, latency of
   an unrelated endpoint during the measurement (only if safe).
4. **No collateral damage caused?** State how you limited it.
5. **Version and root cause** identified if possible (library + pattern).

Then `remediation-advisor` (limits, linear-time regex engines, timeouts) and
`detection-mapping` (latency and error-rate alerts per endpoint).

## Real Impact Examples

### Scenario A: persistent denial through a stored name
A very long display name made the contacts page fail for every user who had the attacker
as a contact (<https://hackerone.com/reports/1018037>). One write, permanent effect on other
users, no load.

### Scenario B: ReDoS in a sanitizer
An HTML sanitizer's attribute scrubber used a backtracking regex; a crafted attribute in
user content pinned a worker for seconds per render (<https://hackerone.com/reports/1804128>).
The report showed the growth curve and the library version; the fix moved to a linear-time
match.

## Related Skills & Chains

- `hunt-cache-poison` — CPDoS through unkeyed inputs.
- `hunt-graphql` — query cost and depth limits.
- `hunt-file-processing` — decompression and image bombs in converters.
- `hunt-business-logic` — resource abuse that costs money (SMS, email, compute) rather than availability.
- `audit-oss-library` — ReDoS and recursion in libraries and runtimes.
- `cve-exposure-triage` — known DoS CVEs by server version.
