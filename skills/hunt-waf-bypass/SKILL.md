---
name: hunt-waf-bypass
description: Hunting skill for getting a confirmed web vulnerability past a web application firewall or in-application filter during authorized testing — fingerprinting the WAF, isolating which payload property it matches, then varying one property at a time (encoding and double encoding, case, location and method, content type and JSON or multipart bodies, body size past the inspection limit, alternate syntax for XSS and SQLi, Unicode escapes), application sanitizer and blocklist bypasses, and routes around the WAF (origin IP, sibling hosts, unprotected methods). Built from 25 cited HackerOne reports out of 59 in the class plus 68 WAF-bypass write-ups. Use when a payload for a real bug is blocked. The bypass is never the finding on its own; report the vulnerability behind it.
sources: hackerone_public, kb_corpus, pentesterland
report_count: 25
---

## Crown Jewel Targets

- **A confirmed vulnerability that the WAF blocks** — XSS, SQLi, SSTI, RCE, path traversal. This skill makes it exploitable; it does not replace finding it.
- **In-application sanitizers and blocklists** — SVG, Markdown, rich text, URL and IP filters. Bypasses here pay more than WAF bypasses because the fix is in the application.
- **Origin servers behind a CDN** — only with the attack they enable.

## Attack Surface Signals

- Block pages and headers: `cf-ray`, `x-akamai-*`, `x-amz-cf-id` with 403, `x-sucuri-id`, `server: AkamaiGHost`, F5 support ids, ModSecurity 403/406 pages.
- Different responses for the same payload in query vs body, GET vs POST, JSON vs form.
- Large request bodies accepted; inspection limits are often a few kilobytes.
- DNS history, certificate transparency and mail headers pointing at hosting outside the CDN.

## Step-by-Step Hunting Methodology

1. **Confirm the bug with a harmless marker** (unique string reflection, SQL error, arithmetic). If the marker is already blocked, there is nothing to bypass yet.
2. **Fingerprint the blocker.** Note the block response (status, body, headers). Decide whether it is a WAF (same block page across paths) or the application (error in the app's own format).
3. **Bisect the payload.** Remove parts until it passes; the last removed token is what the rule matches (`<script`, `onerror=`, `union`, `select`, `../`).
4. **Vary one property at a time** and record the result in a table:
   - encoding: URL, double URL, HTML entities, Unicode escapes in JSON (`<`), overlong or non-standard characters;
   - case and whitespace: mixed case, tabs, newlines, comments (`/**/`), null bytes;
   - location: query → body → header → cookie → path segment → JSON key;
   - method and type: GET/POST/PUT, form ↔ JSON ↔ multipart ↔ XML, missing or wrong `Content-Type`;
   - size: pad the body beyond the inspection limit before the payload;
   - syntax: alternate tags and handlers for XSS, alternate operators and functions for SQLi (`hunt-xss`, `hunt-sqli`).
5. **Route around.** Look for the origin (DNS history, certificates, mail headers, other hosts on the same IP range) and for sibling hosts serving the same code without the CDN. Send the blocked payload to the origin only if it is in scope.
6. **Stop at the proof.** One working payload that demonstrates the underlying impact, not a list of every bypass.

## Payload & Detection Patterns

### Property table (fill while bisecting)
```
property         variant                         blocked?
baseline         <img src=x onerror=alert(1)>    yes
case             <iMg sRc=x OnErRoR=alert(1)>    yes
handler          <details open ontoggle=...>     no   ← rule list incomplete
location         same in JSON body               no
encoding         %253Cimg...                     no   ← app double-decodes
```

### Body size past inspection
```bash
python3 -c "print('a='+'A'*9000+'&q=<payload>')" > body.txt
curl -s -X POST https://target.example/search --data-binary @body.txt -o /dev/null -w '%{http_code}\n'
```

### JSON Unicode escapes
```json
{"q": "<img src=x onerror=alert(document.domain)>"}
```

### SQLi syntax alternatives
```
' OR 1=1--          →  ' OR 2>1--
UNION SELECT        →  UNION/**/SELECT   UNION ALL SELECT   JSON operators (->>, @>) in JSON-capable databases
SLEEP(5)            →  BENCHMARK, pg_sleep, WAITFOR DELAY  (time-based only with program permission)
```

## Common Root Causes

- Signature rules that inspect one decoding, one location or the first N bytes.
- Applications decoding more than the WAF (double decoding, JSON escapes, multipart parsing).
- Blocklist filters in the application instead of context-aware output encoding or parameterized queries.
- Origins that accept traffic from anywhere instead of only from the CDN.

## Bypass Techniques

- Rule on GET query → POST body, JSON body, header.
- Rule on tag or keyword → alternate tag, handler, function or operator.
- Rule on decoded input → double encoding when the application decodes twice.
- Inspection limit → padding before the payload.
- CDN WAF → origin IP or sibling host, in scope only.

## Gate 0 Validation

1. The underlying vulnerability is real and demonstrated with impact (`hunt-xss`, `hunt-sqli`, etc.).
2. Show the blocked request and the passing request side by side.
3. Origin-IP reports include the blocked-through-CDN / working-on-origin pair.
4. No denial-of-service style payloads, no mass scanning against the WAF, no attempts to disable or tamper with the WAF itself.

## Real Impact Examples

### Scenario A: incomplete fix, double encoding
A 404 page XSS was "fixed" with a WAF rule; double-encoded non-standard characters passed the rule and the application decoded them back into a working payload (<https://hackerone.com/reports/716761>).

### Scenario B: managed rule set misses SQLi variants
A cloud provider's managed SQLi rule set missed several payload variants that the backend database still executed (<https://hackerone.com/reports/3591725>).

## Related Skills & Chains

- `hunt-parser-differential` — the WAF and the application read the same request differently.
- `hunt-xss`, `hunt-sqli`, `hunt-ssti`, `hunt-lfi` — the vulnerability behind the WAF.
- `hunt-http-smuggling` — requests the WAF never sees as separate.
- `detection-mapping` — which detections the bypass evaded, for the defender's report section.
