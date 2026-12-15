# Fix catalog

Per class: CWE · root cause · required fix · framework idioms · fixes that got bypassed ·
defense in depth · the regression test. Classes are ordered by how often they appear in the
disclosed-report corpus. "Bypassed" entries cite a disclosed report or CVE pair where an
incomplete fix of exactly that shape was broken.

---

## Information disclosure (secrets, debug, error, listing, PII)
- **CWE:** 200 (generic), 209 error message, 215 debug info, 532 log, 538/548 file/directory listing, 312 cleartext storage, 359 PII.
- **Root cause:** an artifact or response carries data its audience should not see — debug or framework pages in production, verbose errors, public source maps or `.git`, keys compiled into clients, over-broad API serializers.
- **Fix:** remove the data at its source: production config (debug off, generic error pages), serializers with explicit field allowlists, build pipeline that excludes `.git`, `.env`, source maps and backups from the web root. For leaked secrets: **rotate first**, then remove, then add prevention.
- **Idioms:** Django `DEBUG=False`; Spring Boot `management.endpoints.web.exposure.include=health`; Laravel `APP_DEBUG=false`; Rails `config.consider_all_requests_local=false`; DRF/Jackson DTOs instead of returning entities.
- **Bypassed:** deleting the file but not rotating the key; hiding a field in the UI while the API still returns it; blocking `/.git/config` but not `/.git/HEAD` and object paths.
- **Depth:** secret scanning in CI and pre-commit; egress-restricted credentials; short-lived tokens.
- **Test:** response-schema test asserting the sensitive fields are absent; CI job that fails on secrets in build artifacts.

## Broken access control (IDOR / BOLA / BFLA / privilege escalation)
- **CWE:** 639 (user-controlled key), 284/285 (generic), 862 missing, 863 incorrect authorization, 269 privilege management.
- **Root cause:** the server trusts an identifier, role or flag from the request instead of deriving authority from the session; or the check lives only in some entry points.
- **Fix:** authorize every object access against the session principal and tenant in one shared layer; scope queries by owner/tenant so unauthorized rows are unreachable; derive role from server-side state.
- **Idioms:** `current_user.projects.find(id)`; Pundit/CanCanCan policies; Django object-level permissions / `get_queryset` filtered by user; Spring Security method security with domain checks; GraphQL field-level authorization in resolvers, not only in the gateway.
- **Bypassed:** a fix on the reported REST route while the GraphQL mutation, mobile API, export or bulk endpoint stays open; checking role but not tenant; hiding a button. The largest fix-bypass group in the corpus (e.g. "Bypass of fix #…" reports on e-commerce and SaaS programs).
- **Depth:** non-sequential identifiers (not a fix by themselves); audit logging of cross-tenant denials.
- **Test:** an authorization matrix test — every route × every role × own/other tenant object, asserting allow/deny.

## Cross-site scripting (reflected, stored, DOM)
- **CWE:** 79 (80/83/87 variants).
- **Root cause:** untrusted data rendered into HTML/JS/URL context without the encoding that context needs, or a sanitizer that the attacker can confuse.
- **Fix:** template autoescaping on and never bypassed for user data; context-specific encoding for attributes, JS and URLs; a maintained HTML sanitizer (DOMPurify, a server-side equivalent) for rich text; validate URL schemes on `href`/`src`.
- **Idioms:** React text nodes (no `dangerouslySetInnerHTML`), Vue `{{ }}` (no `v-html`), Jinja autoescape (no `|safe`), Rails `sanitize` with an allowlist; DOM: `textContent`, not `innerHTML`.
- **Bypassed:** tag blocklists; sanitizers configured to allow `style`/`svg`/`math`; Rails HTML sanitizer CVE-2022-32209 fixed incompletely → CVE-2022-23520 (<https://hackerone.com/reports/1805893>); redirect-parameter sanitization regressions (<https://hackerone.com/reports/1962951>).
- **Depth:** strict CSP with nonces; Trusted Types; HttpOnly session cookies.
- **Test:** unit tests rendering a payload corpus in each context; sanitizer configuration under test.

## SQL / NoSQL injection
- **CWE:** 89 (SQL), 943 (NoSQL query), 564 (Hibernate).
- **Root cause:** query text built by concatenating input; operator objects accepted from JSON into NoSQL queries.
- **Fix:** parameterized queries everywhere; identifiers (column, sort, table) from an allowlist map; for NoSQL, reject objects where scalars are expected and cast types.
- **Idioms:** `?`/`%s` placeholders, `PreparedStatement`, ORM query builders; never `extra()`, `raw()`, `whereRaw` with string formatting; Mongo: `$eq` explicitly or schema validation (Joi/Zod) rejecting `$`-prefixed keys.
- **Bypassed:** escaping quotes (numeric and identifier contexts need none); WAF-only fixes; validating an internal parameter the ORM trusted (Django `_connector`, <https://hackerone.com/reports/3335709>).
- **Depth:** least-privilege DB user; no stacked queries; error messages without SQL.
- **Test:** injection payloads through every query-building path; static check banning raw SQL helpers with interpolation.

## Server-side request forgery
- **CWE:** 918.
- **Root cause:** the server fetches a user-influenced URL with its own network position; validation uses a different parser or an earlier DNS answer than the fetch.
- **Fix:** allowlist destination hosts/schemes; resolve once and connect to the validated IP (or pin it); disable redirects or re-validate every hop; validate with the same parser the HTTP client uses (<https://hackerone.com/reports/3887969>).
- **Idioms:** egress proxy with an allowlist; libraries with SSRF guards that pin the resolved address; IMDSv2 with hop limit 1.
- **Bypassed:** string blocklists of `127.0.0.1`/`169.254.169.254` (decimal, octal, IPv6, DNS names that resolve internally); check-then-fetch with DNS rebinding (<https://hackerone.com/reports/3473145>); IDN or decoder output not re-validated (<https://hackerone.com/reports/4129950>); SVG/HTML renderers fetching resources (<https://hackerone.com/reports/223203>).
- **Depth:** network egress firewall; separate fetcher service with no credentials; metadata service protections.
- **Test:** a resolver stub returning internal addresses, redirect chains to internal hosts, alternate IP encodings.

## Path traversal / arbitrary file read-write
- **CWE:** 22, 23, 36, 73.
- **Root cause:** user input becomes a filesystem path; checks run before decoding or normalization.
- **Fix:** map input to an identifier and look up the path; else canonicalize (`realpath`) after all decoding and require the result to sit under the base directory; generate filenames server-side.
- **Idioms:** Python `Path(base, name).resolve().is_relative_to(base)`; Java `normalize()` + `startsWith`; Node `path.resolve` + prefix check with separator.
- **Bypassed:** stripping `../` once; checking before URL/Unicode decoding — Apache 2.4.49 → 2.4.50 → 2.4.51 (CVE-2021-41773 → CVE-2021-42013, <https://hackerone.com/reports/1400238>); runtime permission-model bypasses via buffers (<https://hackerone.com/reports/2256167>); incomplete fix in an image transformer (<https://hackerone.com/reports/3553340>).
- **Depth:** run with a filesystem jail or read-only mounts.
- **Test:** encoded, double-encoded, Unicode and absolute-path inputs; symlinks inside the base dir.

## Command / argument injection
- **CWE:** 78 (OS command), 88 (argument injection), 77.
- **Root cause:** a shell parses a string containing input, or input becomes an option of a program (`--upload-pack`, `-o`).
- **Fix:** no shell; pass argv arrays; allowlist program and options; insert `--` before user-controlled positional arguments; validate that values do not start with `-`.
- **Idioms:** `subprocess.run(list, shell=False)`, `execFile`, `ProcessBuilder(List)`, Go `exec.Command(name, args...)`.
- **Bypassed:** escaping metacharacters while argument injection remains (git flag injection, <https://hackerone.com/reports/682442>; Mercurial, <https://hackerone.com/reports/3874004>); Windows batch-file argument escaping (<https://hackerone.com/reports/2721478>).
- **Depth:** least-privilege service account; seccomp/AppArmor.
- **Test:** values beginning with `-`, containing `;|&$()` and newlines, through every call site.

## Code injection / template injection / unsafe evaluation
- **CWE:** 94, 95, 1336 (SSTI), 917 (expression language).
- **Root cause:** user input reaches an interpreter: template compiled from user text, expression evaluators, query languages with code execution (`$where`, Painless), `eval`.
- **Fix:** never compile templates from user input; pass data as context variables; replace free-form expressions with typed, schema-validated input (<https://hackerone.com/reports/3694007>, <https://hackerone.com/reports/3782701>); sandbox only as depth.
- **Bypassed:** sandbox escapes in template engines; blocklisting dangerous attribute names.
- **Test:** template/expression payloads per engine through each field that reaches the evaluator.

## Insecure deserialization
- **CWE:** 502.
- **Root cause:** type-polymorphic deserialization of attacker-controlled data (Java serialization, .NET BinaryFormatter, Python pickle, YAML full loaders, PHP `unserialize`).
- **Fix:** data-only formats (JSON with schema); safe loaders (`yaml.safe_load`, SnakeYAML `SafeConstructor`, <https://hackerone.com/reports/1807214>); disable default typing; sign and verify any serialized blob you must round-trip, and rotate exposed signing keys (Rails `secret_key_base`, <https://hackerone.com/reports/134321>).
- **Bypassed:** gadget blocklists (new gadgets appear); signing with a leaked or default key.
- **Test:** static check for unsafe loaders; known-gadget payloads rejected.

## Cross-site request forgery
- **CWE:** 352.
- **Root cause:** state-changing requests authorized by ambient cookies alone.
- **Fix:** framework CSRF tokens on every state-changing request; `SameSite=Lax` or `Strict`; no state change on GET; check `Origin` for JSON APIs.
- **Bypassed:** token validated only when present; tokens not tied to session; GET endpoints that install or delete (<https://hackerone.com/reports/1403614>).
- **Test:** cross-origin form and fetch to each state-changing route, without and with a stale token.

## Open redirect
- **CWE:** 601.
- **Root cause:** redirect target taken from input and validated by substring or prefix.
- **Fix:** redirect to an ID or relative path from an allowlist; if a URL is unavoidable, parse it and compare scheme + host exactly; refuse `javascript:` and protocol-relative `//`.
- **Bypassed:** `startsWith("https://target.com")` (→ `target.com.evil.com`), backslashes, `@`, protocol checks missing (<https://hackerone.com/reports/1178239>).
- **Test:** a redirect payload corpus through every redirect parameter, including OAuth `redirect_uri`.

## Authentication flaws (login, reset, MFA, sessions, tokens)
- **CWE:** 287, 640 (reset), 307 (attempts), 384 (fixation), 613 (expiration), 347 (signature), 798 (hard-coded credentials).
- **Root cause:** reset tokens predictable, long-lived or delivered via attacker-influenced host; MFA enforced in the UI only; sessions not rotated; tokens signed with weak or default secrets (<https://hackerone.com/reports/1380121>).
- **Fix:** single-use, short-lived, high-entropy reset tokens bound to the account; reset links built from a configured base URL, never the `Host` header; MFA enforced server-side on every sensitive action; rotate session IDs on login and privilege change; secrets from a vault, rotated.
- **Bypassed:** expired reset links still accepted (<https://hackerone.com/reports/1615790>); rate limit added to one endpoint but not its alternate (<https://hackerone.com/reports/1363672>); referrer leaks fixed on one page only (<https://hackerone.com/reports/997350> → <https://hackerone.com/reports/1015283>).
- **Test:** token reuse, expiry, cross-account reuse; MFA bypass via API; session fixation.

## Uncontrolled resource consumption (application DoS)
- **CWE:** 400, 770, 1333 (ReDoS), 674 (recursion), 409/776 (decompression, entity expansion).
- **Root cause:** work proportional to attacker input without a bound: regex backtracking, nesting depth, decompression ratio, query complexity, unbounded pagination.
- **Fix:** bound every dimension — input size, depth, count, time; linear-time regex engines (RE2) or rewritten patterns; streaming parsers with limits; GraphQL depth/complexity limits and batching caps; isolate untrusted computation in a killable worker (<https://hackerone.com/reports/3966160>).
- **Bypassed:** limits on the HTTP body but not on decompressed size; a timeout in the handler while the worker thread keeps running; fixing one regex while the same pattern is used elsewhere; an incomplete exception-handling fix (<https://hackerone.com/reports/3781015>).
- **Test:** worst-case inputs per parser with a time and memory budget asserted.

## CRLF / header / log injection
- **CWE:** 93, 113, 117.
- **Root cause:** CR/LF in input copied into a protocol line (HTTP headers, SMTP, RTSP, logs).
- **Fix:** reject or encode CR and LF at every protocol writer, not just HTTP; use framework header APIs that refuse control characters; structured logging.
- **Bypassed:** guarding one protocol path while sibling ones (RTSP, SMTP) stay open (<https://hackerone.com/reports/3963494>, <https://hackerone.com/reports/3481595>).
- **Test:** `\r`, `\n`, `%0d%0a` and Unicode line separators in every header-, mail- and log-bound field.

## Certificate validation and transport security
- **CWE:** 295, 297, 319, 757.
- **Root cause:** TLS verification disabled or partially applied; pinning configured but not enforced on every code path; session reuse across identities.
- **Fix:** default verification on, no "accept all" trust managers; enforce pinning in every entry point (<https://hackerone.com/reports/3686259>); key TLS session caches by identity (<https://hackerone.com/reports/4129638>); HSTS with correct host normalization (<https://hackerone.com/reports/4129642>).
- **Test:** connect to a self-signed and a wrong-host server from each client path; expect failure.

## Weak cryptography and randomness
- **CWE:** 327, 328, 330/338, 321 (hard-coded key), 326.
- **Root cause:** non-cryptographic RNG for secrets; ECB or unauthenticated modes; homemade signatures; static keys.
- **Fix:** CSPRNG (`secrets`, `crypto.randomBytes`, `SecureRandom`); AEAD (AES-GCM, ChaCha20-Poly1305); vetted libraries for signing; keys from a KMS, rotated.
- **Test:** static checks for `Math.random`/`random` in security code; known-answer tests for crypto wrappers.

## Clickjacking / UI redressing
- **CWE:** 1021.
- **Fix:** `Content-Security-Policy: frame-ancestors 'self'` (and `X-Frame-Options: DENY` for old browsers); confirmation step for destructive actions.
- **Test:** framing check on every authenticated page.

## File upload
- **CWE:** 434, 646.
- **Root cause:** extension/MIME trusted from client; uploaded files served from an executable path or same origin.
- **Fix:** generate names; allowlist types by content sniffing; store outside the web root or on a separate domain; `Content-Disposition: attachment`; re-encode images.
- **Test:** polyglots, double extensions, SVG with script, oversized files.

## XXE and XML parser abuse
- **CWE:** 611, 776.
- **Fix:** disable DTDs and external entities in every parser instance (`XMLConstants.FEATURE_SECURE_PROCESSING`, `defusedxml`); prefer JSON.
- **Bypassed:** hardening one parser while document converters (office, SVG) use another.
- **Test:** external entity and billion-laughs payloads through each XML-accepting path, including uploads.

## HTTP request smuggling / desync
- **CWE:** 444.
- **Fix:** consistent HTTP parsing across proxy and origin; reject ambiguous `Content-Length`/`Transfer-Encoding`; HTTP/2 end to end; normalize at the edge.
- **Test:** CL.TE / TE.CL / TE.TE probes against the chain after each proxy upgrade.

## Cache poisoning / cache deception
- **CWE:** 349, 524.
- **Fix:** cache keys include every input that changes the response; don't cache responses varying on unkeyed headers; never cache authenticated responses by path extension.
- **Test:** unkeyed-header probes; `/account/x.css` style deception probes after CDN changes.

## OAuth / SAML / SSO
- **CWE:** 287, 345, 347, 601.
- **Fix:** exact `redirect_uri` matching; `state` and PKCE on every flow; validate SAML signatures on the assertion actually consumed (XSW), audience, recipient and expiry; library defaults, not hand-written XML checks.
- **Test:** redirect_uri variants, state reuse, XSW payloads, assertion replay.

## JWT and token handling
- **CWE:** 347, 345, 613.
- **Fix:** pin the algorithm on verification; reject `none`; keys not derivable from public material; validate `aud`, `iss`, `exp`; revocation for logout.
- **Test:** alg confusion, `none`, expired and cross-audience tokens rejected.

## Race conditions and business logic
- **CWE:** 362, 367, 840.
- **Fix:** atomic database operations (conditional update, unique constraints, row locks) for every invariant (balance, coupon, single-use token); idempotency keys; server-side recomputation of prices and limits.
- **Bypassed:** application-level check-then-act without a transaction; client-side price fields.
- **Test:** concurrent requests (last-byte sync) against each invariant; negative and boundary quantities.

## Subdomain takeover and DNS
- **CWE:** 350 (reliance on reverse DNS), operational.
- **Fix:** remove dangling CNAMEs when deprovisioning; asset inventory tied to DNS; registrar locks; ownership verification records for custom-domain features (<https://hackerone.com/reports/312118>).
- **Test:** periodic dangling-record scan.

## Prototype pollution
- **CWE:** 1321.
- **Fix:** reject `__proto__`, `constructor`, `prototype` keys in merges and path setters; `Object.create(null)` maps; `Map` for user-keyed data; freeze `Object.prototype` in sensitive services; upgrade vulnerable merge libraries.
- **Test:** payloads through JSON bodies, query parsers (`a[__proto__][x]=1`) and deep-merge helpers.

## Email and notification abuse
- **CWE:** 80 (HTML injection), 93 (header injection), 290/346 (spoofing), 640.
- **Fix:** escape user data in email templates; strip CR/LF from header values; SPF, DKIM and DMARC `p=reject`; verify email ownership before trust is granted (SSO, invites, domain claims).
- **Test:** user-controlled fields rendered in every template; header injection; unverified-email account linking.

## File processing (image, document, PDF converters)
- **CWE:** 918, 611, 22, 78, 829.
- **Fix:** keep converters patched; ImageMagick `policy.xml` disabling risky coders (MVG, MSL, URL, EPHEMERAL, PS/EPS/PDF via Ghostscript when unneeded); render HTML-to-PDF with network and file access disabled; run converters in a sandbox without credentials; validate archive entry paths (zip slip).
- **Test:** malicious SVG/MVG/PS/HTML fixtures per converter, asserting no outbound request and no file read.

## Mobile (WebView, deep links, IPC, storage)
- **CWE:** 749, 926, 927, 939, 922.
- **Fix:** non-exported components by default; validate every deep-link parameter and intent extra; no `addJavascriptInterface` on untrusted content; allowlist URLs loaded in WebViews; `FileProvider` with narrow paths; Keychain/Keystore for secrets.
- **Test:** intent fuzzing; deep-link payloads; WebView URL loading with attacker origins.

## Memory safety (native libraries)
- **CWE:** 119/120/122/125/787 (bounds), 416 (UAF), 415, 476, 190.
- **Fix:** bounds-checked APIs; ownership discipline (clear pointers on free, no reentrancy into freed state — <https://hackerone.com/reports/4064040>); integer overflow checks before allocation; fuzz the parser in CI with sanitizers; new code in memory-safe languages where feasible.
- **Test:** the crashing input as a regression test under ASan/UBSan; the fuzzer corpus kept.
