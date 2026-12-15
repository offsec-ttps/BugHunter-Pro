# hunt-app-dos — Pattern Library

> Patterns and verifiable public examples behind `hunt-app-dos`, distilled from 724 HackerOne reports labelled uncontrolled resource consumption, allocation without limits and denial of service in the knowledge base. Targets are genericized. More with `cbh kb search "<component> denial of service" --kind report`.

Application-level DoS is in scope on far fewer programs than other classes and is paid only when **one request (or a handful) has outsized effect** — asymmetric cost, persistence, or impact on other users. Volumetric flooding is never a finding. Every pattern below is a single-request or low-rate amplification.

## Cited Public Examples

### Regular-expression backtracking (ReDoS)
- **Source:** ReDoS in an HTML sanitizer's attribute scrubber (<https://hackerone.com/reports/1804128>, $4,000); in a time-parsing library (<https://hackerone.com/reports/1929567>, $4,000); regexes with large repetitions on empty sub-expressions (<https://hackerone.com/reports/1518036>, $4,000); in `Accept` header parsing (<https://hackerone.com/reports/2584376>, $2,642); in a global-ID parser (<https://hackerone.com/reports/2012135>); every colour-code input in an application (<https://hackerone.com/reports/511381>); in syntax highlighting (<https://hackerone.com/reports/1283484>); in a URL-to-link helper, fixed and then bypassed with another pattern (<https://hackerone.com/reports/2795558>, <https://hackerone.com/reports/2881639>).
- **Pattern shape:** A regex with nested or overlapping quantifiers (`(a+)+`, `(\w+\s?)*$`, alternations sharing prefixes) runs on attacker-controlled text; time grows exponentially or polynomially with input length.
- **Key trick:** Identify the library and version, look up its regex CVEs (`cbh kb cve`), and measure time at lengths 1k, 2k, 4k — doubling time per step proves the curve without hurting the service.

### Rendering and preview pipelines with unbounded work
- **Source:** DoS via an issue preview (<https://hackerone.com/reports/1543718>, $7,640) and via moving an issue (<https://hackerone.com/reports/1543584>, $2,300); a very long name blocking contacts pages for everyone (<https://hackerone.com/reports/1018037>); a draft creation endpoint (<https://hackerone.com/reports/3400140>).
- **Pattern shape:** Markdown, references, mentions and embeds expand server-side; a small input that references thousands of objects or deeply nested constructs multiplies work.
- **Key trick:** Look for expansions (`#123` references, mentions, emoji, includes) and measure render time as their count grows.

### Deep recursion and nesting
- **Source:** inputs causing tight C-level recursion and stack overflow (<https://hackerone.com/reports/189633>, $10,000); recursion leading to uninitialized reads (<https://hackerone.com/reports/201897>); exponential parser backtracking from a search query (<https://hackerone.com/reports/3898281>); an infinite loop from zero-length heredoc identifiers (<https://hackerone.com/reports/187305>, $10,000).
- **Pattern shape:** Recursive-descent parsers for JSON, XML, YAML, templates and query languages without a depth limit.
- **Key trick:** Nest 1k, 10k, 100k levels (`[[[[…]]]]`, `{"a":{"a":…}}`) in every structured input; a 500 with a stack-overflow trace or a worker restart is the signal.

### HTTP/2 and protocol-level resource exhaustion
- **Source:** HTTP/2 CONTINUATION flood (<https://hackerone.com/reports/2334401>, $4,860); an HTTP/2 connector DoS in a servlet container (<https://hackerone.com/reports/2586226>, $4,920); an HTTP/2 session assertion crash (<https://hackerone.com/reports/2453328>, $3,645); XMPP-layer compression (<https://hackerone.com/reports/5928>).
- **Pattern shape:** Protocol state (headers, streams, compression contexts) allocated before limits are enforced.
- **Key trick:** Fingerprint the server and version and match known protocol CVEs; reproduce on your own instance of the same version, not on the target.

### Cache-poisoned denial of service (CPDoS)
- **Source:** DoS through cache poisoning on a CDN (<https://hackerone.com/reports/1695604>, $3,800); denial of service via cache poisoning (<https://hackerone.com/reports/409370>, $2,500); bypassing a request-line length limit to poison the cache (<https://hackerone.com/reports/350847>); poisoning a CORS header on an API (<https://hackerone.com/reports/591302>).
- **Pattern shape:** An unkeyed header or oversize request makes the origin return an error that the cache stores for every user.
- **Key trick:** Use a cache-buster parameter so only your own cache key is poisoned while proving it (`hunt-cache-poison`).

### Persistent denial for a specific user or object
- **Source:** permanent DoS when inviting a user (<https://hackerone.com/reports/1041173>); permanent DoS with one click (<https://hackerone.com/reports/975827>); permanent DoS for new users (<https://hackerone.com/reports/1057484>); an oversize profile-picture name breaking pages for other users (<https://hackerone.com/reports/764434>); a near-infinite loop when renaming a group with an API-token member (<https://hackerone.com/reports/880187>, $2,500).
- **Pattern shape:** Stored data that makes every later page load fail — for the victim, an organization or everyone who views it.
- **Key trick:** These are the best DoS findings: no load needed, persistent, targeted. Test with two of your own accounts and show the victim's page failing.

### Image and decompression bombs
- **Source:** PNG compression DoS (<https://hackerone.com/reports/454>); a stack overflow on truecolor images in an image library (<https://hackerone.com/reports/190863>).
- **Pattern shape:** Small files that decode to huge pixel buffers or archives (`42.zip`, 50,000 × 50,000 PNG) processed without dimension or ratio limits.
- **Key trick:** Upload a file with a huge declared size but a small payload and watch for memory errors; do not upload real multi-gigabyte expansions to production.

### GraphQL cost amplification
- **Source:** circular introspection queries causing single-request DoS (<https://hackerone.com/reports/2048725>); a ReDoS reachable through a GraphQL endpoint (<https://hackerone.com/reports/1000567>).
- **Pattern shape:** No depth, complexity or alias limits; one query fans out over circular relations.
- **Key trick:** Measure time at depth 3, 5, 7 of a circular relation (`hunt-graphql`).

### Unbounded fan-out in business features
- **Source:** an account statistics endpoint (<https://hackerone.com/reports/136221>); a ledger node fed crafted input that took minutes to execute (<https://hackerone.com/reports/2412583>); validator nodes blocking external connections (<https://hackerone.com/reports/1695472>); a deadlock in an RPC server (<https://hackerone.com/reports/3307874>); a replay cache growing without bound (<https://hackerone.com/reports/3709703>).
- **Pattern shape:** Requests whose cost is proportional to data the attacker controls (date ranges, page sizes, export scopes, recipients).
- **Key trick:** Look for `limit`, `per_page`, `from/to`, `recipients[]`, `ids[]` and raise them; measure time, not crashes.
