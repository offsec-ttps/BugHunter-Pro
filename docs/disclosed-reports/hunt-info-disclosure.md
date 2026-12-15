# hunt-info-disclosure — Pattern Library

> Patterns and verifiable public examples behind `hunt-info-disclosure`, distilled from the 2,049 HackerOne reports of the class in the knowledge base (1,071 with the full write-up). Targets are genericized; each pattern cites the public report URL. Search the full set with `cbh kb search "<pattern> information disclosure" --kind report`.

Information disclosure is the largest weakness label in disclosed HackerOne data, and its distribution is lopsided: the bulk is low-value (full-path, version and stack-trace disclosure on forgotten hosts), while the paid tail is almost entirely **data the API was never meant to return** and **credentials that escaped into artifacts**. The patterns below are ordered by that tail.

## Cited Public Examples

### API / GraphQL serializer returns fields the UI hides
- **Source:** a GraphQL mutation that echoed any user's email when given a username (<https://hackerone.com/reports/2032716>, $12,500); JSON serialization of a project model that included every CI runner token (<https://hackerone.com/reports/509924>, $12,000); team objects in GraphQL disclosing group names and permissions (<https://hackerone.com/reports/343464>), a private comment (<https://hackerone.com/reports/978143>), report sources (<https://hackerone.com/reports/770209>) and whitelist counts (<https://hackerone.com/reports/342978>); a query returning every created app including private ones (<https://hackerone.com/reports/1085332>); pivoting across GraphQL objects to reach non-public data (<https://hackerone.com/reports/423388>).
- **Pattern shape:** The resolver or serializer returns the whole model (`to_json`, default GraphQL type with every column) and the front end simply does not render the sensitive fields. The data travels to the browser anyway.
- **Key trick:** Read raw API responses, not the page. In GraphQL, request every field of every type reachable from objects you can access (introspection or field suggestions), and follow relations from public objects to private ones.
- **Why it matters:** Highest-paid pattern of the class; often exposes tokens or PII at scale with no special access.

### Invite / mention / collaborator flows that resolve identifiers to private data
- **Source:** inviting by username returning the invitee's email (<https://hackerone.com/reports/807448>, $7,500); interview candidates enumerable with personal email (<https://hackerone.com/reports/353310>); past team members' personal emails visible to staff (<https://hackerone.com/reports/415622>).
- **Pattern shape:** A feature translates a public handle into an internal record (to send an invite, add a collaborator, mention someone) and reflects that record's private fields in the response or error.
- **Key trick:** Every "add a person by name/handle" feature is a lookup oracle; inspect the full response for email, phone, IDs, and test it against users who never interacted with you.

### Export, archive and backup features that include internal objects
- **Source:** "Export as .zip" including internal attachments (<https://hackerone.com/reports/186230>, $12,500); restore-from-backup following symlinks to read local files (<https://hackerone.com/reports/213558>).
- **Pattern shape:** Bulk export code paths gather "everything related to X" with weaker filtering than the per-item views — internal notes, other users' attachments, hidden fields — or unpack archives without restricting what they reference.
- **Key trick:** Export as the lowest-privileged role and diff the archive against what that role sees in the UI; for imports/restores, plant symlinks and path traversal entries.

### Credentials in CI logs, repositories and build artifacts
- **Source:** a personal access token printed in public CI build logs (<https://hackerone.com/reports/215625>); an employee's source-hosting credentials exposed publicly (<https://hackerone.com/reports/124100>); API keys hardcoded in a public repository (<https://hackerone.com/reports/674774>); a bot's access token leaked (<https://hackerone.com/reports/212067>); a token leaked in a vendor's public repository (<https://hackerone.com/reports/612231>).
- **Pattern shape:** Secrets reach places with weaker access control than the systems they unlock: public CI logs, forks, gists, commit history, container layers, mobile packages.
- **Key trick:** Search the organization's public repositories, CI dashboards and package registries for its domains and key formats; check commit history, not just the current tree. Validate a key **read-only** (identity call) — never exercise it.
- **Why it matters:** One token often equals source code or production access.

### API keys shipped in clients with excessive permissions
- **Source:** insecurely stored, overly permissive API keys in a mobile app (<https://hackerone.com/reports/753868>); a monitoring (Sentry) instance disclosing information (<https://hackerone.com/reports/697512>); a key disclosed in an earlier report and never revoked (<https://hackerone.com/reports/1047125>).
- **Pattern shape:** Keys that must ship in a client (maps, analytics, error tracking) are fine; keys that grant write, admin or data-read scopes are not. The finding is the **scope**, not the presence.
- **Key trick:** Identify the key's provider and call its token-introspection or least-impact read endpoint to establish scope; report only keys whose scope exceeds client needs.

### Memory disclosure from outdated parsers and servers
- **Source:** uninitialized-memory leak in an outdated SVG renderer (librsvg) that returned AWS keys and cookies in generated previews (<https://hackerone.com/reports/2107680>, $8,868); Jetty "JetLeak" buffer disclosure (<https://hackerone.com/reports/143935>); ImageMagick GIF coder memory disclosure (<https://hackerone.com/reports/302885>); Heartbleed on a forgotten host (<https://hackerone.com/reports/49139>).
- **Pattern shape:** A native component returns bytes it never initialized or already freed; in a multi-tenant server those bytes are other users' requests, cookies and keys.
- **Key trick:** Fingerprint media converters and server versions (`cve-exposure-triage`); upload crafted files and look for non-deterministic garbage in thumbnails/previews; repeat to collect different memory.

### Existence and count side channels
- **Source:** a profile's report count revealing the existence of a private program (<https://hackerone.com/reports/410015>, $3,000); an invitation endpoint revealing the number of private programs (<https://hackerone.com/reports/310946>); private program disclosed via an unrelated GraphQL query (<https://hackerone.com/reports/715192>); an invite-only program's state visible after removal (<https://hackerone.com/reports/800109>); error-based side channel exposing user IDs (<https://hackerone.com/reports/505424>).
- **Pattern shape:** The secret is not a field but a **difference**: counts, error messages, response sizes or timing that vary with private state.
- **Key trick:** For each private object type, find every place that counts, lists, validates or errors on it; compare responses for an existing-private vs non-existent object.

### Enumeration through missing rate limits
- **Source:** promotion-code enumeration revealing business data (<https://hackerone.com/reports/125200>, $3,000); unauthorized users enumerating application names through API errors (<https://hackerone.com/reports/1916583>, $2,400); PII disclosure via an unthrottled reset form (<https://hackerone.com/reports/2748003>).
- **Pattern shape:** An oracle that answers one guess at a time becomes a database dump when guesses are free.
- **Key trick:** Report the extraction rate and the size of the space, not one hit; a limit per IP is not a limit (see `hunt-brute-force`).

### Tokens leaking through Referer, CSP reports and third-party telemetry
- **Source:** password-reset tokens leaking to third parties via the Referer header (<https://hackerone.com/reports/244434>, <https://hackerone.com/reports/265740>, <https://hackerone.com/reports/2133308>); reset tokens sent to CSP reporting endpoints (<https://hackerone.com/reports/1626281>); a live reset token captured by a real-user-monitoring vendor (<https://hackerone.com/reports/4071670>); a store preview token leaking to third-party sites, fixed once and bypassed (<https://hackerone.com/reports/997350>, <https://hackerone.com/reports/1015283>).
- **Pattern shape:** Secrets in URLs travel wherever the page sends requests: external images, scripts, analytics, CSP and error reporters, session replay.
- **Key trick:** Load every token-bearing page and list outbound requests carrying the token; check `Referrer-Policy` and what RUM/session-replay tools record.

### Cross-origin reads: XSSI, JSONP and dynamically generated scripts
- **Source:** a dynamically generated JS file leaking username and user ID cross-domain (<https://hackerone.com/reports/2244229>); XSSI leaking private page titles (<https://hackerone.com/reports/495525>); a CORS misconfiguration exposing account data (<https://hackerone.com/reports/426165>).
- **Pattern shape:** Authenticated data served as executable JavaScript or JSONP, or with permissive CORS, can be read by any origin the victim visits.
- **Key trick:** Look for user-specific `.js` responses and `callback=` parameters; include them from another origin and read the globals or the callback argument.

### Public cloud storage and shared documents
- **Source:** an app's S3 bucket publicly exposing other users' images (<https://hackerone.com/reports/1021906>, $2,900); bucket listing for any authenticated cloud user (<https://hackerone.com/reports/278191>); a public ZIP holding sensitive data (<https://hackerone.com/reports/2857082>); a linked shared drive with customer recordings (<https://hackerone.com/reports/864712>).
- **Pattern shape:** Storage ACLs drift from the application's model; "authenticated users" in a cloud provider means every account on that provider.
- **Key trick:** Derive bucket names from app traffic and mobile packages; test anonymous and any-account access separately (`hunt-cloud-misconfig`).

### Protocol and transport leaks in clients
- **Source:** credentials forwarded on cross-host redirect (<https://hackerone.com/reports/1551586>, $2,400); cookie public-suffix check bypass with mixed case (<https://hackerone.com/reports/2274981>, $2,540); HTTP/2 concurrent streams mixing report contents between users (<https://hackerone.com/reports/493176>, $2,500); a stale freed buffer sent in an outbound header (<https://hackerone.com/reports/4064040>); stack contents leaked over TELNET (<https://hackerone.com/reports/1176461>).
- **Pattern shape:** HTTP clients, proxies and multiplexed connections attach data to the wrong destination or the wrong request.
- **Key trick:** For client libraries, test redirects across hosts and schemes with credentials set; for servers, race concurrent streams and compare responses for foreign content.

### Privacy-setting and consent regressions
- **Source:** changing email silently turned off a protected-account setting (<https://hackerone.com/reports/472013>, $2,940); an OAuth consent screen understating granted permissions (<https://hackerone.com/reports/434763>, $2,940); protected content exposed through URLs (<https://hackerone.com/reports/491473>); cross-site tracking via authenticated image requests (<https://hackerone.com/reports/329957>); IP address leaked through image previews (<https://hackerone.com/reports/736800>).
- **Pattern shape:** A privacy control is reset or bypassed by an unrelated account change or rendering path.
- **Key trick:** Toggle privacy settings, then exercise every account-change flow and re-check them; verify consent screens against actual token scopes.

### AI assistants and bots answering with redacted data
- **Source:** reading redacted report data through a platform bot's answers (<https://hackerone.com/reports/247628>).
- **Pattern shape:** An assistant with broader read access than the asking user summarizes what the UI redacts. See `hunt-llm-ai`.

### Debug modes, framework consoles and diagnostic pages
- **Source:** debug page exposing internal IPs and headers (<https://hackerone.com/reports/311326>); Laravel debug mode in production (<https://hackerone.com/reports/2765259>); Django debug mode (<https://hackerone.com/reports/2201370>); unauthenticated `phpinfo()` (<https://hackerone.com/reports/2610478>); server logs exposed (<https://hackerone.com/reports/1398270>).
- **Pattern shape:** Development features left enabled in production disclose configuration, environment variables and sometimes secrets.
- **Key trick:** Alone these rate low; the value is what the page contains — database credentials, `APP_KEY`, cloud keys — and the chain it enables (Laravel `APP_KEY` → deserialization RCE; actuator `heapdump` → session tokens; see `hunt-laravel`, `hunt-springboot`).

### Verbose errors that carry secrets
- **Source:** an invalid third-party API token echoed in an error message (<https://hackerone.com/reports/335123>); verbose errors disclosing internals (<https://hackerone.com/reports/3403450>).
- **Pattern shape:** Exception handlers serialize the request context, upstream responses or configuration into the error body.
- **Key trick:** Trigger errors in integrations (wrong types, missing fields, upstream failures) and read the full body and headers.

### Source and metadata files in the web root
- **Source:** `.DS_Store` revealing file names (<https://hackerone.com/reports/142549>); application source accessible (<https://hackerone.com/reports/301812>); file and folder enumeration (<https://hackerone.com/reports/118688>).
- **Pattern shape:** Deploys that copy the working tree publish `.git/`, `.DS_Store`, backups and source maps.
- **Key trick:** `.git/HEAD` → object download → full history including deleted secrets; source maps → original front-end source with hidden routes (`hunt-source-leak`, `hunt-spa-api`).

### Mobile IPC and file-provider leaks
- **Source:** stealing protected app files on Android (<https://hackerone.com/reports/377107>); an insecure deep link exposing order data (<https://hackerone.com/reports/532225>); private files uploaded through a malicious uploader intent (<https://hackerone.com/reports/375083>).
- **Pattern shape:** Exported components or file providers hand internal files to any app on the device. See `hunt-mobile-webview-deeplink`.

### Notification and email content in "no content" modes
- **Source:** report titles disclosed in payout emails despite a no-content setting (<https://hackerone.com/reports/689997>); the same class bypassed after a fix (<https://hackerone.com/reports/669438>).
- **Pattern shape:** Notification templates are a second rendering path that ignores the privacy setting the UI honours. See `hunt-email-abuse`.
