# Class → detection matrix

Per vulnerability class: ATT&CK techniques, what each tier can see, and the public Sigma
coverage (from the SigmaHQ corpus in the knowledge base; titles are searchable with
`cbh kb search "<title words>" --kind detection`). "None public" means the organization
needs its own rule — usually tier 2.

| Class | ATT&CK | Tier 1 — web/WAF signature | Tier 2 — application event | Tier 3 — follow-on | Public Sigma |
|---|---|---|---|---|---|
| SQL injection | T1190 → T1213, T1005 | SQL keywords/comments in URI and body; error-based probe patterns; time-delay functions | DB errors per client; query-latency spikes on one route; unusual row counts returned | DB server spawning shells (`xp_cmdshell`, `COPY … PROGRAM`) | "SQL Injection Strings In URI"; DB-process child-process rules |
| XSS | T1190 → T1185, T1539 | script/event-handler strings in parameters | CSP violation reports (`report-to`); session reuse from new IP right after a victim viewed attacker content | — | "Cross Site Scripting Strings" |
| SSTI / code injection | T1190 → T1059 | template syntax (`{{`, `${`, `<%`) in input | template/expression exceptions per client | interpreter or shell spawned by the web process | "Server Side Template Injection Strings", "Java Payload Strings", "JNDIExploit Pattern" |
| Path traversal / LFI | T1190 → T1005, T1552.001 | `../` and encodings, absolute paths, `/etc/passwd`, `win.ini` | file-not-found / access-denied bursts per client | reads of secrets files by the web user | "Path Traversal Exploitation Attempts" |
| Command injection | T1190 → T1059.004/.003 | shell metacharacters with commands in parameters | — | web/app process spawning `sh`, `bash`, `cmd`, `powershell`, `curl`, `wget` | many process-creation rules for web-server parents |
| Deserialization | T1190 → T1059 | serialized-object magic bytes (`rO0AB`, `AAEAAAD/////`, `O:`) in cookies/bodies | deserialization exceptions | child processes of JVM/.NET hosts | "Java Payload Strings"; CVE-specific rules |
| SSRF | T1190 → T1552.005, T1046 | internal hostnames/IPs or metadata paths in URL parameters | outbound fetch log with destination IP: link-local, loopback, RFC1918 | metadata credentials used off-instance (cloud audit) | none public for the SSRF step; cloud rules for credential misuse |
| IDOR / BOLA | T1190, T1078 → T1213, T1530 | invisible (requests look legitimate) | cross-tenant **allowed** reads; one principal touching many object IDs; sequential-ID walks | bulk export volume | none public |
| Broken access control / privilege escalation | T1078, T1068 (app-level), T1098 | invisible | role-restricted action by a lower role; role/permission changes; admin routes hit by non-admins | new admins, API keys, OAuth apps | identity-provider rules (Okta, Azure) for role changes |
| Authentication bypass / ATO | T1078, T1110, T1556, T1539 | credential-stuffing patterns, many usernames per IP | login success after failure burst; reset used from different IP/ASN than requested; MFA skipped; session reuse across devices | — | Okta/Azure/M365 sign-in rules |
| Brute force / rate-limit gaps | T1110.001/.003/.004 | request rate per IP and per account | failures per account and per IP; distributed low-and-slow | — | identity-provider brute-force rules |
| OAuth / SAML / JWT flaws | T1550.001, T1606.002 (forged SAML), T1528 | unusual `redirect_uri`, `alg` values | token validation failures; assertions with unexpected issuers or audiences; tokens used after logout | — | Azure/Okta token anomaly rules |
| CSRF / clickjacking | T1185 | cross-origin `Origin`/`Referer` on state-changing routes | state changes without a preceding page view | — | none public |
| Open redirect | T1566.002 (as phishing enabler) | external URLs in redirect parameters | redirect destinations outside allowlist | — | none public |
| Information disclosure | T1592, T1213, T1552.001 | requests for `.git/`, `.env`, backups, source maps, actuator, debug paths | — | use of the leaked credential anywhere | "Source Code Enumeration Detection by Keyword", "Successful IIS Shortname Fuzzing Scan" |
| File upload → web shell | T1190 → T1505.003 | uploads with executable extensions; requests to newly uploaded files with parameters | upload type mismatches | web shell files under web root; process spawned by web server | "Windows Webshell Strings", "Webshell ReGeorg Detection Via Web Logs", file-creation rules |
| HTTP smuggling / cache poisoning | T1190 | conflicting `Content-Length`/`Transfer-Encoding`; unkeyed headers (`X-Forwarded-Host`) | cache entries served to many users with attacker host values | — | none public |
| Application DoS | T1499.003/.004 | oversized or deeply nested bodies; regex-heavy parameters | per-request CPU/time outliers by route and client | — | "Apache Segmentation Fault", "Nginx Core Dump" (crash side) |
| Prototype pollution | T1190 → T1059.007 | `__proto__`, `constructor[prototype]` in query/body | unexpected property errors | Node process spawning shells | none public |
| Email abuse / spoofing | T1566, T1534, T1114.003 | — | template rendering of user HTML; mail sent with user-controlled headers; verification bypasses | inbound mail failing DMARC from own domain | M365/Exchange mail-rule rules |
| Subdomain takeover | T1584.001 | — | DNS records pointing to unclaimed cloud resources (inventory job) | — | none public |
| CI/CD and supply chain | T1195.002, T1199 | — | workflow runs from forks with secrets; new deploy keys | runner processes reaching unexpected hosts | GitHub/Bitbucket audit rules |
| Cloud misconfiguration | T1530, T1580, T1078.004 | — | public bucket policies; anonymous reads | API calls from unknown principals/IPs | AWS/Azure/GCP rules |
| Mobile deep link / WebView | T1635 (mobile) | — | app telemetry: deep-link parameters rejected; WebView loading off-allowlist URLs | — | none public |
| Internal AD (red team) | T1558.003, T1003.006, T1557.001, T1649 | — | — | DC and endpoint events (4769 RC4 tickets, 4662 replication, relay) | strong: Kerberoasting, DCSync, AD CS, relay rules |

## Reading the matrix

- A finding whose row says "invisible" at tier 1 is a **logging recommendation**, not a WAF
  rule. Write the tier-2 event it needs.
- Tier-3 coverage is where public rules are strongest; list them so the client can confirm
  they are deployed, but do not let them stand in for detecting the exploitation step.
- For CVE-driven findings, search the CVE first — 73 public web rules and hundreds of
  emerging-threat rules are CVE-specific.
