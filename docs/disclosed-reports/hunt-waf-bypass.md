# hunt-waf-bypass — Pattern Library

> Patterns and verifiable public examples behind `hunt-waf-bypass`, distilled from 59 HackerOne reports whose titles name a WAF, firewall, filter or blocklist bypass or an exposed origin IP, and from 68 Pentester Land write-ups tagged WAF bypass. Targets are genericized. More with `cbh kb search "waf bypass" --kind report`.

A WAF bypass is **never the finding on its own**. Programs pay for the vulnerability behind the WAF (XSS, SQLi, RCE) and treat the bypass as the reason it is exploitable. Two report shapes recur: a payload that the WAF does not recognise but the application still interprets (a parser differential, `hunt-parser-differential`), and a route to the application that does not pass through the WAF at all (origin IP, alternate host, unprotected method or content type). Origin-IP exposure alone is usually low or informative.

## Cited Public Examples

### Payload the WAF does not recognise
- **Source:** reflected XSS through double-encoded non-standard ASCII characters after an incomplete fix (<https://hackerone.com/reports/716761>); XSS past an Akamai rule set by moving the payload to POST and to another parameter (<https://hackerone.com/reports/2750728>, <https://hackerone.com/reports/2750977>); XSS past an F5 ASM policy found by fuzzing event handlers (<https://hackerone.com/reports/3135626>); reflected XSS with upper-case tags and handlers (<https://hackerone.com/reports/1420529>); stored XSS with a WAF bypass (<https://hackerone.com/reports/382625>); reflected XSS through a WAF and a browser XSS filter (<https://hackerone.com/reports/265528>); SQL injection variants missed by a cloud provider's managed SQLi rule set (<https://hackerone.com/reports/3591725>); MSSQL injection with a WAF bypass (<https://hackerone.com/reports/577612>); union-based SQLi with a WAF bypass ($1,000, <https://hackerone.com/reports/258582>).
- **Pattern shape:** Signatures match tokens (`<script`, `onerror`, `union select`) in one decoding and one location; the application decodes further, accepts another location, or another syntax with the same meaning.
- **Key trick:** Find the vulnerability with a harmless marker first (reflection, SQL error, time delay with `hunt-sqli` care), then change *one* property of the payload at a time — encoding, case, location, method, content type, syntax — and record which one the WAF misses.

### Application filters and sanitizers
- **Source:** SVG icon filter bypassed for stored XSS ($3,000, <https://hackerone.com/reports/299424>); a rich-text editor sanitizer bypass (<https://hackerone.com/reports/3581911>, $337); sanitization bypassed with DOM clobbering (<https://hackerone.com/reports/308158>); a Markdown SVG filter bypass (<https://hackerone.com/reports/271007>); a CSV export filter bypass leading to formula injection (<https://hackerone.com/reports/223999>); SSRF IP filters bypassed with lax IP and local-domain checks (<https://hackerone.com/reports/1702864>, <https://hackerone.com/reports/1608039>) and a NAT64 prefix (<https://hackerone.com/reports/3634400>); a redirect filter bypassed with a backslash (<https://hackerone.com/reports/840736>).
- **Pattern shape:** An in-application blocklist, not an allowlist; the bypass is the same as against a WAF, and the payout is higher because the fix is in the application.

### Route around the WAF
- **Source:** origin IP addresses found behind a CDN WAF (<https://hackerone.com/reports/1536299>, <https://hackerone.com/reports/703882>, <https://hackerone.com/reports/360825>, <https://hackerone.com/reports/1105673>, <https://hackerone.com/reports/1327443>); a known-CVE RCE chain on a device management server reached despite a WAF (<https://hackerone.com/reports/983548>).
- **Pattern shape:** The origin answers requests directly, or a sibling host serves the same application without the WAF.
- **Key trick:** Report an origin IP **with** the attack it enables (a payload blocked through the CDN that works on the origin); alone it is usually closed as informative.

### Write-ups and research (cited by URL)
- AWS WAF bypass with invalid JSON and Unicode escape sequences: <https://blog.sicuranext.com/aws-waf-bypass/>
- ModSecurity path confusion bypass: <https://blog.sicuranext.com/modsecurity-path-confusion-bugs-bypass/>
- Request-body inspection limits (8 KB) on two cloud WAFs: <https://kloudle.com/blog/the-infamous-8kb-aws-waf-request-body-inspection-limitation>, <https://kloudle.com/blog/piercing-the-cloud-armor-the-8kb-bypass-in-google-cloud-platform-waf>
- JSON-based SQL to bypass several WAF vendors: <https://claroty.com/team82/research/js-on-security-off-abusing-json-based-sql-to-bypass-waf>
- SQL injection through XML functions in Oracle and PostgreSQL to bypass WAFs: <https://mahmoudsec.blogspot.com/2023/02/sql-injection-utilizing-xml-functions.html>
- Using one CDN tenant to bypass another's protection: <https://certitude.consulting/blog/en/using-cloudflare-to-bypass-cloudflare/>
- Bypassing an industry-leading WAF to exploit SQLi: <https://blog.stratumsecurity.com/2023/06/01/sqli-the-road-to-bypassing-an-industry-leading-waf/>
- WAF bypass to path traversal ($2,222): <https://divyanshsharma2401.medium.com/bypassing-waf-for-2222-f99b80cfdb9b>
- DOMPurify bypasses (node type confusion, XML): <https://blog.slonser.info/posts/dompurify-node-type-confusion/>, <https://flatt.tech/research/posts/bypassing-dompurify-with-good-old-xml/>
- Prototype pollution past a CDN WAF: <https://github.com/Sudistark/BB-Writeups/blob/main/2023/prototype-pollution-akamai.md>
- WAF bypass methodology overview: <https://blog.yeswehack.com/yeswerhackers/web-application-firewall-bypass/>
- Bitrix WAF bypass for reflected XSS ($300): <https://blog.deteact.com/bitrix-waf-bypass/>
