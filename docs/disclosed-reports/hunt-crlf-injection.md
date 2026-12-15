# hunt-crlf-injection — Pattern Library

> Patterns and verifiable public examples behind `hunt-crlf-injection`, distilled from 192 HackerOne reports labelled CRLF injection, HTTP response splitting and header injection in the knowledge base. Targets are genericized. More with `cbh kb search "crlf <component>" --kind report`.

CRLF injection is a **protocol** bug: a carriage return and line feed (`\r\n`) reach a line-oriented protocol — HTTP headers, SMTP, IMAP, logs, Redis, LDAP — and the attacker writes new lines. On the web side most reports are low-value header injection; the paid reports turn the injected line into session fixation, XSS, cache poisoning or command injection in a backend protocol.

## Cited Public Examples

### Response splitting through redirect and header parameters
- **Source:** response header injection in a Ruby application server with a modern Rack (<https://hackerone.com/reports/2279572>); CRLF injection in an OAuth authorize redirect parameter (<https://hackerone.com/reports/2147132>); CRLF injection in Apache `mod_userdir` (<https://hackerone.com/reports/409512>); CRLF in a validate-link endpoint (<https://hackerone.com/reports/95981>); CRLF on developer and user-facing sites (<https://hackerone.com/reports/125984>, <https://hackerone.com/reports/67386>, <https://hackerone.com/reports/79552>, <https://hackerone.com/reports/245485>).
- **Pattern shape:** A parameter is copied into `Location`, `Set-Cookie` or a custom header; `%0d%0a` ends the header and starts a new one, or `%0d%0a%0d%0a` starts the body.
- **Key trick:** Inject `Set-Cookie` first (proves header control, enables session fixation), then a second CRLF pair and HTML for XSS.

### CRLF to stored XSS
- **Source:** CRLF and stored XSS on a media host (<https://hackerone.com/reports/191380>, $1,680).
- **Pattern shape:** Header control lets the attacker override `Content-Type` or start the body, turning a download host into an HTML origin.

### SMTP command injection
- **Source:** RCE in a dashboard via SMTP server parameter injection (<https://hackerone.com/reports/1200647>, $5,000); account creation accepting `%0d%0a` in email addresses (<https://hackerone.com/reports/815085>, $3,750); SMTP CRLF injection in a client library through `MAIL FROM`/`RCPT TO` (<https://hackerone.com/reports/3418616>, <https://hackerone.com/reports/3451305>); additional SMTP commands after authentication via the recipient operand (<https://hackerone.com/reports/3911605>); SMTP command injection via an RFC 3461 suffix (<https://hackerone.com/reports/3387499>).
- **Pattern shape:** An address, subject or server parameter reaches an SMTP conversation; injected lines add recipients, headers, or whole new messages.
- **Key trick:** Put `%0d%0aBcc: you@yours.example` in name, subject and address fields of any feature that sends email (`hunt-email-abuse`).

### Protocol smuggling in HTTP client libraries
- **Source:** CRLF injection in a Node.js HTTP client via the host option (<https://hackerone.com/reports/1878489>); in a client library through the IMAP username (<https://hackerone.com/reports/3479984>); HTTP/3 header injection via QPACK value conversion (<https://hackerone.com/reports/3479203>); command injection through the gopher protocol (<https://hackerone.com/reports/3477023>); over an LDAP password field (<https://hackerone.com/reports/1054282>); request smuggling issues in a caching proxy (<https://hackerone.com/reports/758445>).
- **Pattern shape:** A library that builds protocol messages from strings does not reject `\r\n`; any application passing user input to it inherits the bug.
- **Key trick:** Where the application makes outbound requests with user-controlled host, path, headers or credentials (webhooks, integrations, SSRF surfaces), inject CRLF there and observe on your own listener.

### Host header and line-terminator handling
- **Source:** host header injection bypassing protection to reach multiple subdomains (<https://hackerone.com/reports/1783015>); host header injection leading to redirect and content spoofing (<https://hackerone.com/reports/1444675>).
- **Pattern shape:** Proxies and applications disagree on header boundaries and line terminators (`\r\n` vs `\n`, `\r` alone), as in request smuggling (`hunt-http-smuggling`, `hunt-host-header`).
