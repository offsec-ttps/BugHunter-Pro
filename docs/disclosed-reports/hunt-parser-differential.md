# hunt-parser-differential — Pattern Library

> Patterns and verifiable public examples behind `hunt-parser-differential`, distilled from 103 HackerOne reports on parameter pollution, type juggling, Unicode and URL normalization, trailing dots, null bytes, case handling and content-type confusion, and from Pentester Land write-ups tagged HTTP parameter pollution, normalization and type juggling. Targets are genericized. More with `cbh kb search "parameter pollution" --kind report`.

A parser differential is a bug **between two components that read the same input differently**: the check and the use, the proxy and the backend, the validator and the resolver, the browser and the server. Each component is correct by its own rules. The attacker crafts input that one component approves and the other interprets as something else. The class is a *carrier*: it delivers XSS, SSRF, account takeover, authorization bypass or cache poisoning past a check that would otherwise stop them.

## Cited Public Examples

### Duplicate parameters (HTTP parameter pollution)
- **Source:** HPP in a login page bypassing an OAuth host validation and leaking the victim's credential data for an application (<https://hackerone.com/reports/114169>); a career page's iframe URL polluted with semicolons, loading an attacker-chosen form (<https://hackerone.com/reports/298265>); XSS through parameter pollution on a badges page (<https://hackerone.com/reports/150083>); parameter pollution in social sharing buttons (<https://hackerone.com/reports/106024>, <https://hackerone.com/reports/105953>).
- **Pattern shape:** The validator reads the first occurrence, the consumer the last (or joins them), or the value is copied into a second URL where `&`, `;` or `#` start new parameters.
- **Key trick:** Send each security-relevant parameter twice with different values, in query and body, and once with an encoded `&` inside its value (`%26other=...`).

### Type juggling and loose comparison
- **Source:** type juggling in a code base's CSRF-token validation, among other places (<https://hackerone.com/reports/86022>).
- **Pattern shape:** A loosely typed comparison (`==` in PHP or JavaScript) between a secret and input that can be an array, boolean, number or a "magic hash" (`0e...`) string.
- **Key trick:** Where JSON is accepted, replace a token or password string with `true`, `0`, `[]`, `{}` or `null` and watch for a different error.

### Unicode, case and whitespace normalization
- **Source:** a restricted keyword in display names bypassed with Unicode homoglyphs (<https://hackerone.com/reports/3279441>, $500); usernames with leading or trailing whitespace allowing visually identical accounts (<https://hackerone.com/reports/3413764>); a right-to-left override character in uploaded filenames disguising an executable (<https://hackerone.com/reports/3490059>); an OAuth `redirect_uri` check bypassed with an IDN homograph, leaking access tokens (<https://hackerone.com/reports/861940>); Unicode-to-ASCII "best fit" conversion on Windows leading to argument injection (<https://hackerone.com/reports/2550951>); a proxy exclusion list bypassed by Unicode hostnames (<https://hackerone.com/reports/3650443>); case-insensitive cookie path comparison evicting cookies across paths (<https://hackerone.com/reports/3735238>); a Unicode-handling gap past a WAF leading to DOM XSS (<https://hackerone.com/reports/2921905>).
- **Pattern shape:** The check compares raw strings; storage, display or the OS normalizes (NFKC, case folding, best-fit code pages, trimming) afterwards.
- **Key trick:** For every uniqueness or blocklist check, submit the fullwidth, homoglyph, case-folded, trimmed and punycode forms of a blocked or existing value.

### URL and path normalization
- **Source:** a blocked-previews list ineffective because URLs were not normalized ($1,000, <https://hackerone.com/reports/1102764>); SSRF through a URL parser differential in a client library (<https://hackerone.com/reports/3887969>); path traversal in `file://` URLs through incomplete percent-decoding normalization (<https://hackerone.com/reports/3465094>); cache poisoning using null bytes and long URLs (<https://hackerone.com/reports/334709>).
- **Pattern shape:** Validation runs on one parse of the URL (or on the raw string), the request is made with another.
- **Key trick:** Run the same URL through the validator and the fetcher: userinfo (`a@b`), backslashes, encoded dots and slashes, mixed-case schemes, IPv6 and decimal IPs (`hunt-ssrf`).

### Trailing dots in hostnames
- **Source:** custom-domain takeover on all wholesale storefront domains by adding a trailing dot ($3,100, <https://hackerone.com/reports/1086108>); subdomain takeover and stored XSS through a trailing dot (<https://hackerone.com/reports/223625>); HSTS bypassed with a trailing dot (<https://hackerone.com/reports/1557449>); a phishing block list bypassed with a trailing dot (<https://hackerone.com/reports/1068505>).
- **Pattern shape:** `example.com.` is the same host to DNS and to browsers but a different string to the application's domain table, block list or HSTS cache.

### Null bytes and truncation
- **Source:** RCE through a file upload with a null-byte-truncated extension (<https://hackerone.com/reports/2054184>); an OAuth CSRF bypass by adding `%00` to the `state` parameter (<https://hackerone.com/reports/1046630>); batch-file argument escaping bypassed with trailing whitespace or periods (<https://hackerone.com/reports/2721478>, $505).
- **Pattern shape:** One layer stops at the null byte or strips trailing characters; the other does not.

### Content-type confusion
- **Source:** a content-type filter in a file feature bypassed for XSS and CSRF ($750, <https://hackerone.com/reports/304098>).
- **Pattern shape:** The check trusts the declared type; the browser or the parser sniffs the real one.

### Write-ups and research (cited by URL)
- Regex and normalization fuzzing of validators (REcollapse): <https://0xacb.com/2022/11/21/recollapse/>
- reCAPTCHA bypass through HTTP parameter pollution ($500): <https://andresriancho.com/recaptcha-bypass-via-http-parameter-pollution>
- Parameter pollution on a large social platform: <https://blog.mert.ninja/twitter-hpp-vulnerability/>
- IDOR through HPP bypassing an ACL: <https://fortbridge.co.uk/research/idor-exploitation-via-hpp-api-hacking-case-study/>
- Backend parameter injection to RCE: <http://blog.sysdum.net/parameter-injection-to-rce>
- Type juggling, PHP object injection and SQLi: <https://foxglovesecurity.com/2017/02/07/type-juggling-and-php-object-injection-and-sqli-oh-my/>
- URL validation bypass using browser URI normalization: <https://marxchryz.medium.com/url-validation-bypass-using-browser-uri-normalization-cf545d33d13f>
- Cache-key normalization leading to denial of service: <https://iustin24.github.io/Cache-Key-Normalization-Denial-of-Service/>
- One PDF document, two renderings (parser differential): <https://blog.fraktal.fi/two-faces-of-the-same-pdf-document-17e7a15522a0>
- OAuth redirect URI validation falling short (path confusion, HPP): <https://innotommy.com/Wrong_redirect_uri_validation_in_OAuth-4.pdf>
