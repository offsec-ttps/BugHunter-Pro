---
name: hunt-parser-differential
description: Hunting skill for parser differentials — two components reading the same input differently so that a check approves what the consumer interprets as something else. Covers HTTP parameter pollution (first vs last vs joined, encoded separators copied into a second URL), type juggling and loose comparison (true, 0, arrays, magic hashes in JSON), Unicode, case and whitespace normalization (homoglyphs, NFKC, best-fit code pages, trimming, punycode), Java char-to-byte narrowing, URL and path normalization between validator and fetcher, trailing dots in hostnames, null-byte truncation, JSON duplicate keys and content-type confusion. Built from 26 cited HackerOne reports out of 103 in the class plus normalization and HPP research. Use when a blocklist, allowlist, uniqueness check or signature guards a value, or when input passes through a proxy, a validator and a backend.
sources: hackerone_public, kb_corpus, pentesterland
report_count: 26
---

## Crown Jewel Targets

Differentials pay when the bypassed check guards something valuable:

- **OAuth and SSO** — `redirect_uri`, `state`, host validation: token theft (`hunt-oauth`).
- **Domain and identity tables** — custom domains, verified domains, usernames, email uniqueness: takeover and impersonation.
- **SSRF and URL allowlists** — validator vs HTTP client (`hunt-ssrf`).
- **Upload filters** — extension and content type vs what the server or browser executes (`hunt-file-upload`).
- **Authorization keyed on a parameter** — first value checked, last value used (IDOR through HPP).

## Attack Surface Signals

- Any allowlist, blocklist, uniqueness constraint, or "must belong to your account" check on a string.
- Requests that are forwarded: proxy → app, app → payment provider or OAuth server, app → internal API with copied parameters.
- JSON APIs in loosely typed languages (PHP, JavaScript) comparing secrets.
- Display names, usernames, domains or filenames shown to other users.
- Framework mixes: a Node.js gateway in front of a PHP, Java or Python backend.

## Step-by-Step Hunting Methodology

1. **Find the pair.** For each security check, name the component that checks and the component that uses the value. If they are different code (or different services), there is a differential surface.
2. **Duplicate the parameter.** Send it twice (query and body, two query copies, array form `p[]=`), with the safe value first and the target value second, then the reverse.
3. **Inject separators.** Put `%26`, `%3B`, `%23`, `%3F` and `%2F` inside values that the server copies into another URL.
4. **Change the type.** In JSON, replace strings with `true`, `0`, `[]`, `{}`, `null`, a nested object, or a number.
5. **Normalize.** For blocklisted or existing values, submit case variants, fullwidth forms, homoglyphs, leading and trailing whitespace, zero-width characters, punycode, and NFKC-equivalent characters.
   On Java stacks, also try characters whose low byte is the blocked ASCII character (`\u0127` for `'`, `\u012f` for `/`): code that narrows a 16-bit `char` to an 8-bit `byte` after the filter turns them back into the blocked character.
6. **Hostnames.** Add a trailing dot, change case, use IDN, IPv6, decimal or octal IP forms.
7. **Truncate.** Insert `%00`, overlong values, and trailing dots, spaces or slashes into filenames, paths and tokens.
8. **Duplicate keys.** Send `{"role":"user","role":"admin"}` and duplicate headers; see which value each layer uses.
9. **Content type.** Send the same body as JSON, form, multipart and XML; send a file whose declared type differs from its bytes.
10. **Prove the second reading.** Show the consumer acting on the interpretation the check would have rejected.

## Payload & Detection Patterns

### Parameter pollution
```
?user=me&user=victim            first vs last
?user=victim&user=me            reverse order
?user[]=me&user[]=victim        array form
body: user=me   query: user=victim
redirect=https://ok.example%26next=https://evil.example
```

### Type juggling (JSON)
```json
{"token": true}
{"token": 0}
{"token": []}
{"password": {"$ne": null}}
{"code": "0e462097431906509019562988736854"}
```

### Normalization variants for a blocked or taken value `admin`
```
Admin  ADMIN  admin␠  ␠admin  ａｄｍｉｎ (fullwidth)  аdmin (Cyrillic а)  ad​min (zero width)
```

### Hostname variants
```
target.example.  TARGET.example  xn--...  127.1  2130706433  0x7f.1  [::ffff:127.0.0.1]
```

### Char-to-byte narrowing (Java)
```
U+0127 → 0x27 '    U+012F → 0x2F /    U+012E → 0x2E .    U+013C → 0x3C <
```

### Duplicate JSON keys
```json
{"amount": 1, "amount": 1000}
```

## Common Root Causes

- Validation and use implemented with different libraries (regex vs URL parser; framework query parser vs a second hand-built URL).
- Comparisons on raw input followed by normalization in storage, display or the OS.
- Loose equality on secrets; accepting any JSON type where a string is expected.
- Domain and host tables keyed on the exact string without canonicalizing trailing dots and case.

## Bypass Techniques

- Allowlist on the first parameter → the backend uses the last one.
- Regex anchored on a string → URL parser reads userinfo, backslash or encoded characters differently.
- Blocklist on ASCII → homoglyphs and NFKC equivalents.
- Exact-match domain table → trailing dot.
- Extension check → null byte, trailing dot or space on Windows, double extension.

## Gate 0 Validation

1. Name both components and show each one's reading of the same input.
2. Show the impact on the consumer side (token sent to your host, object of another account read, file executed), using your own accounts.
3. A differential with no security decision on one side is not a finding.

## Real Impact Examples

### Scenario A: trailing dot takes over custom domains
The platform's custom-domain table did not treat `shop.example.` as `shop.example`, so the dotted form could be claimed by another store (<https://hackerone.com/reports/1086108>).

### Scenario B: HPP past OAuth host validation
A login page validated one copy of a parameter while using another, leaking the OAuth credential data of applications the victim had authorized (<https://hackerone.com/reports/114169>).

## Related Skills & Chains

- `hunt-oauth`, `hunt-ssrf`, `hunt-open-redirect` — URL validators are the commonest pair.
- `hunt-waf-bypass` — the WAF and the application are a parser pair too.
- `hunt-http-smuggling`, `hunt-cache-poison` — proxy/backend differentials.
- `hunt-file-upload` — extension and content-type checks.
- `hunt-business-logic` — duplicate keys and types in money fields.
