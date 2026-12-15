---
name: hunt-email-abuse
description: Hunting skill for email as identity and as channel — unverified addresses reaching trust (OAuth "sign in with" to third parties, SSO domain matching, organization auto-join, invitations, partner/staff flows), verification bypass through alternate endpoints, short or reusable codes and change-then-confirm races, HTML/link injection in application emails, display-name and reply-to spoofing, SMTP header injection, and grading of SPF/DKIM/DMARC findings (informative unless a spoof is delivered or a key is weak). Built from 33 cited HackerOne reports out of 308 in the class; the top-paid case took over stores with an unverified employee email.
sources: hackerone_public, kb_corpus, owasp_wstg
report_count: 33
---

## Crown Jewel Targets

The paid end of email reports attacks **trust in an address**, not mail itself:

- **Third-party login and OAuth** — an app vouching for an email it never verified lets
  the attacker sign in to *other* services as the victim ($3,000).
- **Partner, staff and organization flows** — "anyone with an @company address joins the
  workspace", "staff invited by email" ($15,250 in disclosed data).
- **SSO domain matching** — accounts linked by email domain.
- **Notification emails** — trusted sender, attacker-controlled content.

Missing SPF/DKIM/DMARC alone is informative on almost every program.

## Attack Surface Signals

- Signup, email change, secondary email, "add email for monitoring", invitations.
- "Sign in with <this app>" / OAuth provider features; OpenID claims `email`,
  `email_verified`.
- Organization settings: verified domains, auto-join, SSO.
- Any field that appears in an email the app sends: names, org names, titles, messages,
  comments.
- Verification codes (length, lifetime, attempts) and links (reuse, binding to account).

## Step-by-Step Hunting Methodology

1. **Inventory address paths.** Every way an account gets an address: signup, change,
   secondary, admin invite, API, SCIM/import, OAuth signup. Note whether each requires
   confirmation and whether the old address is notified.
2. **Claim without verifying.** Using an address you control as the "victim" (second
   mailbox), add it to an attacker account and **do not confirm**. Then:
   - Use the app as an OAuth/OpenID provider to log in to a test client; inspect the
     `email` and `email_verified` claims.
   - Trigger organization auto-join or domain matching.
   - Accept invitations addressed to that email.
   - Request password reset for the victim address.
3. **Verification strength.** Code length and attempts (`hunt-brute-force`); link reuse;
   link bound to the account that requested it; confirm after the address was changed
   again (race, `hunt-race-condition`).
4. **Change flows.** Change email → is the session kept, is the old address notified, can
   the change be confirmed by the old session after the victim regains the account?
5. **Content injection.** Put HTML and links into every field that reaches an email; send
   the email to your own mailbox and view the rendered HTML (and plain-text part).
6. **Spoofing.** Display name, reply-to and link text controls; Unicode lookalikes in sender
   names.
7. **SMTP injection.** CRLF in address, name and subject fields (`hunt-crlf-injection`).
8. **DNS records** only as supporting evidence; deliver an actual spoof to your own inbox at
   a major provider before reporting.

## Payload & Detection Patterns

### Unverified claim test (OpenID)
```bash
# after logging in to your own test OAuth client via the target as provider
echo "$ID_TOKEN" | cut -d. -f2 | base64 -d 2>/dev/null | python3 -m json.tool
# look for: "email": "victim@yours.example", "email_verified": false or missing
```

### Address parser variants
```
victim@yours.example            plain
VICTIM@yours.example            case
victim@yours.example.           trailing dot
victim+tag@yours.example        sub-addressing
"victim@yours.example"@attacker.example   quoted local part
victim@yours.example%00@attacker.example  NUL truncation
victim@xn--yurs-...             punycode lookalike
```

### Template injection
```html
<a href="https://attacker.example/login">Your account is locked — click to verify</a>
<div style="font-size:30px;color:red">Security notice</div>
```

## Common Root Causes

- `email` stored without a separate `verified` state, or `verified` not propagated to
  OAuth claims and domain matching.
- Verification enforced on signup but not on change or secondary addresses.
- Templates using unescaped interpolation for user-controlled fields.
- Address comparison that differs between the verifier and the consumer (case,
  normalization, sub-addressing).

## Bypass Techniques

- Verification required in the UI → API creates the address directly.
- Change requires confirmation → secondary address promoted to primary.
- Domain match on exact string → case, trailing dot or Unicode normalization.
- HTML escaped in subject → body, plain-text part or a different template (digest,
  reminder, export-ready emails).

## Gate 0 Validation

1. Both mailboxes are yours; no real user's address was claimed.
2. Show the trust decision made on an unverified address (token claims, join event, login
   to the third-party client).
3. For content injection, a screenshot of the delivered email from the real sender domain
   with authentication passing (`Authentication-Results`).
4. For spoofing, a delivered message in the inbox (not spam) of a major provider.

## Real Impact Examples

### Scenario A: unverified email → staff access
A partner flow let an attacker add a target employee's address and gain access to the
store before the address was confirmed (<https://hackerone.com/reports/300305>).

### Scenario B: OAuth provider vouching for unverified emails
The application, acting as an identity provider, issued tokens with unverified emails;
third-party apps that matched by email logged the attacker in as the victim
(<https://hackerone.com/reports/922456>).

## Related Skills & Chains

- `hunt-ato`, `hunt-forgot-password` — reset and takeover paths through email.
- `hunt-oauth`, `hunt-saml` — identity providers and email claims.
- `hunt-crlf-injection` — SMTP command injection.
- `hunt-html-injection` — content injection outside email.
- `hunt-tls-network` — SPF/DKIM/DMARC configuration.
