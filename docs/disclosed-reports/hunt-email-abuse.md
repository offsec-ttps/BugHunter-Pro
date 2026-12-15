# hunt-email-abuse — Pattern Library

> Patterns and verifiable public examples behind `hunt-email-abuse`, distilled from 308 HackerOne reports about email verification, email templates, sender spoofing and mail protocol injection in the knowledge base. Targets are genericized. More with `cbh kb search "email verification bypass" --kind report`.

Email is both an **identity** (verified address → trust, SSO, organization membership) and a **channel** (the application sends trusted mail on the attacker's behalf). The paid reports attack the identity side — unverified addresses reaching trust — while the channel side pays when the injected content is convincing phishing from the real domain. Missing SPF/DMARC on its own is almost always informative.

## Cited Public Examples

### Unverified email reaches trust (identity)
- **Source:** bypassing partner email confirmation to take over any store given an employee's email (<https://hackerone.com/reports/300305>, $15,250); bypassing email verification for OAuth grants, leading to account takeover on third parties (<https://hackerone.com/reports/922456>, $3,000); connecting an external login service for unverified emails (<https://hackerone.com/reports/1018489>, $1,600); takeover of accounts with SSO configured after an email verification bypass (<https://hackerone.com/reports/796956>); account takeover via unverified email change (<https://hackerone.com/reports/3324823>); takeover on unverified emails in file sync (<https://hackerone.com/reports/906790>); no verification on a username change (<https://hackerone.com/reports/29331>).
- **Pattern shape:** The application lets an account claim an address it does not control, and something downstream trusts that address: "Sign in with" for third parties, SSO domain matching, organization auto-join, invitations, password reset.
- **Key trick:** Claim the victim's address on an account you own (signup, email change, secondary email) and, **without verifying**, use every feature that trusts email: OAuth to a third-party app, SSO by domain, invites addressed to that email.

### Verification step bypassed
- **Source:** email verification bypassed by brute-forcing while setting up 2FA (<https://hackerone.com/reports/1394984>); bypass through a provisioning endpoint (<https://hackerone.com/reports/2718253>); verification bypassed for breach-monitoring addresses (<https://hackerone.com/reports/2387297>, <https://hackerone.com/reports/2712583>); a reusable confirmation link combined with a leaked token (<https://hackerone.com/reports/1817214>).
- **Pattern shape:** Short or reusable verification codes, alternate endpoints that create already-verified records, or race windows between change and confirm.
- **Key trick:** Map every way to add an address (signup, change, add secondary, admin invite, API, import) and check whether each requires and enforces confirmation.

### Content injection in application emails (channel)
- **Source:** HTML injection in soft email confirmations when an administrator confirms manually (<https://hackerone.com/reports/1935628>, $1,060); email template XSS through a filter bypass (<https://hackerone.com/reports/1404804>, $1,250); HTML injection in email content (<https://hackerone.com/reports/209398>, <https://hackerone.com/reports/262004>, <https://hackerone.com/reports/786976>, <https://hackerone.com/reports/1600720>); unauthenticated emails with HTML injection (<https://hackerone.com/reports/139402>).
- **Pattern shape:** Names, organization names, comments and invite messages are rendered into HTML emails without escaping; the attacker sends a convincing message from the real domain to any address.
- **Key trick:** Put a link and a styled block in every field that lands in a notification; send it to your own address and screenshot the rendered email.

### Sender and link spoofing
- **Source:** spoofing risk through an email relay service (<https://hackerone.com/reports/2109320>, $1,000); DKIM signature spoofing through an implementation flaw (<https://hackerone.com/reports/731878>); link spoofing (<https://hackerone.com/reports/481472>); a URL filter bypass in a messaging platform (<https://hackerone.com/reports/500348>); a Unicode separator in an app-name label (<https://hackerone.com/reports/785243>).
- **Pattern shape:** The display name, reply-to or link text shown to the recipient can be controlled while the authenticated sender is the trusted domain.

### SMTP protocol injection
- **Source:** RCE through an SMTP server parameter (<https://hackerone.com/reports/1200647>, $5,000); email addresses accepting `%0d%0a` line terminators at signup (<https://hackerone.com/reports/815085>, $3,750).
- **Pattern shape:** See `hunt-crlf-injection`; email address and subject fields are the usual entry points.

### Missing SPF, DKIM and DMARC (informative on its own)
- **Source:** missing DMARC (<https://hackerone.com/reports/179828>), missing DKIM (<https://hackerone.com/reports/84287>, <https://hackerone.com/reports/253926>), missing SPF (<https://hackerone.com/reports/324372>, <https://hackerone.com/reports/57736>, <https://hackerone.com/reports/1301696>), a 512-bit DKIM key (<https://hackerone.com/reports/550937>).
- **Pattern shape:** Most programs close these as informative. A weak DKIM key that can be factored, or a demonstrated delivered spoof to a major mailbox provider's inbox, is the exception.
