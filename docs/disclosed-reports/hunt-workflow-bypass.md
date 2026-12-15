# hunt-workflow-bypass — Pattern Library

> Patterns and verifiable public examples behind `hunt-workflow-bypass`, distilled from 76 HackerOne reports matching workflow, step-skip, verification, approval and state-after-removal titles (CWE-841 Improper Enforcement of Behavioral Workflow) and Pentester Land write-ups tagged email or account verification bypass and response manipulation. Targets are genericized. More with `cbh kb search "approval bypass" --kind report`.

A workflow bug is an **order-of-operations bug**. The application defines a sequence — verify, then use; review, then publish; pay, then ship; confirm password, then delete — and enforces it in the screen flow, not in the endpoint that performs the last step. The second shape is **state that does not end**: a banned, removed, disabled or deleted actor keeps a side door (API key, GraphQL, password reset, live stream).

## Cited Public Examples

### Approval and review steps
- **Source:** a report publication request sent through a bulk endpoint, skipping the approval step and publishing immediately (<https://hackerone.com/reports/452959>, $2,500); an approval app enforcing its "file unchanged since review" check only when the `etag` parameter is present, so omitting it approves changed content (<https://hackerone.com/reports/3610332>, $150); a verification check bypassed by a race (<https://hackerone.com/reports/2110030>, $3,000).
- **Pattern shape:** The check is attached to one entry point or to the presence of a parameter; another entry point or an omitted parameter reaches the same action.
- **Key trick:** For each gated action, list every endpoint that can produce the same end state (single, bulk, import, API, GraphQL) and send the final request without the gate's parameter.

### Verification required by the UI, not by the action
- **Source:** an unverified user posting a newsletter through the API that the UI forbids (<https://hackerone.com/reports/1691603>); phone verification bypassed when posting a classified ad (<https://hackerone.com/reports/165854>); OTP verification skipped when placing an order (<https://hackerone.com/reports/247158>, <https://hackerone.com/reports/142221>); API tokens created without email verification (<https://hackerone.com/reports/1812705>); seller signup completed without phone verification (<https://hackerone.com/reports/2286745>); an unverified account performing actions reserved for activated accounts (<https://hackerone.com/reports/1272305>); 2FA enabled on an unverified address, locking the real owner out later (<https://hackerone.com/reports/3016540>).
- **Pattern shape:** "Verified" is a flag the screens read; the action endpoints do not.
- **Key trick:** Create an account, do **not** verify, and replay every action a verified account makes.

### Re-authentication and confirmation steps
- **Source:** a password-confirmation prompt on deleting a workflow bypassed by calling the delete endpoint directly (<https://hackerone.com/reports/2120667>, $100); login email verification bypassed through the OAuth token endpoint (<https://hackerone.com/reports/2676025>); SMS verification bypassed to delete an account (<https://hackerone.com/reports/964467>).
- **Pattern shape:** Sensitive-action confirmation is a front-end modal, or one grant type (`password` on `/oauth/token`) skips the extra step the web login enforces.
- **Key trick:** Note every "confirm your password" or "we sent you a code" prompt; replay the protected request with a session that never answered it, and log in through every grant type.

### State that does not end: banned, disabled, removed, deleted
- **Source:** a banned user's deleted account still reachable through its API key (<https://hackerone.com/reports/1577940>); a disabled account still using the GraphQL endpoint that bypasses reactivation (<https://hackerone.com/reports/608656>); a banned user still invited as a collaborator and able to reset the password (<https://hackerone.com/reports/1959219>); a disabled user resetting their password (<https://hackerone.com/reports/261297>); suspended users bypassing an upload ban (<https://hackerone.com/reports/354660>); a removed guest still receiving the call's video streams (<https://hackerone.com/reports/1706248>); deleted portfolio files still served (<https://hackerone.com/reports/300179>); a removed owner regaining ownership through a side endpoint that reads the original creator id (<https://hackerone.com/reports/4118627>).
- **Pattern shape:** Removal deletes a membership row or sets a flag the web session checks; long-lived credentials (API keys, tokens, media sessions), secondary APIs and recovery flows do not check it.
- **Key trick:** Before removing or banning the test actor, give it every credential type (API key, OAuth token, personal access token, open websocket or call, file links). After removal, try each one.

### Verification that proves the wrong thing
- **Source:** a partner invitation process granting access without verifying the invited email (<https://hackerone.com/reports/2885269>); email verification bypassed to read a private invitation (<https://hackerone.com/reports/1350401>); a child account adding and verifying any address as the guardian's email (<https://hackerone.com/reports/1636552>); a verification code at an appointment booking bypassed by response manipulation (<https://hackerone.com/reports/1943252>).
- **Pattern shape:** The step verifies something the attacker controls, or the client decides whether the step succeeded. Email-specific trust is covered in `hunt-email-abuse`.

### Write-ups (Pentester Land, cited by URL)
- Email confirmation bypass on a large social platform ($3,000): <https://medium.com/@avinash_/email-confirmation-bypass-at-instagram-cc968f9a126>
- Email verification block bypassed through API parameter manipulation: <https://medium.com/@bag0zathev2/easy-via-api-params-manipulation-leading-to-bypassing-the-email-verification-block-a45dad2db60c>
- Registration validation bypassed to log in with a company email: <https://khaledyassen.medium.com/how-i-bypassed-the-registration-validation-and-logged-in-with-the-company-email-14eb12c45fb5>
- Company identity theft through a verification bypass: <https://hamzadzworm.medium.com/misconfiguration-lead-to-company-identity-theft-via-bypass-email-verification-0dd60b61d943>
- From partial to complete email verification bypass: <https://medium.com/@N0_M3ga_Hacks/a-curious-case-from-little-to-complete-email-verification-bypass-2c7570040e7e>
- Account takeover through response manipulation of a verification step: <https://medium.com/@bughunt789/account-takeover-via-response-manipulation-96be568feb7e>
- Vertical privilege escalation through response manipulation: <https://janmuhammadzaidi.medium.com/vertical-privilege-escalation-the-user-can-takeover-an-admin-account-via-response-manipulation-9237c8b2fefa>
- Web access restriction bypassed through response manipulation: <https://ltsirkov.medium.com/bypassing-icloud-web-access-restriction-30cdf12b979c>
- Unverified accounts receiving unlimited credit: <https://checkmarx.com/blog/openai-allowed-unlimited-credit-on-new-accounts/>
