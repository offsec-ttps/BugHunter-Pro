---
name: hunt-workflow-bypass
description: Hunting skill for workflow and state-machine bypass (CWE-841) — approval, review and publication steps reached through bulk, import or API endpoints or by omitting the gate's parameter; email, phone and OTP verification enforced by screens but not by action endpoints; password-confirmation and re-authentication prompts skipped by calling the protected endpoint directly or through another OAuth grant; and state that does not end — banned, disabled, removed or deleted actors keeping API keys, GraphQL access, password reset, call streams, file links or ownership. Built from 26 cited HackerOne reports out of 76 in the class plus Pentester Land verification write-ups. Use when a flow has steps, approvals, verification, or membership that can be revoked.
sources: hackerone_public, kb_corpus, pentesterland
report_count: 26
---

## Crown Jewel Targets

- **Approval and moderation gates** — publish, release, merge, payout, content review, KYC review. Skipping them is the impact.
- **Revocation** — offboarding a member, banning a user, removing a guest, disabling an account. Enterprises buy SaaS on the promise that removal is immediate.
- **Re-authentication on destructive actions** — delete workspace, disable 2FA, change email, transfer ownership.
- **Verification gates** — email, phone, identity, payment method; they protect anti-abuse and trust.

## Attack Surface Signals

- Multi-step wizards and status fields: `status`, `state`, `step`, `approved`, `verified`, `review_state`.
- Bulk endpoints (`/bulk`, `batch`), import/export, GraphQL mutations mirroring REST actions.
- Modal confirmations ("enter your password", "type the name to confirm").
- Long-lived credentials: API keys, personal access tokens, OAuth refresh tokens, websocket and media sessions, signed file URLs.
- Account states: disabled, suspended, banned, pending deletion, removed from workspace.

## Step-by-Step Hunting Methodology

1. **Draw the state machine.** For each object (account, order, post, report, membership), list states and the request that moves it from one to the next. Mark which transitions need a gate (approval, verification, payment, password).
2. **Call the last step first.** Send the final transition request without performing the earlier ones: publish without approval, ship without pay, act without verify.
3. **Find twins.** Search for every endpoint that reaches the same end state: single vs bulk, REST vs GraphQL, web vs mobile API, import, duplicate, restore. Gates are usually attached to one of them.
4. **Drop gate parameters.** Remove the parameter the gate checks (`etag`, `otp`, `confirmation`, `password`, `version`) rather than sending a wrong value; code that checks "if present" passes.
5. **Unverified account sweep.** Register, do not verify, replay the request log of a verified account.
6. **Re-auth sweep.** For every confirmation prompt, replay the protected request with a session that never answered it. Log in through every grant (`password`, `refresh_token`, device flow, SSO) and compare which extra steps run.
7. **Revocation sweep.** Before removing a test actor, give it every credential type and open session. After removal, ban or disable, try each: API key, token refresh, GraphQL, websocket, call, file URL, password reset, invitation acceptance.
8. **Plan and role transitions.** Change state quickly around a gated change (upgrade/downgrade, role up/down) and see whether reviews re-run.
9. **Race the gate.** Send the gated action and the gate's completion in parallel (`hunt-race-condition`).

## Payload & Detection Patterns

### State-transition table
```
object   from        to          request                          gate          bypass tried
report   draft       public      POST /reports/bulk action=publish approval      direct bulk call
order    created     shipped     POST /orders/{id}/fulfil         payment       call before pay
member   active      removed     DELETE /members/{id}             —             API key after removal
```

### Revocation checklist (run after each removal or ban)
```bash
curl -s -H "Authorization: Bearer $OLD_API_KEY" https://target.example/api/me
curl -s -X POST https://target.example/oauth/token -d grant_type=refresh_token -d refresh_token=$OLD_REFRESH
curl -s -H "Cookie: $OLD_SESSION" -X POST https://target.example/graphql -d '{"query":"{ viewer { id } }"}'
curl -s -X POST https://target.example/password/reset -d email=removed-actor@yours.example
curl -s "$OLD_SIGNED_FILE_URL" -o /dev/null -w '%{http_code}\n'
```

### Gate parameter omitted vs wrong
```
approve?file=42&etag=WRONG   → 409   (gate works for wrong values)
approve?file=42&etag=        → 200   (gate skipped when empty)
approve?file=42              → 200   (gate skipped when absent)
```

## Common Root Causes

- Gates implemented in the UI flow or in one controller, not in the service performing the transition.
- `if param: check(param)` instead of requiring the parameter.
- Verification and account state stored as flags that only the session middleware reads; API-key and token paths use a different middleware.
- Removal deletes a membership row but leaves creator ids, tokens or media sessions that grant access independently.
- Different OAuth grants or clients implement login with different extra steps.

## Bypass Techniques

- Gate on single endpoint → bulk, batch, GraphQL, import, mobile API.
- Gate on value → omit the parameter, send it empty, send it as an array.
- Gate on session state → use a token issued before the state changed.
- Verified flag in response → it only matters if the next server action succeeds; response manipulation alone is not a finding.
- Ban enforced on login → password reset, invitation acceptance, OAuth refresh.

## Gate 0 Validation

1. Show the intended order, from the UI or documentation, in one sentence.
2. Show the end state reached without the gate, re-read from a fresh session.
3. For revocation, timestamp the removal and the later successful request.
4. Test actors and objects are your own; no real user was banned or removed.

## Real Impact Examples

### Scenario A: publication without approval
A bulk action endpoint accepted a publish request for a single report and skipped the approval step required by the single-report flow (<https://hackerone.com/reports/452959>).

### Scenario B: banned user's API key outlives the account
After a permanent ban deleted the account, its API key still authenticated API calls (<https://hackerone.com/reports/1577940>).

### Scenario C: approval of changed content
An approval workflow compared the file version only when the client sent it; omitting the parameter approved content changed after review (<https://hackerone.com/reports/3610332>).

## Related Skills & Chains

- `hunt-email-abuse` — email verification and address trust.
- `hunt-mfa-bypass`, `hunt-forgot-password` — authentication-specific steps.
- `hunt-business-logic` — payment and fulfilment steps; validate-then-persist.
- `hunt-entitlement-paywall` — plan transitions that skip reviews.
- `hunt-race-condition` — racing a gate and its completion.
- `hunt-access-control-matrix` — roles; this skill covers time and state.
