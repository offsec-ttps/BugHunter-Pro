---
name: hunt-entitlement-paywall
description: Hunting skill for entitlement and paywall bypass in SaaS and subscription products — plan-gated features reachable from a free account through the API, numeric plan limits (members, seats, projects, folders, invites, storage, API quota) enforced at creation instead of at effect or without atomicity, trial and retention offers claimed repeatedly, gift and promo paths that skip purchase checks, premium content or licences served by a service that trusts the caller, and plan upgrade/downgrade sequences that skip reviews. Built from 21 cited HackerOne reports out of 164 in the class plus Pentester Land subscription write-ups. Use when a target has a pricing page, plan tiers, trials, seats or quotas. Money-field tampering at checkout lives in hunt-business-logic.
sources: hackerone_public, kb_corpus, pentesterland
report_count: 21
---

## Crown Jewel Targets

- **Plan-gated features** — anything on the pricing page marked Pro, Business or Enterprise: SSO, custom domains, roles, audit logs, exports, private visibility, integrations, AI features.
- **Numeric limits** — members and seats, projects, folders, workspaces, invites, storage, API calls, messages, AI credits.
- **Trials and retention offers** — "start free trial", "stay and get N days free", referral credit.
- **Paid content and licences** — premium media, courses, downloads, third-party licences handed out as rewards.

Programs grade by revenue: a free account using a feature that costs money every month is a medium or high; a limit raised by one is low unless it scales.

## Attack Surface Signals

- A pricing page and a feature comparison table — this is your test list.
- UI elements disabled with "upgrade" tooltips, lock icons, or upsell modals.
- Responses carrying `plan`, `tier`, `features`, `entitlements`, `limits`, `quota`, `is_premium`, `trial_ends_at`.
- Separate services for billing, content delivery or licensing (different host or API prefix).
- Invite, import, duplicate, restore and API-key flows: second paths to the same object.

## Step-by-Step Hunting Methodology

1. **Build the entitlement table.** From the pricing page, list each gated feature and each numeric limit with its plan. Two test accounts: one free, one on the lowest paid plan or a trial.
2. **Record premium requests.** On the paid account, use every gated feature with the proxy on. Save each request that performs the action (not the page load).
3. **Replay from free.** Send each saved request with the free account's session and object ids. Success on the server — the setting stored, the export produced, the role granted — is the finding.
4. **Hidden fields.** On free-plan endpoints that accept the same object, add the premium field (`visibility`, `role`, `custom_domain`, `sso_enabled`) to the body (`hunt-api-misconfig` mass assignment).
5. **Limits at effect time.** For each limit, find where it is counted. Try the paths that create the object without going through that count: pending invites accepted later, import, duplicate, API, restore from trash, transfer from another workspace.
6. **Limits in parallel.** Send N creation requests at once at the limit boundary (`hunt-race-condition`).
7. **Trials and offers.** Claim twice, in parallel, after cancel, after deleting and re-creating the account, through each client (web, mobile, API).
8. **Plan transitions.** Upgrade, use, downgrade: does the premium state stay (custom domain still served, extra members still in)? Upgrade/downgrade quickly around a reviewed change.
9. **Content and licence services.** Request premium content ids directly from the delivery host without a session or with a free session; redeem licence or reward forms more than once.

## Payload & Detection Patterns

### Entitlement table (fill per target)
```
feature/limit          plan       request that performs it            free replay   result
private visibility     Pro        PATCH /api/projects/{id} visibility  200           stored
seats = 3              Free       POST /api/invites                    200 x4        4 members
export CSV             Business   POST /api/exports                    403           enforced
```

### Replay a premium action from the free account
```bash
# saved from the paid account; swap the session and the object id
curl -s -X PATCH "https://target.example/api/projects/$FREE_PROJECT" \
  -H "Authorization: Bearer $FREE_TOKEN" -H 'Content-Type: application/json' \
  -d '{"visibility":"private"}'
# then re-read the object from a fresh session to prove it was stored
```

### Limit boundary in parallel
```bash
for i in $(seq 1 10); do
  curl -s -o /dev/null -w '%{http_code}\n' -X POST "https://target.example/api/folders" \
    -H "Authorization: Bearer $FREE_TOKEN" -d "{\"name\":\"f$i\"}" &
done; wait
```

### Pending invites past the seat limit
```
1. Free workspace, limit 3 members, currently 1.
2. Send invites to addresses 2..6 (all yours) before anyone accepts.
3. Accept all five. Count members.
```

## Common Root Causes

- Plan checks live in the frontend or in the controller of the main path, not in the service that performs the action.
- Limits counted on create (invite sent) instead of on effect (member added); count and insert not atomic.
- Trials, gifts and retention offers implemented as separate code paths with their own, weaker checks.
- Content delivery and licensing services trust that the caller's app already checked the plan.
- Downgrade does not revoke what the higher plan created.

## Bypass Techniques

- UI disabled → call the endpoint directly; mobile API versions often lag the web checks.
- Field rejected on create → set it on update, import, or duplicate.
- Limit enforced on invite → pre-send invites; transfer objects in from another workspace.
- One trial per account → per device, per email alias, per payment method, per workspace.
- Response manipulation shows premium UI → only counts if the following server request succeeds.

## Gate 0 Validation

1. The feature or limit is listed for a paid plan on the program's own pricing page; quote it.
2. The free account performed the action **on the server**: re-read the object from a fresh session, or show the produced artefact (export file, stored setting, member list).
3. Response-only changes are excluded.
4. Your own accounts and workspaces only; cancel trials and remove extra members after testing.
5. State the monthly price of the bypassed plan or feature.

## Real Impact Examples

### Scenario A: seat limit bypassed with pending invites
A workspace limited to three users on the low tier accepted members whose invitations were sent before the limit was reached, so a free workspace grew without bound (<https://hackerone.com/reports/3102890>).

### Scenario B: paid visibility from a free plan
Project visibility reserved for higher tiers was accepted from a lower-tier account by changing the request body (<https://hackerone.com/reports/3370430>).

### Scenario C: retention offer claimed many times
A "free premium days" offer shown before account deletion could be claimed repeatedly with parallel requests (<https://hackerone.com/reports/1037430>).

## Related Skills & Chains

- `hunt-business-logic` — checkout money fields, coupons, rewards; the matrix in its `references/`.
- `hunt-race-condition` — limits and one-time offers under parallel requests.
- `hunt-api-misconfig` — mass assignment of plan and feature fields.
- `hunt-access-control-matrix` — billing actions available to the wrong role.
- `hunt-workflow-bypass` — reviews and approvals skipped by plan transitions.
- `kb-precedent-search` — `cbh kb search "subscription bypass" --kind report` before reporting.
