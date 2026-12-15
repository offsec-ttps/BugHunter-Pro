---
name: hunt-access-control-matrix
description: Hunting skill for vertical and functional access control in multi-role applications (BFLA, privilege escalation, missing function-level authorization) — build a role × action matrix and replay every privileged request with every lower role, self-escalation through role and token-scope endpoints, revoked or removed principals keeping access through tokens and alternate APIs, copy/template/import/move features that skip the source check, GraphQL global-ID type confusion, organization/team/project hierarchy and transfer bugs, paid-plan and capability gates, and admin policies (MFA required, approval, blocklists) bypassed through alternate entry points. Complements hunt-idor (horizontal, user A vs user B). Built from 39 cited HackerOne reports out of 1,502 in the class.
sources: hackerone_public, kb_corpus, owasp_api_top10
report_count: 39
---

## Crown Jewel Targets

Any application with **more than two roles** and an admin console: SaaS workspaces,
e-commerce stores with staff accounts, source hosting, CI/CD, project management, HR and
finance tools, bug-bounty and ticketing platforms. The highest-paid reports in 1,502
disclosed cases are:

- **Self-escalation** — a low role grants itself owner (up to $21,000).
- **Copy/import/template paths** that read objects with system privileges (up to $22,300).
- **Policy bypass** — an org's "MFA required" or blocklist skipped through another entry
  point ($10,000).
- **Revocation gaps** — removed staff keep API, Git or CI access.

Prioritize: billing, member and role management, integrations/apps, API tokens, data
export, approval workflows, organization settings.

## Attack Surface Signals

- Role names in the UI or API: `owner`, `admin`, `maintainer`, `manager`, `editor`,
  `member`, `collaborator`, `staff`, `reporter`, `viewer`, `guest`, `billing`.
- Per-permission toggles for staff ("can manage apps", "can view billing").
- Buttons hidden or greyed out for lower roles (the API behind them still exists).
- Endpoints containing `role`, `permission`, `member`, `invite`, `transfer`, `owner`,
  `scopes`, `grant`, `approve`, `publish`, `export`, `billing`, `settings`, `integrations`.
- GraphQL mutations taking global IDs (`gid://…/Type/123`, base64 `VHlwZToxMjM=`).
- Features with a *source* reference: template, import, copy, fork, move-to, clone,
  transform, "create from".
- Organization policies: required MFA, SSO-only, IP allowlist, approval required,
  domain restrictions.

## Step-by-Step Hunting Methodology

1. **Provision the roles.** Create (or get from the program) one account per role, plus
   one outsider and one account in a second organization. Document which role should be
   allowed each action — from docs, the permissions page, or the UI.
2. **Record the privileged surface.** Browse every admin and settings page as the
   highest role through the proxy; save each state-changing and data-returning request.
   Add API-only operations from docs, GraphQL schema and the JS bundle (`hunt-spa-api`).
3. **Build the matrix.** Rows = recorded requests; columns = roles. Replay each request
   with each role's credentials (Burp Autorize/AuthMatrix, or the script below), change
   nothing else, and record status, body length and whether the effect happened.
4. **Read the results by effect, not status.** A `200` with an error body is a denial; a
   `403` after the change was committed is a finding. Check the object afterwards.
5. **Self-escalation.** On role, scope and permission endpoints, target yourself; grant a
   role above your own to another account you control; edit tokens' scopes with the token
   itself.
6. **Revocation.** Mint every credential an account can hold, then remove, deactivate,
   demote and block it; replay against REST, GraphQL, Git/SSH, CI, feeds and exports.
7. **Source-reference features.** Point every template/import/copy/move/transform input
   at objects the caller cannot read — other projects, other orgs, local paths, internal
   URLs (`hunt-ssrf`).
8. **Global ID type confusion.** In each mutation, swap the type of the global ID and
   watch which object is affected.
9. **Hierarchy.** Transfer and move objects between groups; access nested resources with
   ids from another branch; test inherited permissions after the parent changes.
10. **Policies and entitlements.** Turn on each org policy and each plan restriction;
    reach the guarded action through embeds, widgets, mobile API, older API versions and
    invitations.
11. **Prove impact with your own objects** — an action on an object you own in the second
    org, never on real customer data.

## Payload & Detection Patterns

### Matrix replay
```bash
# requests.txt: METHOD URL [BODYFILE] per line, recorded as the highest role
# roles: one bearer token per line in roles.env (ROLE=TOKEN)
while read -r m u b; do
  while IFS='=' read -r role tok; do
    code=$(curl -sk -o /tmp/r.$$ -w '%{http_code}' -X "$m" "$u" \
           -H "Authorization: Bearer $tok" -H 'Content-Type: application/json' \
           ${b:+--data @"$b"})
    printf '%-6s %-10s %s %6s %s\n' "$m" "$role" "$code" "$(wc -c </tmp/r.$$)" "$u"
  done < roles.env
done < requests.txt
```

### Self-escalation probes
```http
PATCH /api/orgs/ORG/members/ME            {"role":"owner"}
POST  /api/orgs/ORG/members               {"user_id":ALT,"role":"owner"}
PATCH /api/tokens/SELF                    {"scopes":["admin","write:all"]}
```

### GraphQL global ID swap
```graphql
mutation { destroyNote(input:{id:"gid://app/Project/42"}) { errors } }
# expected type Note; if a Project is affected, authorization used the wrong type
```

### Revocation checklist
```
session cookie · personal API token · OAuth app grant · CI/CD job token · deploy key ·
SSH key · feed/RSS/calendar token · invite link · shared link · mobile refresh token
```

## Common Root Causes

- Authorization at the controller or UI layer, not at the operation; new endpoints added
  without the decorator.
- "Is a member of the org" checked instead of "has permission P".
- Role updates validating the target object but not the value relative to the caller.
- Revocation deleting the membership without revoking derived tokens and grants.
- Background jobs and copy/import services running with system privileges on
  user-supplied references.
- Permission inheritance computed at creation and not recomputed on transfer.
- Entitlements and org policies enforced in the main web flow only.

## Bypass Techniques

- **Hidden UI** → call the API directly; older API versions (`/v1/` vs `/v2/`); mobile and
  partner APIs.
- **REST denied** → the same action via GraphQL, batch endpoints, import/export, webhooks.
- **Permission check by path id** → supply the protected id in the body or a nested field.
- **Method-level checks** → swap `PUT`/`PATCH`/`POST`, `X-HTTP-Method-Override`.
- **Role check by name** → case and whitespace variants (`Admin`, `admin `) where roles are
  strings.
- **Policy enforced at login** → reuse a session or token minted before the policy.

## Gate 0 Validation

1. **What role, what action, what should happen?** Cite the program's docs or permission
   page for "role X must not do Y". Without that, it may be intended.
2. **Did the effect happen?** Show the object state before and after, not only the
   response code.
3. **Reproducible from a clean account** of that role, created as documented.
4. **Impact in one sentence**: "a viewer can export all billing data", "removed staff keep
   write access to the store".
5. **Tested only on your own organization and objects.**

Then run the verifier (`/validate`, or `verify_finding` in PentAGI) and hand the fix to
`remediation-advisor`.

## Real Impact Examples

### Scenario A: self-escalation through the role endpoint
An access-list owner could set their own role to the highest available, because the
update checked ownership of the list but not the level of the assigned role
(<https://hackerone.com/reports/2281075>). Fix: compare the requested role to the caller's
own and forbid self-assignment.

### Scenario B: revoked user, live token
After a user was revoked from a project, their API calls still returned its merge requests
(<https://hackerone.com/reports/962604>); a blocked user kept Git access through a CI/CD
token (<https://hackerone.com/reports/497047>). Fix: revocation as one transaction across
memberships, tokens and grants, and authorization re-evaluated on every request.

## Chains & Compositions (Senior Hunting)

- **Low role → admin → stored XSS in admin panel → session theft of owners.**
- **Import from internal URL** (`hunt-ssrf`) → read local repositories or cloud metadata.
- **Self-escalation → integration install → token for every repository.**
- **Revocation gap + leaked token** (`hunt-info-disclosure`) → access long after offboarding.

## Related Skills & Chains

- `hunt-idor` — horizontal, same-role access to other users' objects.
- `hunt-auth-bypass` — reaching anything without authentication.
- `hunt-graphql`, `hunt-api-misconfig` — schema recovery, mass assignment of `role` fields.
- `hunt-business-logic` — workflow and entitlement abuse beyond permissions.
- `hunt-session`, `hunt-oauth` — token lifetime and grants after revocation.
- `remediation-advisor` — central policy, deny by default, test the matrix in CI.
- `detection-mapping` — role-change and privileged-action audit events.
