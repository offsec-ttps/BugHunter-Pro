# hunt-access-control-matrix — Pattern Library

> Patterns and verifiable public examples behind `hunt-access-control-matrix`, distilled from 1,502 HackerOne reports labelled improper access control, improper authorization, privilege escalation and missing authorization in the knowledge base. Targets are genericized; each pattern cites the public report URL. More with `cbh kb search "<role> can <action>" --kind report`.

`hunt-idor` covers **horizontal** access: user A reads user B's object. This library covers the **vertical and functional** axis: a role performing an action reserved for a higher role, a principal whose access should have ended, and alternate code paths that reach a protected function without the check. In multi-role SaaS (workspaces, organizations, stores, repositories) these are the reports that pay — the label "Improper Access Control" is the second-largest in disclosed data.

## Cited Public Examples

### A role raises its own privileges
- **Source:** an access-list owner able to escalate to the highest role (<https://hackerone.com/reports/2281075>, $21,000); an app member making themselves admin (<https://hackerone.com/reports/42961>); a scoped app token able to modify its own scopes (<https://hackerone.com/reports/1193321>).
- **Pattern shape:** The "update member/role/token" endpoint checks that the caller may edit *this object* but not that the new value is at most the caller's own level — or the object being edited is the caller itself.
- **Key trick:** For every role-assignment and scope-assignment endpoint, set the target to yourself and the value to the highest role; then try granting a role higher than your own to another account you control.
- **Why it matters:** Direct path from the lowest invited role to owner; the highest-paid pattern of the class.

### A low role performs a privileged function
- **Source:** collaborators and staff without the needed permission creating, editing and installing custom apps (<https://hackerone.com/reports/1555502>); a low-privileged staff member exporting billing charges (<https://hackerone.com/reports/1010835>) and listing and accepting billing promotions (<https://hackerone.com/reports/1044869>); an editor toggling admin-only workspace features (<https://hackerone.com/reports/3371448>, <https://hackerone.com/reports/3371414>, <https://hackerone.com/reports/3369843>); a member creating tables reserved for admins (<https://hackerone.com/reports/3101858>); a project manager approving pending reports (<https://hackerone.com/reports/164515>); a reporter-role user uploading designs via a "Move to" feature (<https://hackerone.com/reports/1112297>); a shop admin changing external login services reserved for the owner (<https://hackerone.com/reports/56626>).
- **Pattern shape:** The UI hides the button for the low role; the API endpoint behind it checks authentication or membership, not the specific permission.
- **Key trick:** Build the matrix (below): record every privileged request as the highest role, replay each with every lower role's session. Billing, integrations, workspace settings and approval actions are the most frequently unprotected.

### Access that should have ended does not
- **Source:** a revoked user still viewing merge requests via the API (<https://hackerone.com/reports/962604>); a deactivated user reading data through GraphQL (<https://hackerone.com/reports/1192460>); removed staff keeping read and write access to all store endpoints (<https://hackerone.com/reports/700831>); a blocked user keeping Git access through a CI/CD token (<https://hackerone.com/reports/497047>); a mirror user assignable after the mirror was removed (<https://hackerone.com/reports/819821>); an expired reset link still accepted (<https://hackerone.com/reports/1615790>).
- **Pattern shape:** Revocation updates the membership row but not derived credentials — API tokens, CI job tokens, OAuth grants, cached sessions, alternate API surfaces.
- **Key trick:** Before revoking a test account, mint every credential it can hold (session, personal token, OAuth app grant, CI token, feed/RSS token, invite links). Revoke, then replay each against REST, GraphQL, Git/SSH and export endpoints.

### Copy, template, import and transform features bypass the check
- **Source:** project templates copying private repository and confidential issue data (<https://hackerone.com/reports/689314>); injected templated services exfiltrating and mutating repository data (<https://hackerone.com/reports/446585>); an undocumented GraphQL file-copy API (<https://hackerone.com/reports/981472>); importing local repositories through a pipeline (<https://hackerone.com/reports/1685822>, $22,300); making restricted files public via another component (<https://hackerone.com/reports/1560717>); private files becoming public after a transformation (<https://hackerone.com/reports/1984060>).
- **Pattern shape:** A secondary feature creates or moves an object using a reference supplied by the user and runs with the system's privileges, never asking whether the caller may read the source.
- **Key trick:** Every feature that takes a *source* reference (template id, import URL, copy-from, move-to, fork, transform) is an authorization boundary. Point it at objects you cannot read.

### Type confusion in global identifiers
- **Source:** insufficient type checks on GraphQL global IDs letting a maintainer delete a repository (<https://hackerone.com/reports/858671>).
- **Pattern shape:** A mutation decodes a global ID (`gid://app/Type/123`) and authorizes against the type it expected while operating on the type it received.
- **Key trick:** Swap the type segment of global IDs in mutations (`Issue` → `Project`, `Note` → `MergeRequest`) and watch which object changes.

### Hierarchy and tenant boundaries
- **Source:** parent-group members keeping access after a subgroup transfer (<https://hackerone.com/reports/790786>); organization members deleting reports in teams they cannot access (<https://hackerone.com/reports/2203432>); deleting and reading private project webhooks (<https://hackerone.com/reports/134292>); improper access control in an organization update operation (<https://hackerone.com/reports/1084638>); a group manager reaching any user account (<https://hackerone.com/reports/268228>).
- **Pattern shape:** Permissions inherit through organization → team → project hierarchies; moves, transfers and nested resources recompute them incorrectly or not at all.
- **Key trick:** Test after structural changes (transfer, move, rename, archive) and on nested resources addressed directly (`/org/1/team/2/project/3/webhooks/4` with ids from another branch).

### Paid-plan and capability gates
- **Source:** publishing a paid theme without purchasing it (<https://hackerone.com/reports/953083>, <https://hackerone.com/reports/927567>); using capabilities that were not enabled (<https://hackerone.com/reports/2930811>).
- **Pattern shape:** Entitlements are checked when the UI offers a feature, not when the API performs it.
- **Key trick:** Capture the request as a paying or enabled account, replay it from a free or disabled one.

### Policy requirements bypassed through an alternate path
- **Source:** bypassing a program's 2FA requirement and reporter blacklist through an embedded submission form (<https://hackerone.com/reports/418767>, $10,000); a discoverability restriction bypassed (<https://hackerone.com/reports/1439026>, $5,040); invitations sent without verifying the program's participation rules (<https://hackerone.com/reports/427502>); an admin approval step bypassed (<https://hackerone.com/reports/1861487>).
- **Pattern shape:** An organization-level policy (MFA required, blocklist, approval workflow, privacy setting) is enforced in the main flow and forgotten in embeds, widgets, mobile APIs or invitation paths.
- **Key trick:** List every policy an admin can set; for each, find all entry points to the guarded action and test each with the policy on.

### Signed URLs and capability links
- **Source:** authentication bypass through presigned URLs (<https://hackerone.com/reports/2337427>).
- **Pattern shape:** A signed URL authorizes more than its creator intended (other keys, methods or longer than the session).
- **Key trick:** Alter the path, method and expiry parameters of signed URLs; check whether a signature for one object works for a sibling.
