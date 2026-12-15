---
name: hunt-info-disclosure
description: Hunting skill for information disclosure and sensitive data exposure — APIs and GraphQL resolvers that return fields the UI hides, invite/lookup flows that resolve handles to emails, exports that include internal objects, secrets in CI logs, repositories and mobile builds, memory disclosure from outdated parsers, existence and count side channels, tokens leaking through Referer, CSP reports and telemetry, XSSI/JSONP cross-origin reads, public buckets, debug pages, verbose errors and exposed .git or source maps. Built from 73 cited HackerOne reports out of 2,049 in the class (the largest weakness label in disclosed data); focuses on the paid tail — data and credentials, not banners. Covers impact grading so version strings and full paths are not reported as findings on their own.
sources: hackerone_public, kb_corpus, owasp_api_top10
report_count: 73
---

## Crown Jewel Targets

Information disclosure pays when the disclosed thing **is an asset or unlocks one**: other
users' PII at scale, tokens and keys, private business objects, source code. It does not
pay — and is usually closed as informative — when it is a version string, an internal IP,
a full path or a stack trace with nothing in it.

Highest yield, from the paid end of 2,049 disclosed reports:

- **GraphQL and JSON APIs** — resolvers and serializers returning whole models (tokens,
  emails, internal flags) that the front end never renders.
- **People-lookup features** — invite by username, add collaborator, mention, share: each is
  a handle → private-record oracle.
- **Export, archive, backup and import** — bulk paths filter less than per-item views.
- **CI/CD and source hosting** — public build logs, forks, commit history, package
  registries, container layers.
- **Media and document processing** — outdated native parsers leaking memory into previews.
- **Mobile apps** — keys, endpoints and exported components.

## Impact Gate (Read First)

**Report what the data lets someone do, not that data appeared.** Before writing anything:

| You found | Report it? |
|---|---|
| Server/framework version, internal IP, full path, generic stack trace | **No** on its own. Use it to pick CVEs (`cve-exposure-triage`) or chain. |
| Debug page / phpinfo / actuator | Only with what it contains: secrets, env vars, session data, heap dump |
| An API key in a client | Only if its **scope** exceeds client needs (verify read-only) |
| Another user's PII, a private object, a token | **Yes** — show one record you own and the access path; estimate scale |
| A difference (count, error, timing) that reveals private state | **Yes**, if the private state matters (existence of a private program, a user's email) |
| Secrets in a public repo / CI log | **Yes** — prove the secret is live with an identity-only call, then stop |

Never exercise a leaked credential beyond an identity check, never download bulk data to
prove scale (show the count from the response or extrapolate), never keep the secret.

## Attack Surface Signals

### Responses and APIs
- JSON with more fields than the page shows; nested objects with `token`, `secret`, `key`,
  `email`, `phone`, `internal`, `private`, `admin`, `*_id` of other users.
- GraphQL types with relations from public objects (`user`, `team`, `project`) to private
  data; field suggestions (`Did you mean …`) when introspection is off.
- Endpoints named `export`, `download`, `archive`, `backup`, `restore`, `report`, `debug`,
  `metrics`, `status`, `health`, `env`, `config`, `actuator`, `_profiler`, `telescope`.
- User-specific `.js` responses, `callback=` / `jsonp=` parameters.

### Artifacts
- `/.git/HEAD`, `/.git/config`, `/.svn/entries`, `/.DS_Store`, `/.env`, `*.bak`, `*.old`,
  `*.swp`, `/backup.zip`, `*.js.map`, `/WEB-INF/web.xml` (via traversal), Docker images and
  APK/IPA contents.
- Public repositories, gists and CI logs mentioning the organization's domains.

### Behaviour
- Different errors or response lengths for "exists but private" vs "does not exist".
- Tokens in URLs (reset, preview, share, invite) on pages that load third-party resources.
- Previews/thumbnails of uploaded media generated server-side.

## Step-by-Step Hunting Methodology

1. **Map data classes first.** List what is sensitive in this app (PII, tokens, private
   objects, business data, other tenants' data). Every later step asks "can I see one of
   these that isn't mine?"
2. **Diff API against UI.** Proxy the app as each role; for every response, list fields the
   UI does not display. Pay attention to nested relations and list endpoints.
3. **GraphQL sweep.** Introspect (or rebuild the schema from suggestions, `hunt-graphql`);
   query every field of every type reachable from objects you can read; walk relations from
   public objects to private ones.
4. **People-lookup oracles.** For each invite/mention/share/add-member flow, submit a handle
   of a user unrelated to you and read the full response and error bodies.
5. **Bulk paths.** Export, archive and report-generation as the lowest role; diff the output
   against the UI. Import/restore with symlinks and traversal entries.
6. **Side channels.** For each private object type, compare existing-private vs
   non-existent: status, body, length, timing, counts elsewhere in the app.
7. **Token egress.** On token-bearing pages, record every outbound request
   (images, scripts, analytics, CSP `report-uri`, RUM/session replay) and check `Referer`
   and payloads for the token.
8. **Artifacts.** Probe the artifact list above on every host; fetch source maps; check
   mobile packages for keys and endpoints; search public repos and CI for the org's domains
   and key formats.
9. **Memory disclosure.** Fingerprint image/document processors and server versions; for
   known memory-disclosure CVEs, upload the crafted file and look for non-deterministic bytes
   in output; repeat.
10. **Grade and chain.** Apply the Impact Gate. Low-value disclosures become valuable as
    chain links: a leaked `APP_KEY` → Laravel deserialization; an actuator `heapdump` →
    session tokens; source maps → hidden admin routes (`hunt-spa-api`); internal hostnames →
    SSRF targets.

## Payload & Detection Patterns

### Artifact probes
```bash
for p in .git/HEAD .git/config .env .env.production .DS_Store backup.zip \
         server-status actuator/env actuator/heapdump _profiler phpinfo.php \
         telescope/requests debug/default/view; do
  printf '%s %s\n' "$(curl -sk -o /dev/null -w '%{http_code} %{size_download}' "https://target.com/$p")" "$p"
done
curl -sk https://target.com/static/js/main.js | grep -o 'sourceMappingURL=.*'
```

### GraphQL field sweep
```graphql
query { me { id email teams { id name members { id email role } privateNotes } } }
# then for each type in the schema: request every scalar field; note which ones return data
```

### Existence oracle
```bash
# same request, private-existing vs non-existent id; compare status, length, timing
for id in 1001 999999999; do curl -sk -o /dev/null -w "$id %{http_code} %{size_download} %{time_total}\n" \
  -H "Authorization: Bearer $TOKEN" "https://target.com/api/projects/$id"; done
```

### Secret validation (identity only)
```bash
aws sts get-caller-identity                      # AWS keys
curl -s -H "Authorization: token $T" https://api.github.com/user    # GitHub token
curl -s https://slack.com/api/auth.test -H "Authorization: Bearer $T"
# stop here: record the identity, report, never use further
```

### Grep patterns (source, bundles, APKs)
```
(?i)(api[_-]?key|secret|token|passwd|password|private[_-]?key)\s*[:=]\s*['"][^'"]{12,}
AKIA[0-9A-Z]{16}            # AWS access key id
ghp_[A-Za-z0-9]{36}         # GitHub token
xox[baprs]-[A-Za-z0-9-]+    # Slack token
-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY-----
```

## Common Root Causes

- Serializers and GraphQL types derived from the database model instead of explicit
  response schemas.
- Authorization checked on the object but not on its relations or on derived values
  (counts, existence).
- Separate rendering paths (exports, emails, notifications, bots) that do not apply the
  same field filtering as the UI.
- Secrets in source and build steps instead of a secret manager; no secret scanning in CI.
- Production deployed with development settings; verbose exception handlers.
- Secrets in URLs, combined with third-party resources and permissive `Referrer-Policy`.
- Native media libraries not patched; processing in the same process as user sessions.

## Bypass Techniques

- **Hidden in UI, present in API** — request JSON/GraphQL directly; try `?format=json`,
  `Accept: application/json`, `.json` suffixes, older API versions.
- **Introspection disabled** — field suggestions, error messages and the client bundle's
  persisted queries still reveal the schema.
- **Field filtered on detail view** — try list, search, autocomplete, export and
  notification endpoints for the same object.
- **Blocked `.git/config`** — fetch `.git/HEAD`, `.git/index`, packed refs and objects
  directly.
- **Generic error page** — vary `Accept`, method and content type; errors from upstream
  integrations often bypass the global handler.
- **Rate-limited lookup** — alternate endpoints, mobile API, GraphQL batching (`hunt-brute-force`).

## Gate 0 Validation

Before reporting, answer all of these with evidence:

1. **What exactly is disclosed?** Name the data class and show one record — preferably one
   you own or a test account's.
2. **To whom?** Unauthenticated, any user, a lower role, another tenant?
3. **At what scale?** One record, enumerable, all records? Show the count or the ID space,
   don't dump it.
4. **What does it enable?** ATO, access to systems, regulatory exposure (PII), competitive
   data, a chain.
5. **Is it intended?** Public profile fields, documented public APIs and client-side keys
   with restricted scope are not findings.
6. **Is it live?** For secrets, an identity-only check; for data, a current response.

Then hand the confirmed finding to the verifier (`/validate`, or `verify_finding` in
PentAGI) and to `remediation-advisor` for the fix (rotate first, then remove, then prevent).

## Real Impact Examples

### Scenario A: token exposure through serialization
A quick-action endpoint serialized a project object to JSON; the serializer included the
CI runner tokens of the project. Any user with access to a project's quick actions could
read tokens that register runners and receive job secrets
(<https://hackerone.com/reports/509924>). Impact came from **what the token unlocks**, not
from the JSON.

### Scenario B: memory disclosure in thumbnails
Uploading a crafted SVG to an avatar feature produced previews containing uninitialized
memory from an outdated renderer — including cloud keys and other users' cookies
(<https://hackerone.com/reports/2107680>). The fix was patching the library and moving
preview generation out of the shared process.

## Disclosed Report Citations

The pattern library (`docs/disclosed-reports/hunt-info-disclosure.md`) cites 73 reports
across 19 patterns. For more on a specific stack:

```bash
cbh kb search "<framework> information disclosure" --kind report --limit 20
cbh kb search "graphql exposes email token" --kind report
```

## Related Skills & Chains

- `hunt-source-leak` — exposed source, `.git`, source maps, secrets in JS (deeper on artifacts).
- `hunt-graphql`, `hunt-api-misconfig` — schema recovery, excessive data exposure, mass assignment.
- `hunt-idor`, `hunt-access-control-matrix` — when the disclosure is an authorization bug.
- `hunt-cloud-misconfig` — buckets and cloud storage ACLs.
- `hunt-springboot`, `hunt-laravel`, `hunt-aspnet` — framework debug surfaces and their chains.
- `cve-exposure-triage` — when the disclosure is a version.
- `remediation-advisor` — rotate, remove, prevent.
- `detection-mapping` — find prior access to the exposed data or use of the leaked secret.
