---
name: detection-mapping
description: Use when a finding, technique or red-team action needs its defensive counterpart — "how would the SOC see this", "write a detection for this bug", "did anyone exploit this before we fixed it", mapping a finding to MITRE ATT&CK, choosing log sources, writing or selecting a Sigma rule, building a purple-team test plan, or adding a Detection section to a report. Maps each vulnerability class and technique to ATT&CK, the telemetry that shows it (web/WAF logs, application audit events, endpoint, cloud), existing Sigma rules and Atomic Red Team tests, and a hunt query for prior exploitation. Grounded on 3,806 Sigma rules (only ~120 of them web-facing — the gap this skill fills), 1,950 Atomic Red Team tests over 400 techniques and ATT&CK. Composes with remediation-advisor, fix-retest, mid-engagement-ir-detection and adversary-emulation-planner.
sources: sigma, mitre_attack, atomic_red_team, kb_corpus
---

# Detection Mapping: the defender's half of every finding

A vulnerability report tells the organization what to fix. It rarely tells them whether
someone already used the bug, or how they would notice the next one. That second half is
what turns a pentest into a security improvement, and it is where most engagements stop
short.

The public detection corpus has a blind spot exactly where bug hunting lives. Of 3,806
Sigma rules, 2,400+ watch Windows endpoints; about **45 generic and 73 CVE-specific rules
watch web traffic**, and they are payload signatures (SQL keywords, XSS strings, traversal
sequences, scanner user agents). Nothing in the public corpus detects IDOR, broken access
control, SSRF from the server's own egress, business-logic abuse or account takeover by
behaviour. Those need application telemetry that the organization usually has to create.

## Three detection tiers

For every finding, say which tiers can see it. Most web findings are invisible to tier 1
alone.

| Tier | Telemetry | Sees | Misses |
|---|---|---|---|
| **1. Payload signatures** | web server / reverse proxy / WAF / CDN logs | injection strings, traversal, template syntax, known CVE paths, scanners | anything with a benign-looking request: IDOR, BOLA, logic, valid-credential abuse, encoded or JSON-body payloads the log does not record |
| **2. Application behaviour** | application audit log: authN/authZ decisions, object access with owner and tenant, admin actions, outbound fetches, rate-limit hits | access-control abuse, enumeration, ATO, SSRF egress, business-logic abuse | nothing it was instrumented to record — this tier exists only if the app emits it |
| **3. Post-exploitation** | endpoint (process, file, network), cloud control plane (CloudTrail, Azure activity, GCP audit), identity provider | RCE aftermath (shell from web process), credential use from metadata, persistence, lateral movement | the exploitation step itself |

## Mapping workflow

1. **Name the ATT&CK techniques.** Exploitation of an internet-facing application is
   `T1190`; abuse of stolen or valid credentials is `T1078`; follow-on actions get their
   own techniques (`T1059` command execution from a web shell, `T1552.005` cloud metadata
   credentials, `T1505.003` web shell, `T1213` data from information repositories, `T1530`
   data from cloud storage). Use `references/class-detection-matrix.md`.
2. **Pick the tiers and log sources** that can see each step, and check they are actually
   collected (ask; don't assume a WAF logs request bodies).
3. **Find existing rules.** Search the Sigma and Atomic corpora:
   ```bash
   cbh kb search "<technique id or behaviour>" --kind detection --limit 15
   cbh kb search "<technique id>" --kind emulation       # Atomic Red Team tests
   cbh kb cve <CVE-ID>                                    # CVE-specific Sigma rules first
   ```
   In PentAGI use `kb_search` with the same terms and `cve_lookup`.
4. **Write what is missing** — usually a tier-2 rule. Use the templates below.
5. **Hunt for prior exploitation** over the exposure window (from the deploy that
   introduced the bug, or the earliest log retained, to the fix date). Give the query and
   the expected false positives.
6. **Validate the detection** by replaying the proof (or the Atomic test) and confirming
   the alert fires; record the evidence in the report.

## What to log, per class (tier 2 design)

When the organization lacks the telemetry, the detection recommendation **is** a logging
recommendation. Be specific:

- **Authorization decisions** — every denied object access with principal, tenant, object
  owner and route. Alert on: one principal denied across many object IDs (enumeration),
  any cross-tenant access that was **allowed** (should be zero), role-restricted actions by
  lower roles.
- **Authentication events** — login success/failure, MFA challenge and result, reset
  requested/used, session created/rotated, with device and IP. Alert on: reset used from a
  different IP/ASN than requested, MFA skipped on a sensitive action, success after a
  failure burst.
- **Outbound requests made on behalf of users** — destination host, resolved IP, feature
  and user. Alert on: link-local, loopback, RFC1918 and metadata addresses; new internal
  ports.
- **Exports, bulk reads and admin actions** — volume per principal per hour.
- **Errors that indicate probing** — template, SQL, parser and deserialization exceptions
  per client.

## Rule templates

### Sigma, web server (tier 1)

```yaml
title: <Behaviour> Attempt Against <Component>
id: <uuid>
status: experimental
description: Detects requests matching the exploitation pattern of <finding/CVE>.
references:
    - <report or advisory>
author: <name>
date: <yyyy-mm-dd>
tags:
    - attack.initial-access
    - attack.t1190
logsource:
    category: webserver
detection:
    selection:
        cs-method: 'POST'
        cs-uri-stem|contains: '<vulnerable route>'
        cs-uri-query|contains:
            - '<payload marker 1>'
            - '<payload marker 2>'
    condition: selection
falsepositives:
    - <legitimate use of the parameter>
level: high
```

### Application audit log (tier 2) — cross-tenant read, pseudo-SQL

```sql
-- alert when any principal reads an object owned by another tenant
SELECT ts, principal_id, principal_tenant, object_type, object_id, object_tenant, route
FROM app_audit
WHERE action = 'read' AND decision = 'allow' AND principal_tenant <> object_tenant
  AND ts BETWEEN :exposure_start AND :exposure_end;

-- enumeration: one principal, many distinct object ids denied in a short window
SELECT principal_id, COUNT(DISTINCT object_id) AS ids, MIN(ts), MAX(ts)
FROM app_audit WHERE decision = 'deny' AND ts > now() - interval '15 minutes'
GROUP BY principal_id HAVING COUNT(DISTINCT object_id) > 25;
```

Adapt to the SIEM in use (Splunk SPL, KQL, Elastic ES|QL); keep the logic, not the syntax.

### Egress from application servers (tier 2/3) — SSRF

Alert when an application host or the fetcher service connects to `169.254.169.254`,
`fd00:ec2::254`, `metadata.google.internal`, loopback or RFC1918 ranges outside its known
dependencies; correlate with the user and feature that triggered the fetch.

## Post-exploitation coverage (tier 3)

When a web bug reaches code execution or credentials, the strongest public coverage is on
the host and in the cloud. Map the next steps an attacker would take and list the Sigma
rules for them:

- web server process spawning a shell or interpreter (`T1059`, process creation from
  `w3wp`, `httpd`, `nginx`, `java`, `node`, `php-fpm`);
- web shell files written under the web root (`T1505.003`);
- metadata credentials used from outside the instance (`T1552.005` → CloudTrail
  `AssumeRole`/API calls from unexpected IPs);
- new admin users, API keys or OAuth apps (`T1098`, `T1136`).

## Purple-team validation

For each detection proposed, provide the replay that should trigger it — the finding's own
proof, a sanitized variant, or the Atomic Red Team test for the technique — and record:
fired / did not fire / not collected. A detection that was never seen firing is a
hypothesis. `mid-engagement-ir-detection` covers noticing the SOC's response during the
engagement itself.

## Report section template

```markdown
### Detection

**ATT&CK.** T1190 Exploit Public-Facing Application → <follow-on techniques>
**Visible in.** Tier 1 <yes/no, which logs> · Tier 2 <yes/no, which events> · Tier 3 <…>
**Existing rules.** <Sigma rule titles/ids, or "none public">
**Recommended detection.** <rule or query; expected false positives>
**Logging gap.** <events the application must start emitting>
**Hunt for prior exploitation.** <query over <start>–<end>; what a hit looks like>
**Validated.** <replay used; fired / not fired / not collected>
```

## References

- `references/class-detection-matrix.md` — per vulnerability class: ATT&CK techniques,
  tier-1 signatures, tier-2 events, tier-3 follow-on, and the public Sigma coverage.

## Related skills

- `remediation-advisor` — the fix that ships alongside the detection.
- `fix-retest` — replay that also validates the detection fires.
- `mid-engagement-ir-detection` — reading the blue team's reaction during a test.
- `adversary-emulation-planner` — turning techniques into a purple-team plan.
- `cve-exposure-triage` — CVE-specific Sigma rules for known-exploited products.
