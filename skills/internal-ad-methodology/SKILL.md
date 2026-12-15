---
name: internal-ad-methodology
description: Methodology for authorized internal network and Active Directory assessments — rules of engagement and safety gates, unauthenticated foothold checks (name-resolution poisoning, relay exposure, null sessions, coercion), authenticated enumeration (BloodHound graph, ACLs, delegation, GPOs, trusts), the high-yield misconfigurations (Kerberoastable and AS-REP roastable accounts, AD CS ESC templates, unconstrained/constrained/RBCD delegation, writable ACLs, LAPS and gMSA readers, stale admin sessions, SMB signing off), privilege paths to Tier 0, and evidence, cleanup and reporting. Every phase is mapped to ATT&CK and paired with the Sigma detections and Windows events defenders should see, for purple-team use. Not for bug bounty targets.
sources: mitre_attack, atomic_red_team, sigma, kb_corpus
---

## Authorization Gate (Read First)

Use this skill **only** inside a signed engagement that names the domain(s), networks and
time window, and states what is allowed: credential capture, relaying, cracking, lateral
movement, Tier 0 access, and whether production systems may be touched. Bug bounty
programs almost never allow any of this.

Before starting, agree with the client:
- **Forbidden actions**: account lockouts (know the lockout policy before any password
  guess), DCSync on production without written approval, Golden/Diamond tickets,
  changing GPOs, adding users to privileged groups, disabling security tools.
- **Change log**: every object created or modified, with time, so it can be reverted.
- **Stop conditions and contacts**: who to call when something breaks or real attacker
  activity is found.
- **Data handling**: cracked passwords and hashes stay encrypted, are reported by
  account, and are destroyed at the end.

## Phases

| Phase | Goal | ATT&CK |
|---|---|---|
| 0. Prepare | Scope, lockout policy, safe tooling, logging of your own actions | — |
| 1. Unauthenticated foothold | First credential or relay without an account | T1557.001, T1187, T1110.003 |
| 2. Authenticated enumeration | The graph: users, groups, ACLs, sessions, delegation, PKI, trusts | T1087.002, T1069.002, T1482, T1615 |
| 3. Privilege paths | Shortest safe path to Tier 0 or the engagement objective | T1558.003, T1558.004, T1649, T1484.001, T1134.005 |
| 4. Proof | Minimal demonstration of the objective | T1003.006 (only if approved) |
| 5. Cleanup and report | Revert, hand over evidence, findings, detections | — |

## Phase 1 — Unauthenticated Foothold

Check, in order of safety:
1. **Name-resolution poisoning exposure** — LLMNR, NBT-NS and mDNS enabled
   (listen-only mode first: `Responder -A`). Report exposure even if you do not capture.
2. **Relay exposure** — SMB signing not required (`nxc smb <range> --gen-relay-list`),
   LDAP signing and channel binding not enforced, HTTP endpoints of AD CS (`/certsrv`)
   with NTLM.
3. **Coercion** — print spooler and EFSRPC reachable on servers (relay targets only
   within scope).
4. **Null and guest sessions** — SMB/RPC/LDAP anonymous binds that list users or shares.
5. **Password spraying** — only with the lockout policy known, one password per
   observation window, and client approval.

## Phase 2 — Authenticated Enumeration

With one low-privileged domain account:
- **Graph collection**: BloodHound/SharpHound or `bloodhound-python` — prefer the least
  noisy collection method the engagement allows (DC-only LDAP collection first).
- **AD CS**: `certipy find -vulnerable` — enrollment rights, template flags
  (ESC1–ESC16 classes), CA settings, web enrollment.
- **Kerberos**: accounts with SPNs (Kerberoastable), without pre-authentication
  (AS-REP roastable), delegation settings on users and computers.
- **ACLs**: GenericAll/GenericWrite/WriteDACL/WriteOwner/ForceChangePassword/AddMember
  edges from controlled principals.
- **Secrets readers**: who can read LAPS passwords, gMSA passwords, `ms-Mcs-AdmPwd`.
- **GPOs and shares**: writable GPOs, SYSVOL scripts and Group Policy Preferences with
  credentials, readable sensitive shares.
- **Trusts**: direction, SID filtering, selective authentication.
- **Sessions**: where privileged accounts are logged on (where approved to collect).

## Phase 3 — High-Yield Misconfigurations

| Finding | Why it matters | Proof (minimal) | Fix |
|---|---|---|---|
| Kerberoastable account with weak password | Offline cracking → service account, often privileged | Crack within the agreed time budget; report the account, not the password | gMSA, 25+ char passwords, AES only, monitor 4769 with RC4 |
| AS-REP roastable account | Offline cracking without authentication | Same | Require pre-authentication |
| AD CS ESC1-style template (enrollee supplies subject, client auth, low-priv enrollment) | Certificate as any user, including domain admins | Request a certificate for a **test** privileged account agreed with the client | Remove supply-subject or restrict enrollment; manager approval |
| Unconstrained delegation on non-DCs | TGTs of connecting users cached on the host | Show the setting and a coercible path; do not harvest real admin TGTs without approval | Remove; protected users; "account is sensitive" |
| RBCD / constrained delegation abuse via writable computer object | Impersonation to services on the host | Show the ACL edge and the delegated SPN | Remove write rights; MachineAccountQuota 0 |
| Dangerous ACL edges to privileged groups | Direct privilege escalation | Show the BloodHound path; demonstrate on a test object | Clean ACLs; tiering |
| LAPS / gMSA readable by broad groups | Local admin everywhere / service takeover | List readers; read one approved test machine | Restrict read rights |
| SMB signing off / LDAP signing off | NTLM relay | Relay to a test target with approval | Require signing and channel binding |
| GPP passwords in SYSVOL | Cleartext credentials | Show file and account (redact the value) | Remove, rotate |

## Phase 4 — Proof of Objective

Prove the objective with the **least destructive** evidence: membership of a test account
added (and removed) with approval, a screenshot of a privileged share listing, a
certificate issued for a designated test admin. DCSync of the full database is rarely
needed and must be explicitly approved; when it is, extract only an agreed account.

## Phase 5 — Cleanup and Report

- Revert every change in the change log; remove certificates issued (revoke), computer
  accounts added, shadow credentials, and files dropped.
- Report each finding with: path (graph screenshot), root cause, affected objects count,
  fix, and **detection** (below).
- Hand over hashes/passwords only as "cracked: yes/no, time to crack" per account.

## Detections to Hand Over (Purple Team)

| Activity | Windows events | Sigma (public rules) |
|---|---|---|
| Kerberoasting | 4769 with RC4 (0x17) for many SPNs from one host | "Potential SPN Enumeration Via Setspn.EXE", Rubeus logon process rule |
| AS-REP roasting | 4768 with pre-auth type 0 | — (build from 4768) |
| BloodHound collection | LDAP query volume, 4662 on many objects | "BloodHound Collection Files" |
| DCSync | 4662 with replication GUIDs from non-DC accounts | "Active Directory Replication from Non Machine Account" |
| Certificate abuse | 4886/4887 with SAN differing from requester | build from AD CS audit events |
| NTLM relay / poisoning | 4624 type 3 NTLM from unexpected hosts; LLMNR traffic | "Attempts of Kerberos Coercion Via DNS SPN Spoofing" |
| GPO abuse | 5136 on GPO objects | "Startup/Logon Script Added to Group Policy Object", "Group Policy Abuse for Privilege Addition" |
| LSASS access | Sysmon 10 on lsass.exe | LSASS dump rules (ProcDump, comsvcs, NanoDump) |

Use `detection-mapping` to turn each into a deployable rule and `adversary-emulation-planner`
to replay the chain with the blue team watching. Validate with the matching Atomic Red Team
tests (T1558.003, T1558.004, T1649, T1003.006, T1484.001, T1557.001) in a lab first.

## Reference Queries

```bash
cbh kb search "kerberoasting detection" --kind detection
cbh kb search "ADCS ESC1 certificate template" --kind technique
cbh kb search "T1649" --kind emulation
```

## Related Skills

- `adversary-emulation-planner` — turning findings into an emulation plan.
- `detection-mapping` — rules and logging for each step.
- `remediation-advisor` — fixes and tiering guidance.
- `hunt-ntlm-info` — NTLM information exposure on external services.
- `cve-exposure-triage` — domain controller and Exchange/AD CS CVEs by version.
