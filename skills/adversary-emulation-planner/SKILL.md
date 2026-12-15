---
name: adversary-emulation-planner
description: Builds authorized adversary emulation and purple-team plans — pick a threat profile from threat intelligence relevant to the client's sector, translate its reported behaviour into an ordered ATT&CK chain, select safe Atomic Red Team tests (or equivalent benign procedures) per step, define preconditions, safety controls, expected telemetry and the detection each step should fire, then run, score (prevented / detected / logged / missed) and hand over gaps as detection and hardening work. Uses the knowledge base's threat-intel posts, ATT&CK techniques, 1,950 Atomic tests and Sigma rules through cbh kb. For engagements with written authorization; not for bug bounty.
sources: mitre_attack, atomic_red_team, sigma, threat_intel, kb_corpus
---

## Authorization and Safety (Read First)

An emulation plan is executed only under a written engagement that names the environment
(prefer a representative test segment over production), the window, the white-team
contact who can stop it, and the allowed technique classes. Default exclusions unless
explicitly approved:

- destructive impact (encryption, deletion, wiping, service stop), real exfiltration of
  client data, disabling or tampering with security tools, clearing logs;
- live malware or unreviewed third-party binaries — use Atomic tests, the client's own
  tooling, or benign stand-ins that produce the same telemetry;
- persistence left behind — every step has a cleanup command, run and verified.

The goal is **measuring and improving detection and response**, not proving that an
attacker could win.

## Output Contract

A plan document with:
1. **Objective and scope** — what question the exercise answers ("would we detect
   ransomware-style lateral movement from a phished workstation within 1 hour?").
2. **Threat profile** — the actor or campaign class, why it is relevant, and the sources.
3. **Chain** — 8–20 ordered steps, each: tactic, ATT&CK technique, procedure (Atomic test
   ID or described benign procedure), host, preconditions, expected telemetry, expected
   detection (rule name), cleanup.
4. **Safety controls** — exclusions, kill switch, change log.
5. **Scoring sheet** — per step: prevented / alerted / logged only / not observed, with
   time to detect.
6. **Gap backlog** — each missed step as a detection or hardening item, owner, priority.

## Workflow

1. **Choose the profile.** Start from the client's sector and exposure. Query threat
   intelligence in the knowledge base:
   ```bash
   cbh kb search "<sector> ransomware lateral movement" --kind threat_intel --limit 15
   cbh kb search "<actor or malware family>" --kind threat_intel
   ```
   Prefer behaviour reported by several sources; note the post URLs as the plan's sources.
2. **Extract behaviour.** From the reports, list techniques in the order the actor used
   them (initial access → execution → persistence → privilege escalation → credential
   access → discovery → lateral movement → collection → exfiltration/impact). Map each to
   ATT&CK IDs.
3. **Pick procedures.** For each technique, select the safest procedure that produces
   the same telemetry:
   ```bash
   cbh kb search "T1003.001" --kind emulation          # Atomic tests for the technique
   cbh kb search "lsass dump" --kind detection          # rules that should fire
   ```
   Read each Atomic test's commands and cleanup before including it; avoid tests marked
   destructive; replace impact steps with benign markers (create a canary file, stop at
   "ready to encrypt").
4. **Map expected detections.** For each step name the rule (Sigma, EDR analytic, SIEM
   search) and the log source it needs. Missing log sources are findings before the
   exercise starts (`detection-mapping`).
5. **Dry-run in a lab** with the same EDR/SIEM configuration if possible.
6. **Execute with the blue team** (purple) or blind (red), per objective. Log exact
   timestamps, hosts, commands.
7. **Score and debrief.** Fill the scoring sheet with the SOC; for each miss, decide:
   missing telemetry, missing rule, rule present but tuned out, alert ignored.
8. **Backlog and retest.** Each gap gets an owner; rerun the missed steps after fixes
   (`fix-retest`).

## Step Template

```markdown
### Step 6 — Credential access: LSASS memory
- ATT&CK: T1003.001 (Credential Access)
- Procedure: Atomic T1003.001 test "Dump LSASS.exe Memory using comsvcs.dll" on WS-TEST-02
- Preconditions: local admin on WS-TEST-02 (from step 5)
- Safety: dump written to C:\Emulation\, deleted in cleanup; no parsing of real user hashes
- Expected telemetry: Sysmon 10 (lsass access), 4688/Sysmon 1 rundll32 comsvcs MiniDump
- Expected detection: Sigma "LSASS dump via comsvcs", EDR credential-theft analytic
- Cleanup: Remove-Item C:\Emulation\lsass.dmp; verify
- Result: [prevented | alerted (time) | logged only | not observed]
```

## Common Chains (starting points)

| Scenario | Typical chain (ATT&CK) |
|---|---|
| Phishing to domain compromise | T1566 → T1204.002 → T1059.001 → T1547.001 → T1087.002 → T1558.003 → T1021.002 → T1003.006 (approved test account only) |
| External service exploitation | T1190 → T1505.003 → T1059 → T1068 → T1003.001 → T1021.001 → T1560 → T1041 (canary data only) |
| Ransomware precursor behaviour | T1078 → T1018 → T1135 → T1047 → T1562.001 (**simulate only**) → T1490 (**marker only**) |
| Cloud identity abuse | T1078.004 → T1098 → T1530 → T1537 (to a client-owned account) |
| Insider data theft | T1213 → T1039 → T1567.002 (to an approved test destination) |

Bold steps are never executed for real; produce the telemetry with a benign equivalent or
record them as table-top only.

## Pairing With Findings

When a pentest or bug hunt produces a confirmed finding, emulation answers "would the SOC
have seen it?": replay the finding's post-exploitation steps (from `internal-ad-methodology`
or the `hunt-*` skill's chain section) as plan steps and score them.

## Related Skills

- `detection-mapping` — rules and log sources for each step.
- `internal-ad-methodology` — the AD paths that make up most internal chains.
- `cve-exposure-triage` — initial access candidates from KEV.
- `remediation-advisor` — hardening items for prevented-vs-missed gaps.
- `fix-retest` — rerunning missed steps after fixes.
