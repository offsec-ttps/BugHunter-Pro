---
name: patch-diff-analysis
description: Use when a vulnerability must be recovered from its fix — a CVE or vendor advisory with a patch but no public proof of concept, an n-day on an in-scope appliance or self-hosted product, a GitHub security advisory whose fix commit is public, a distribution backport to verify, or a fix that may be incomplete. Covers getting the vulnerable and fixed versions, diffing source, packages and decompiled binaries, separating the security change from noise, inferring the root cause and the reachable entry point, building a minimal safe check, looking for sibling sinks and incomplete fixes, and grounding it on CVE, KEV, exploit and template data with cbh kb cve. Exploits for authorized targets only; detection-first output for defenders.
sources: kb_corpus, cve_database, pentesterland
---

## When to Use

- A program's asset runs a product version with a recent advisory and no public PoC.
- A client needs to know whether a vendor fix applies to them, and how to test it.
- A fix commit is public and you want to know whether it is complete (`fix-retest` for retesting your own reported bug).
- Building a detection or a nuclei-style check for a new CVE (`detection-mapping`).

Out of scope: weaponizing for targets you are not authorized to test, and publishing working exploits for unpatched products before the vendor's disclosure window ends.

## Ground the CVE first

```bash
cbh kb cve CVE-YYYY-NNNNN          # description, CWE, KEV status, public exploits, templates, detections, reports
cbh kb search "<product> <component>" --kind exploit
cbh kb search "<product>" --kind report    # earlier bugs in the same code: same developers, same patterns
```

KEV listing plus a public exploit means the patch diff is already public knowledge; spend the time on scope confirmation and a safe check. No exploit and no template is where diffing adds value.

## Methodology

1. **Get both versions.** Source: the tag before and after the fix (`git log --oneline vA..vB -- <path>`), the advisory's commit link, or the package registry tarballs. Binaries: vendor downloads, container images, firmware; keep hashes.
2. **Shrink the diff.** Diff only files that changed between the two releases; drop version bumps, translations, tests and generated code. For binaries, decompile both builds (Ghidra, `jadx`, `ilspycmd`, `dnSpy`) and diff function by function (BinDiff, Diaphora) or diff decompiled source text.
3. **Find the security change.** Look for added checks: bounds, `if (!authorized)`, path canonicalization, allowlists, escaping, `realpath`, removed dangerous calls, changed defaults, new constant-time comparisons. Tests added in the same commit often contain the trigger.
4. **Name the root cause** in one sentence ("the upload handler joined the user filename to the storage path before checking for `..`").
5. **Trace to an entry point.** From the patched function up to a route, RPC, CLI argument or file format the attacker controls. Note the authentication required at each hop.
6. **Build a safe check.** The smallest request that distinguishes vulnerable from fixed without harming the target: a version-specific error, an out-of-band callback, a timing difference within bounds, reading a harmless file such as the product's own version file. Validate it against both versions in a lab.
7. **Look sideways.** Search the fixed version for the same pattern elsewhere — sibling handlers, other parameters, older API versions. Fixes often patch the reported call site only. A sibling is a new bug: report it to the vendor.
8. **Check completeness.** Try encodings, alternate paths and the other half of a parser differential against the fix (`hunt-parser-differential`, `fix-retest`).
9. **Hand over.** Root cause, affected versions, entry point, safe check, detection (log line, Sigma rule via `detection-mapping`), and remediation (`remediation-advisor`).

## Diff triage patterns

| Added in the fix | Likely bug |
|---|---|
| `normalize`, `realpath`, `..` check, `filepath.Clean` | path traversal |
| `escape`, `quote`, prepared statement | injection (SQL, command, template) |
| `if user.can(...)`, permission decorator, middleware added to a route | missing authorization |
| length or bounds check, `size_t` change, `checked_add` | memory corruption or integer overflow |
| allowlist of classes, `ObjectInputFilter`, `SafeLoader` | deserialization |
| `hmac.compare_digest`, signature verification | authentication bypass, timing |
| redirect or host validation | open redirect, SSRF |
| default changed from on to off | exposed feature by default |

## Report Standard

- CVE id, affected and fixed versions, and how the target's version was established.
- The safe check's request and the response difference, run against your lab first.
- For sibling or incomplete-fix findings, the diff hunk that shows what the fix missed.
- No full exploit chain in a bounty report unless the program asks for one.

## Cited Public Examples

- Patch diffing a managed file-transfer product to SQL injection and RCE: <https://blog.assetnote.io/2023/06/07/moveit-transfer-patch-diff-adventure/>
- Patch diffing a WooCommerce extension's authentication bypass (CVE-2023-28121): <https://www.rcesecurity.com/2023/07/patch-diffing-cve-2023-28121-to-compromise-a-woocommerce/>
- Two-byte out-of-bounds write in a firewall appliance recovered from its patch (CVE-2024-21762): <https://www.assetnote.io/resources/research/two-bytes-is-plenty-fortigate-rce-with-cve-2024-21762>
- Authentication bypass deep dive from a vendor fix (CVE-2024-0204): <https://www.horizon3.ai/cve-2024-0204-fortra-goanywhere-mft-authentication-bypass-deep-dive/>
- Nested deserialization leading to XXE in an e-commerce platform (CVE-2024-34102): <https://www.assetnote.io/resources/research/why-nested-deserialization-is-harmful-magento-xxe-cve-2024-34102>
- Exploiting an n-day PHP object injection: <https://karmainsecurity.com/exploiting-an-nday-vbulletin-php-object-injection>
- Pre-auth RCE in a reporting product from its patch (CVE-2023-26360): <https://blog.securelayer7.net/unauthorized-rce-in-adobe-coldfusion/>
- Unauthenticated n-days in consumer routers: <https://www.shielder.com/blog/2024/01/hunting-for-~~un~~authenticated-n-days-in-asus-routers/>
- An incomplete fix found by reading the fix commit: guests still buying a variant at a cheaper price after a GHSA fix (<https://hackerone.com/reports/4179257>).

## Related Skills

- `cve-exposure-triage` — which CVEs matter for an asset inventory.
- `fix-retest` — retesting your own reported bug after a fix.
- `whitebox-code-audit` — the same source-reading discipline without a diff.
- `audit-oss-library` — library and runtime targets.
- `detection-mapping`, `remediation-advisor` — the defender half of the hand-over.
