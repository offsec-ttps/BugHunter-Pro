---
name: audit-oss-library
description: Audit methodology for open-source libraries, runtimes and servers in bounty scope (Internet Bug Bounty, language runtimes, HTTP clients and servers, parsers, Kubernetes ingress, data pipelines). Covers choosing targets by attack surface and history, memory-safety triage with sanitizer builds (ASan/UBSan/MSan), fuzzing harnesses, parser and regex review, path/permission model bypasses, TOCTOU in file operations, injection through configuration and annotations, variant analysis of past CVEs and incomplete fixes, and writing maintainer-grade reports (minimal reproducer, affected versions, root cause, no unverified AI-generated claims). Grounded on 1,196 library and runtime reports in the knowledge base.
sources: hackerone_public, kb_corpus, oss_security_advisories
---

## When to Use

The scope is the **code**, not a deployment: a library, runtime or server whose
maintainers accept reports (IBB-style programs, language and runtime programs, HTTP
tooling, orchestration components). Use the `hunt-*` skills for deployed applications;
use this one when the bug must reproduce against the upstream project.

## What Pays (from 1,196 disclosed library reports)

| Class | Share of reports | Typical outcome |
|---|---|---|
| Memory corruption (UAF, OOB read/write, overflow, double free, NULL deref) | ~60% | Highest bounties ($5,000–$10,000) when reachable from untrusted input; crashes without a security boundary are often closed |
| Parser and protocol logic (header handling, redirects, cookies, HSTS, TLS reuse) | ~15% | Paid when credentials or data go to the wrong place |
| Path traversal and permission-model bypass | ~5% | Paid where the runtime promises isolation |
| Injection through configuration (annotations, templates, provider options) | ~5% | High: often RCE in multi-tenant controllers |
| ReDoS and resource exhaustion | ~5% | Paid by runtimes and frameworks, rarely by apps |
| TOCTOU in file operations | small | Paid in standard libraries and CLIs |

Cited examples:
- Memory safety: crashes and memory corruption in an embedded language runtime from
  crafted scripts (<https://hackerone.com/reports/186723>, <https://hackerone.com/reports/184661>);
  C-level recursion causing stack overflow (<https://hackerone.com/reports/189633>);
  out-of-bounds reads in network message handlers leading to RCE
  (<https://hackerone.com/reports/807772>); a buffer overrun in a voice decoder
  (<https://hackerone.com/reports/1180252>); double free in regexp compilation
  (<https://hackerone.com/reports/1549636>); a heap overflow from a short key in an SSH
  client (<https://hackerone.com/reports/630462>).
- Protocol logic: cookie public-suffix bypass with mixed case
  (<https://hackerone.com/reports/2274981>); credential leak on redirect
  (<https://hackerone.com/reports/1551586>); TLS and SSH connection reuse too eager
  (<https://hackerone.com/reports/1565624>).
- Permission model and traversal: path traversal through a `Uint8Array` path
  (<https://hackerone.com/reports/2256167>) and a permission model failing to stop
  traversal (<https://hackerone.com/reports/2225660>) in a JavaScript runtime; rewrite
  module weaknesses in a web server (<https://hackerone.com/reports/2585378>,
  <https://hackerone.com/reports/2585381>).
- Configuration injection: code injection through ingress annotations and path fields
  (<https://hackerone.com/reports/1620702>, <https://hackerone.com/reports/1728174>,
  <https://hackerone.com/reports/2039464>); command execution through a data-pipeline
  provider (<https://hackerone.com/reports/1895277>) and file read via JDBC options
  (<https://hackerone.com/reports/1966083>).
- TOCTOU: `remove_dir_all` in a standard library (<https://hackerone.com/reports/1520931>);
  an `fopen` race in an HTTP tool (<https://hackerone.com/reports/2078571>); removing the
  wrong file on error (<https://hackerone.com/reports/1565623>).
- ReDoS and DoS: ReDoS in a time parser (<https://hackerone.com/reports/1929567>); a
  multipart parser DoS in a web framework (<https://hackerone.com/reports/1904097>).

## Methodology

1. **Pick the target by surface.** Prefer code that parses untrusted input (network
   protocols, file formats, URLs, headers, regex, serialization) or enforces a boundary
   (permission models, sandboxes, multi-tenant controllers).
2. **Read the history.** `cbh kb search "<project>" --kind report` and the project's
   advisories: every fixed bug suggests variants — the same pattern in sibling functions,
   other protocols, other platforms, and incomplete fixes (`fix-retest`).
3. **Build instrumented.** Compile with `-fsanitize=address,undefined` (and
   `memory` for uninitialized reads); for managed runtimes, debug builds with assertions.
4. **Fuzz the parsers.** libFuzzer/AFL++ harness around the parse entry point with a
   seed corpus from the test suite; for protocols, a fake server feeding responses.
5. **Review boundaries manually.** Path canonicalization vs check order; case and
   encoding normalization; integer arithmetic on lengths; error paths that free or reuse
   state; flags carried across reused connections or handles.
6. **Configuration as input.** In controllers and pipelines, treat every user-settable
   field (annotations, connection options, template strings) as injection surface.
7. **Confirm reachability.** Show the bug is reachable from untrusted input through the
   public API, with default or common options. A crash only reachable through a debug
   flag or a malicious local config is usually not a vulnerability.
8. **Minimize.** Smallest input and program that reproduce; the sanitizer trace; the
   affected version range (bisect if possible).

## Report Standard

Maintainers of popular projects receive many invalid, often AI-generated reports; a
report that does not reproduce damages the reporter's standing. Every report:

- **Reproduces** against the latest release and the main branch, with exact commands.
- **Shows evidence**: sanitizer output, a failing test, or a packet capture — not a
  description of what "could" happen.
- **States the threat model**: who controls the input, what boundary is crossed, default
  configuration or not.
- **Names the root cause** with file and line, and proposes a fix if confident.
- **Lists affected versions** and whether a previous fix was incomplete.
- Never claims impact that was not demonstrated; never pastes unreviewed model output.

## Disclosure

Follow the project's security policy (`SECURITY.md`); report privately; for
multi-project issues, coordinate through the language or distribution security team.
Program bounties for upstream fixes usually require the fix to be released first.

## Related Skills

- `cve-exposure-triage` — the deployment side: which targets run the affected versions.
- `fix-retest` — incomplete fixes and variants.
- `hunt-app-dos`, `hunt-prototype-pollution`, `hunt-crypto-misuse` — classes that often
  live in libraries.
- `remediation-advisor` — fix guidance for maintainers.
