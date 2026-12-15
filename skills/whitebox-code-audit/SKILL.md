---
name: whitebox-code-audit
description: Use for a white-box security review of application source the operator is authorized to read — a client repository in a code-assisted pentest, an open-source web application or plugin in bounty scope, a decompiled mobile or desktop app, or source leaked by the target itself (exposed .git, source maps) in scope. Attacker-first forward analysis from every attacker-controlled input to dangerous sinks, with a per-language sink catalogue (SQL, command, template, expression, deserialization, file, URL fetch, redirect, crypto), authorization review per route, framework-specific defaults, variant analysis with grep, Semgrep or CodeQL, adversarial self-review of each candidate, and a proof of concept against a local build before touching the live target. Grounded on 302 security-code-review write-ups in the knowledge base.
sources: kb_corpus, pentesterland, owasp_wstg
---

## When to Use

- Code-assisted or grey-box engagements where the client provides source.
- Open-source products in scope (self-hosted apps, plugins, libraries — `audit-oss-library` for runtimes and parsers).
- Source recovered within scope: exposed `.git` (`hunt-source-leak`), JavaScript source maps, decompiled APK, IPA, Electron or .NET binaries.

Not a replacement for dynamic testing: every candidate is confirmed against a running build.

## Methodology

1. **Build and run it.** A local instance with seeded test users of each role. A bug you cannot trigger locally does not go in a report.
2. **Map entry points.** Routes and controllers, GraphQL resolvers, RPC handlers, message consumers, webhooks, scheduled jobs reading user data, file parsers, CLI arguments. Note the authentication and authorization applied to each.
3. **Map trust boundaries.** Which middleware runs where; which routes are excluded from auth (`skip_before_action`, `permit_all`, `@PermitAll`, `AllowAny`, public decorators).
4. **Forward from input to sink.** For each entry point, follow user input into the sink catalogue below. Record the path: input → transformations → sink, with file and line.
5. **Authorization review.** For each route that reads or writes an object: is the object scoped to the caller (tenant, owner, role)? Compare sibling routes; the one missing the check is the bug (`hunt-idor`, `hunt-access-control-matrix`).
6. **Framework defaults.** Debug flags, CSRF exemptions, serializers exposing all fields, permissive CORS, unsafe template filters (`|safe`, `raw`, `dangerouslySetInnerHTML`, `v-html`).
7. **Variant analysis.** When one bug is found, write the pattern as a grep, Semgrep rule or CodeQL query and run it over the whole tree.
8. **Adversarial self-review.** For each candidate, try to prove it is *not* exploitable: is the input really attacker-controlled, does a later layer sanitize, is the route reachable without privileges you would not have? Drop what does not survive.
9. **Proof against the local build**, then a minimal, non-destructive confirmation on the authorized target.

## Sink catalogue

| Class | Python | JavaScript/TypeScript | Java/Kotlin | PHP | Go | Ruby | C# |
|---|---|---|---|---|---|---|---|
| SQL | `cursor.execute(f"...")`, `raw()`, `extra()` | ``query(`...${x}`)``, `sequelize.literal` | `Statement.execute`, string `createQuery` | `mysqli_query`, `->query(` | `db.Query(fmt.Sprintf` | `where("#{}")`, `find_by_sql` | `SqlCommand` with concatenation, `FromSqlRaw` |
| Command | `subprocess(..., shell=True)`, `os.system` | `child_process.exec` | `Runtime.exec`, `ProcessBuilder` with shell | `system`, `exec`, backticks | `exec.Command("sh","-c"` | `system`, backticks, `Open3` | `Process.Start` with cmd |
| Template / expression | `render_template_string`, `Template(user)` | `ejs.render(user)`, `new Function` | SpEL/OGNL/EL parse (`hunt-expression-injection`) | `eval`, `create_function`, Twig from string | `template.New().Parse(user)` | `ERB.new(user)` | Razor from string |
| Deserialization | `pickle.loads`, `yaml.load` | `node-serialize`, unsafe `vm` | `ObjectInputStream`, XStream, Jackson default typing | `unserialize` | `gob` of untrusted types | `Marshal.load`, `YAML.load` | `BinaryFormatter`, `TypeNameHandling` |
| File path | `open(join(base, user))`, `send_file` | `path.join` then `fs.*`, `res.sendFile` | `new File(base, user)`, `Paths.get` | `include`, `file_get_contents` | `filepath.Join` then `os.Open` | `send_file`, `File.read` | `Path.Combine` then `File.*` |
| URL fetch (SSRF) | `requests.get(user)` | `fetch(user)`, `axios(user)` | `new URL(user).openConnection` | `curl_exec`, `file_get_contents(url)` | `http.Get(user)` | `Net::HTTP`, `open-uri` | `HttpClient.GetAsync(user)` |
| Redirect | `redirect(user)` | `res.redirect(user)` | `sendRedirect(user)` | `header("Location: ")` | `http.Redirect` | `redirect_to params[...]` | `Redirect(user)` |
| Crypto | `random`, `md5` for secrets, `==` on HMAC | `Math.random`, `===` on tokens | `Random`, `equals` on MACs | `rand`, `==` (type juggling) | `math/rand` | `rand`, `==` on digests | `Random`, `==` on MACs |

Use the table as grep seeds: `rg -n "shell=True|os.system|subprocess" --type py`.

## Report Standard

- The source path from input to sink with file and line references (`path/to/file.py:123`).
- Preconditions: authentication, role, configuration.
- The local reproduction and the minimal live confirmation.
- The fix at the right layer (`remediation-advisor`), and the variant query used to check for siblings.

## Cited Public Examples

- Auditing a Ruby on Rails product to pre-auth RCE, written as a case guide: <https://blog.assetnote.io/2023/02/02/pre-auth-rce-aspera-faspex/>
- Order-of-operations bug to RCE in a hospitality product: <https://blog.assetnote.io/2023/04/30/rce-oracle-opera/>
- Hardcoded keys to RCE in a BI product: <https://blog.assetnote.io/2023/01/24/yellowfin-auth-bypass-to-rce/>
- "Encrypted doesn't mean authenticated" in a file-sharing product: <https://blog.assetnote.io/2023/07/04/citrix-sharefile-rce/>
- Chaining to pre-auth RCE in an analytics product: <https://blog.assetnote.io/2023/07/22/pre-auth-rce-metabase/>
- SSRF and XSS in static site generators: <https://blog.assetnote.io/2022/10/28/exploiting-static-site-generators/>
- A dangerous default value leading to authentication bypass: <https://blog.hacktivesecurity.com/index.php/2021/10/05/cve-2021-43136-formalms-the-evil-default-value-that-leads-to-authentication-bypass/>
- Pre-auth RCE through path traversal and upload in a monitoring product: <https://3sjay.github.io/2023/01/06/pandoraFMS-Pre-Auth-RCE.html>
- RCE in a developer CLI through command injection: <http://blog.takemyhand.xyz/2023/07/remote-code-execution-in-gitlabs-cli.html>
- Finding vulnerabilities in a headless CMS (CVE-2024-34065): <https://blog.quarkslab.com/looking-for-vulnerabilities-in-strapi-cve-2024-34065.html>
- More: `cbh kb search "security code review <framework>" --kind report` (302 write-ups tagged security code review).

## Related Skills

- `hunt-source-leak` — getting source within scope.
- `audit-oss-library` — runtimes, parsers, memory safety, fuzzing.
- `patch-diff-analysis` — the same discipline with a fix to read.
- `hunt-expression-injection`, `hunt-deserialization`, `hunt-sqli`, `hunt-ssrf` — sink classes.
- `remediation-advisor` — fixes per class.
