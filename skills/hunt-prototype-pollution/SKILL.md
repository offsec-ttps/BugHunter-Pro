---
name: hunt-prototype-pollution
description: Hunting skill for JavaScript prototype pollution, client-side and server-side — sources (query-string and hash parsers, deep merge/set/clone, JSON bodies merged into options, configuration directives of rendering libraries), detection without side effects (console checks, reflected status or JSON spacing changes), and gadgets that turn pollution into impact (DOM XSS via sanitizer and template options, renderer configuration, Node.js template-engine and child_process option gadgets, query-builder changes, denial of service). Built from 9 cited HackerOne reports (55 in the class, mostly library sources) plus public gadget research.
sources: hackerone_public, kb_corpus, portswigger_research
report_count: 9
---

## Crown Jewel Targets

- **Client-side**: single-page apps that parse `location.search`/`location.hash` into
  nested objects, and rendering libraries that merge user-supplied configuration
  (diagrams, charts, i18n). The paid disclosed cases are stored XSS via a diagram renderer
  ($3,000, twice — the first fix was bypassed).
- **Server-side Node.js**: APIs that deep-merge JSON bodies into settings, defaults or
  query options; template engines and `child_process` downstream.

Pollution alone is a source. **Report it with a gadget**, or for libraries, as a library
vulnerability (`audit-oss-library`).

## Attack Surface Signals

- URLs like `?a[b]=c`, `#config=...`, JSON-in-URL state.
- Client libraries: older jQuery (`$.extend(true, …)`), lodash `merge/set/defaultsDeep`,
  query-string parsers, i18n, chart and diagram libraries.
- Node APIs accepting nested JSON settings: profile preferences, filters, "options".
- Error messages mentioning `Object.prototype` or unexpected properties.

## Step-by-Step Hunting Methodology

### Client-side
1. Load the page with `?__proto__[cbhpp]=1`, `?__proto__.cbhpp=1`,
   `?constructor[prototype][cbhpp]=1`, and the same after `#`.
2. In the console: `({}).cbhpp` — `1` means a source.
3. Find a gadget: search the loaded scripts for property reads that fall back to defaults
   (`options.x || …`, `config.innerHTML`, sanitizer `ALLOWED_ATTR`, template `escape`);
   try known gadgets for each library present.
4. Prove with an alert on the target origin.

### Server-side
1. In JSON bodies, add `"__proto__":{"cbhpp":"1"}` and
   `"constructor":{"prototype":{"cbhpp":"1"}}` at each nesting level.
2. Detect safely, without breaking the app for others — prefer reversible, self-scoped
   signals:
   - `"__proto__":{"status":510}` and watch for odd status codes on *your* later errors;
   - `"__proto__":{"json spaces":10}` (Express) changes JSON indentation;
   - a reflected property appearing in a later response of your own object.
3. Gadgets (only on your own instance or with explicit permission, because server-side
   pollution affects every request until restart): template engine options
   (`outputFunctionName`, `escapeFunction`, `client`), `child_process` spawn options
   (`shell`, `NODE_OPTIONS`, `env`), query-builder options.
4. Report with the minimal proof; ask for a restart if you polluted a shared process.

## Payload & Detection Patterns

```
?__proto__[cbhpp]=1
?__proto__.cbhpp=1
?constructor[prototype][cbhpp]=1
#__proto__[cbhpp]=1
{"__proto__":{"cbhpp":"1"}}
{"constructor":{"prototype":{"cbhpp":"1"}}}
{"a":{"__proto__":{"cbhpp":"1"}}}
```

Client verification:
```js
({}).cbhpp            // "1" → polluted
Object.prototype.hasOwnProperty('cbhpp')
```

## Common Root Causes

- Recursive merge or path-set functions that do not skip `__proto__`, `constructor` and
  `prototype` keys.
- Plain objects used as maps for untrusted keys instead of `Map` or
  `Object.create(null)`.
- Libraries reading optional configuration from objects without `hasOwnProperty`.

## Bypass Techniques

- `__proto__` blocked → `constructor.prototype`.
- Key filter on the top level → nested objects, arrays (`a[0][__proto__]`).
- JSON parser drops `__proto__` → query-string or form parsers that build objects.
- Fixed in one entry point → other merge paths in the same library (the diagram renderer
  fix was bypassed).

## Gate 0 Validation

1. Source proven (`({}).x` on the client, or a safe server-side signal).
2. Gadget proven with impact on the target origin, or a library advisory-quality report.
3. Server-side: state the restart need and that no other user's data was affected.

## Real Impact Examples

### Scenario A: diagram directives to stored XSS
A diagram renderer merged directives from user content into its configuration; a polluted
property reached HTML output, giving stored XSS wherever diagrams render
(<https://hackerone.com/reports/1106238>). A second report bypassed the first fix
(<https://hackerone.com/reports/1280002>) — test fixes with `fix-retest`.

## Related Skills & Chains

- `hunt-dom`, `hunt-xss` — client-side gadgets end in DOM XSS.
- `hunt-nodejs` — server-side Node.js surfaces and gadgets.
- `hunt-rce` — server-side gadget chains.
- `audit-oss-library` — reporting pollution in libraries.
- `fix-retest` — sibling paths after a fix.
