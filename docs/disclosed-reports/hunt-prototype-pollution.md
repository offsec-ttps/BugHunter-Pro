# hunt-prototype-pollution — Pattern Library

> Patterns and verifiable public examples behind `hunt-prototype-pollution`, distilled from 55 HackerOne reports in the knowledge base, most of them against libraries. Targets are genericized. More with `cbh kb search "prototype pollution <library>" --kind report`.

Prototype pollution is a JavaScript **source**: setting `__proto__.x` (or `constructor.prototype.x`) adds `x` to every object. It becomes a vulnerability only with a **gadget** — code that later reads an unset property and does something dangerous with it. The disclosed record is mostly library reports (the source); the paid ones show the gadget.

## Cited Public Examples

### Client-side pollution to XSS through a rendering library
- **Source:** stored XSS through prototype pollution in a diagram renderer (<https://hackerone.com/reports/1106238>, $3,000), and again after the first fix (<https://hackerone.com/reports/1280002>, $3,000); prototype pollution to XSS through a URL fragment (<https://hackerone.com/reports/998398>).
- **Pattern shape:** A library merges user-controlled configuration (diagram directives, chart options, translation resources) into objects; a later read of a polluted property (`innerHTML`, a template, a sanitizer allowlist) produces XSS.
- **Key trick:** For client-side, test `?__proto__[x]=y` and `#__proto__[x]=y` and check `({}).x` in the console; then search the page's libraries for known gadgets.

### Library sources: deep merge, set and clone
- **Source:** pollution in i18n (<https://hackerone.com/reports/968355>), charting (<https://hackerone.com/reports/776371>), object merge (<https://hackerone.com/reports/310706>), deep assign (<https://hackerone.com/reports/310707>) libraries; via `console.table` properties in a runtime (<https://hackerone.com/reports/1431042>).
- **Pattern shape:** `merge(target, JSON.parse(input))`, `set(obj, userPath, value)`, `defaultsDeep`, query-string parsers that build nested objects.
- **Key trick:** For server-side, send `{"__proto__":{"polluted":"yes"}}` and `{"constructor":{"prototype":{"polluted":"yes"}}}` in JSON bodies, then look for a reflection of the new property in a later unrelated response.

### Pollution to injection and denial of service
- **Source:** SQL injection or denial of service through prototype pollution (<https://hackerone.com/reports/869574>).
- **Pattern shape:** Polluted properties change query builders, options objects (`shell: true`, `NODE_OPTIONS`, template `outputFunctionName`) or crash every request. Known server-side gadgets include template engines' compile options and `child_process` spawn options.
