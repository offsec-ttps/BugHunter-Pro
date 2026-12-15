# hunt-browser-extension — Pattern Library

> Patterns and verifiable public examples behind `hunt-browser-extension`. The disclosed record is thin (a few dozen reports mention extensions), so the skill also rests on the extension platform's documented security model. Targets are genericized. More with `cbh kb search "extension <feature>" --kind report`.

A browser extension is a privileged web application: its content scripts run on every page it matches, its background context holds cross-origin network access and the user's cookies for those origins, and its message handlers are an API exposed to web pages. Extension bugs therefore turn a malicious website into a universal attacker.

## Cited Public Examples

### Message handlers callable from any web page
- **Source:** a writing-assistant extension's `open-url` command callable by pages (<https://hackerone.com/reports/389076>) and its `tracking` command making blind requests with the user's cookies (<https://hackerone.com/reports/389108>); an antivirus vendor's extension features abusable from web pages (<https://hackerone.com/reports/470519>) and unauthorized command execution in its web-protection component (<https://hackerone.com/reports/470553>).
- **Pattern shape:** `window.postMessage` listeners in content scripts, or `externally_connectable` handlers, accept commands without checking `event.origin`/`sender.url`, and forward them to the background context.
- **Key trick:** Read every `addEventListener('message', …)` and `onMessageExternal` handler; call each command from a page you host.

### Universal XSS through extension-injected content
- **Source:** universal XSS in an identity extension (<https://hackerone.com/reports/232432>); unsanitized HTML in a code-hosting extension leading to XSS on the host site (<https://hackerone.com/reports/220494>); HTML injection that could lead to XSS through a triage extension (<https://hackerone.com/reports/1874260>).
- **Pattern shape:** The content script inserts attacker-controlled data (page content, API responses) into the DOM with `innerHTML`; the injection runs in the page's origin on every site the extension matches.

### Parsing differences between extension and site
- **Source:** a query-parameter parsing difference that opened a chat with the wrong user (<https://hackerone.com/reports/307670>).
- **Pattern shape:** The extension extracts identifiers from the page or URL differently from the site, so an attacker controls what the extension acts on.

### Extension pages and internal origins reachable from the web
- **Source:** navigation to `chrome-extension://` internal pages from the web (<https://hackerone.com/reports/378805>); a torrent extension's cross-origin download and URL spoofing (<https://hackerone.com/reports/378864>).
- **Pattern shape:** `web_accessible_resources` and extension pages that act on URL parameters can be framed or navigated to by any site.

### Credential autofill and privacy
- **Source:** stored credentials autofilled within sandboxed iframes (<https://hackerone.com/reports/650085>); fingerprinting a password manager's users (<https://hackerone.com/reports/337189>); DNS leaks with VPN extensions (<https://hackerone.com/reports/1203842>).
- **Pattern shape:** Autofill decisions based on the top-level origin while the form sits in a frame; detectable `web_accessible_resources` enabling fingerprinting.

### Resource abuse
- **Source:** a security-file extension's self-DoS on large inputs (<https://hackerone.com/reports/290955>, <https://hackerone.com/reports/299460>); mail-bombing through an extension's invite feature (<https://hackerone.com/reports/233376>).
- **Pattern shape:** The extension processes page-controlled input without limits or exposes backend actions without rate limits.
