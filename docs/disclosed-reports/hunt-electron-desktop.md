# hunt-electron-desktop — Pattern Library

> Patterns and verifiable public examples behind `hunt-electron-desktop`, distilled from HackerOne reports about Electron and other desktop clients in the knowledge base. Targets are genericized. More with `cbh kb search "desktop client rce" --kind report`.

Desktop clients built on web technology turn web bugs into code execution: an XSS in a chat message is a renderer compromise, and a renderer with Node.js access, an unsafe preload bridge or an unchecked `shell.openExternal` is a shell on the user's machine. The other half of the class is the operating-system surface: custom URL schemes, file handlers and update mechanisms.

## Cited Public Examples

### XSS in content → RCE through renderer privileges
- **Source:** RCE in a chat desktop app with a write-up of the chain (<https://hackerone.com/reports/783877>); XSS leading to RCE in a desktop chat client (<https://hackerone.com/reports/899964>); a desktop RCE bypassing an earlier fix (<https://hackerone.com/reports/843171>); client RCE via external JavaScript inclusion in a notes app (<https://hackerone.com/reports/291539>); RCE via the print function (<https://hackerone.com/reports/358049>).
- **Pattern shape:** Untrusted content (messages, notes, previews, server-provided HTML) reaches a renderer with `nodeIntegration`, disabled `contextIsolation`, or a preload exposing powerful APIs.
- **Key trick:** Find any HTML injection in content the client renders; then check what `window` exposes (`require`, `process`, preload globals) and whether `window.open`/navigation can reach a more privileged window.

### `shell.openExternal` and protocol handlers
- **Source:** insecure use of `shell.openExternal()` leading to RCE (<https://hackerone.com/reports/924151>); RCE through a desktop client's malicious URI schemes (<https://hackerone.com/reports/1078002>); possible RCE through a custom Windows protocol (<https://hackerone.com/reports/1001255>); CSRF when clicking a malicious link in a desktop client (<https://hackerone.com/reports/1741430>); unsafe handling of protocol handlers in a browser (<https://hackerone.com/reports/369185>, <https://hackerone.com/reports/416040>).
- **Pattern shape:** Links in content are passed to the OS without an allowlist of schemes; `file:`, `smb:`, `ms-*:` and custom schemes launch programs or load remote binaries.
- **Key trick:** Put links with `file:///`, `smb://attacker/share/x.exe`, and registered schemes in content and click them in the client; check which open without confirmation.

### Context isolation and frame boundaries
- **Source:** disabling context isolation and `nodeIntegrationInSubFrames` from an unauthorised frame (<https://hackerone.com/reports/1647287>).
- **Pattern shape:** Subframes or new windows inherit or can change security preferences.

### HTML injection and XSS in desktop clients (precursors)
- **Source:** XSS in desktop notifications (<https://hackerone.com/reports/1668028>); HTML injection in a desktop client (<https://hackerone.com/reports/206877>); XSS via an invalid server address on the login form (<https://hackerone.com/reports/685552>).
- **Pattern shape:** Server-controlled strings (names, server address, notification text) rendered as HTML. Each is a candidate first link of the RCE chain above.

### File system and installer surfaces
- **Source:** directory traversal when downloading files in a Linux client (<https://hackerone.com/reports/590319>); arbitrary code execution via an OpenSSL configuration path (<https://hackerone.com/reports/622170>); DLL preloading from a build misconfiguration (<https://hackerone.com/reports/896338>); global hijacking of installation processes (<https://hackerone.com/reports/165969>).
- **Pattern shape:** Downloads saved with server-chosen names, libraries and configs loaded from writable or current directories, installers running from user-writable locations.
