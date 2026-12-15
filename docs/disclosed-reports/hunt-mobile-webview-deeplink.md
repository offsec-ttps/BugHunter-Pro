# hunt-mobile-webview-deeplink — Pattern Library

> Patterns and verifiable public examples behind `hunt-mobile-webview-deeplink`, distilled from 218 HackerOne reports about Android and iOS deep links, WebViews, exported components and local storage in the knowledge base. Targets are genericized. More with `cbh kb search "android <component>" --kind report`.

Mobile app bugs that pay are rarely about the binary; they are about **trust boundaries the app opens to other apps and to web content**: deep links that load arbitrary URLs into an authenticated WebView, JavaScript bridges exposed to that content, exported components that hand out files or tokens, and storage readable by others.

## Cited Public Examples

### Deep link → token sent to attacker
- **Source:** stealing a bearer token from a deep link (<https://hackerone.com/reports/1372667>, $6,337); an insecure deep link leading to order disclosure (<https://hackerone.com/reports/532225>); improper deep link validation (<https://hackerone.com/reports/1087744>).
- **Pattern shape:** A deep link parameter (`url=`, `redirect=`, `next=`) is loaded in a WebView or an HTTP client that attaches the user's `Authorization` header or cookies to any host.
- **Key trick:** For each deep-link handler, pass your own HTTPS URL and watch your server for `Authorization`, cookies or tokens in the query.

### Deep link → arbitrary URL in a privileged WebView (XSS, bridge takeover)
- **Source:** JavaScript injection and JS bridge takeover in a WebView (<https://hackerone.com/reports/1343300>); universal XSS in a WebView stealing cookies (<https://hackerone.com/reports/532836>); universal XSS from an SDK leading to account takeover (<https://hackerone.com/reports/1455987>); opening arbitrary URLs and XSS in an authentication activity (<https://hackerone.com/reports/283058>); XSS via a content activity (<https://hackerone.com/reports/189793>); JavaScript injection and open redirect in an Android app (<https://hackerone.com/reports/2555949>); a WebView vulnerability in a file-sync client (<https://hackerone.com/reports/87835>); blind stored XSS in an iOS WebView (<https://hackerone.com/reports/575562>).
- **Pattern shape:** The WebView trusts whatever it loads: `setJavaScriptEnabled(true)`, `addJavascriptInterface`, `setAllowFileAccess`, `setAllowUniversalAccessFromFileURLs`, plus an origin check that can be bypassed.
- **Key trick:** Enumerate bridge methods (`@JavascriptInterface`, `WKScriptMessageHandler`) and call them from your page; a bridge that returns tokens or performs actions is the finding.

### Session cookies or headers sent to any WebView destination
- **Source:** session cookie leakage via a static header field in a WebView fragment (<https://hackerone.com/reports/3475626>).
- **Pattern shape:** Custom headers (`Authorization`, session) added to every `loadUrl` regardless of host.

### File theft through exported components and file providers
- **Source:** stealing any protected files on Android (<https://hackerone.com/reports/377107>); theft of arbitrary files leading to token leakage (<https://hackerone.com/reports/288955>); theft of protected files (<https://hackerone.com/reports/1454002>); arbitrary file access within an app (<https://hackerone.com/reports/1408692>); leaking arbitrary files from the app's private directory (<https://hackerone.com/reports/1142918>); theft of a user session (<https://hackerone.com/reports/328486>); private files uploaded via a malicious uploader intent (<https://hackerone.com/reports/375083>).
- **Pattern shape:** An exported activity accepts a `file://` or `content://` URI and copies or uploads it; a `FileProvider` with `<root-path>` exposes the private directory; an "upload" or "share" intent reads paths chosen by the caller.
- **Key trick:** Send intents with `file:///data/data/<pkg>/shared_prefs/<file>.xml` and with a content URI from your own provider that redirects to the private file; check whether the app uploads or displays it.

### Data exposed to every installed app
- **Source:** user location exposed to any installed app (<https://hackerone.com/reports/185862>); insecure data storage (<https://hackerone.com/reports/44727>); overly permissive API keys in an app (<https://hackerone.com/reports/753868>).
- **Pattern shape:** Broadcasts without permissions, world-readable files, logs, clipboard and backups.

### Local authentication bypass
- **Source:** bypass of biometric protection (<https://hackerone.com/reports/637194>).
- **Pattern shape:** Biometric prompt is a UI gate, not tied to a `CryptoObject`; starting an internal activity directly skips it.

### Client trust of the server
- **Source:** an iOS app failing to validate server certificates and sending an OAuth token (<https://hackerone.com/reports/168538>, $2,100). See `hunt-crypto-misuse`.

### App-specific authentication paths
- **Source:** authorization bypass through a login-by-phone option in an app (<https://hackerone.com/reports/205000>); overwriting the account associated with an email through the app (<https://hackerone.com/reports/187714>).
- **Pattern shape:** Mobile APIs implement their own login and account-linking endpoints with weaker checks than the web.
