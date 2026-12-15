# hunt-django — Pattern Library

> Patterns and verifiable public examples behind `hunt-django`, distilled from HackerOne reports naming Django, Django REST Framework (DRF), Celery or debug mode, Django's own security advisories filed through the Internet Bug Bounty, and Pentester Land write-ups on Django targets. Targets are genericized. More with `cbh kb search "django" --kind report` and `cbh kb search "django" --kind cve`.

Django is secure by default in the places it controls — CSRF, ORM parameterization, template escaping — so Django findings cluster where a deployment **switches a default off or leaks the key that the defaults rely on**: `DEBUG = True`, a leaked `SECRET_KEY`, an exposed admin or Celery Flower, DRF views with permissive defaults, and ORM lookups built from user-controlled keys. The framework's own CVEs are mostly denial of service and rare SQL injection in specific lookups.

## Cited Public Examples

### Debug mode and leaked settings
- **Source:** debug pages leaking system, database and configuration details (<https://hackerone.com/reports/2201370>, <https://hackerone.com/reports/1561377>, <https://hackerone.com/reports/963542>, <https://hackerone.com/reports/963164>, <https://hackerone.com/reports/2965143>, <https://hackerone.com/reports/1434276>); a debug page leaking the admin email and system information (<https://hackerone.com/reports/1033423>); a debug toolbar panel exposed on a non-production host (<https://hackerone.com/reports/2078707>); a long email at registration triggering a debug page (<https://hackerone.com/reports/963584>); a debug page leaking cloud keys, SMTP and database credentials and the `SECRET_KEY` (<https://hackerone.com/reports/1083543>); a `SECRET_KEY` leaked from a mobile app's backend (<https://hackerone.com/reports/949686>, $150); a project repository leaked publicly (<https://hackerone.com/reports/1016860>).
- **Pattern shape:** `DEBUG = True` renders settings (filtered, but not every key name is filtered), the URL list, and local variables in tracebacks. The `SECRET_KEY` signs sessions, password-reset tokens, messages and `signing` values.
- **Key trick:** Trigger an error on purpose — a 404 on an unknown path lists the URL patterns; an over-long or wrongly typed value on a form often produces a 500 traceback.

### Admin, Flower and operational consoles
- **Source:** Django admin access through brute-forced credentials ($1,000, <https://hackerone.com/reports/128114>); an unrestricted Celery Flower instance (<https://hackerone.com/reports/2264960>).
- **Pattern shape:** `/admin/` exposed on the internet without SSO, rate limiting or IP restriction; Flower shows task arguments (often tokens and personal data) and can revoke or rerun tasks.

### ORM and framework SQL injection
- **Source:** SQL injection through an unvalidated `_connector` argument to `Q` objects (<https://hackerone.com/reports/3335709>); CVE-2024-53908, SQL injection in `HasKey(lhs, rhs)` on Oracle (<https://hackerone.com/reports/2882887>).
- **Pattern shape:** Applications that build `filter(**request.GET.dict())`, `Q(**params)` or `order_by(user_value)` hand the query structure to the client; lookups like `password__startswith` leak data one character at a time (ORM leak).

### Framework denial of service
- **Source:** the multipart parser ($2,400, <https://hackerone.com/reports/1904097>); `urlize()` (CVE-2024-41990, $2,162, <https://hackerone.com/reports/2795558>; CVE-2024-45230, <https://hackerone.com/reports/2881639>); `Truncator.words()` ReDoS (CVE-2024-27351, <https://hackerone.com/reports/2402193>); quadratic header concatenation in ASGI requests (<https://hackerone.com/reports/3426417>).
- **Pattern shape:** Version-specific; check the deployed version against the advisories (`cve-exposure-triage`) and report as a known CVE, not as original research.

### Authentication edges
- **Source:** CSRF protection bypassed through a third-party analytics cookie (<https://hackerone.com/reports/26647>); user enumeration via a timing difference in a `mod_wsgi` authentication backend (<https://hackerone.com/reports/3424977>); a sample application template missing HMAC validation on an uninstall webhook (<https://hackerone.com/reports/3697491>).
- **Pattern shape:** The framework's protections depend on assumptions (cookies only set by the site, constant-time checks) that integrations break.

### Write-ups and research (cited by URL)
- From a 500 error to a Django admin takeover: <https://blog.shashank.co/2020/11/from-500-error-to-django-admin-takeover.html>
- Debug mode to a personal-data leak through broken access control: <https://medium.com/@ar_hawk/from-django-debug-mode-to-pii-data-leak-of-more-than-500-employees-due-broken-access-control-and-a3eb602a4207>
- Debug mode to RCE on an acquisition: <https://medium.com/@syedabuthahir/django-debug-mode-to-rce-in-microsoft-acquisition-189d27d08971>
- Admin dashboard reached through an endpoint leaked in a public repository: <https://notifybugme.medium.com/unauthorized-access-to-django-admin-dashboard-by-endpoint-leaked-on-github-5336969ddbbc>
- Django privilege escalation, zero to superuser: <https://seanmelia.files.wordpress.com/2017/06/django-privilege-escalation-e28093-zero-to-superuser.pdf>
- ORM leaks through filter lookups ("plORMbing"): <https://www.elttam.com/blog/plormbing-your-django-orm/>
- Information disclosure through a side channel in Django: <https://www.sonarsource.com/blog/disclosing-information-with-a-side-channel-in-django/>
- Reflected XSS in a DRF API: <https://web.archive.org/web/20200929012934/https://www.mohamedharon.com/2018/08/mapboxxss.html>
