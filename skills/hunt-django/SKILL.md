---
name: hunt-django
description: Hunt Django and Django REST Framework specific vulnerabilities — DEBUG=True tracebacks and URL lists, leaked SECRET_KEY (forged sessions, password-reset tokens and signed values; pickle sessions on old versions), exposed /admin/, Celery Flower and debug toolbar, DRF views with AllowAny defaults, serializers with fields="__all__" (mass assignment), browsable API exposure, ORM leaks and injection through user-controlled filter keys, Q(**params), _connector and order_by, framework DoS and SQLi CVEs by version, and CSRF or webhook assumptions broken by integrations. Built from 24 cited HackerOne reports in the class plus Django write-ups. Use when headers, cookies (csrftoken, sessionid), admin pages or error pages show Django.
sources: hackerone_public, kb_corpus, pentesterland, cve_database
report_count: 24
---

## Crown Jewel Targets

- **`SECRET_KEY`** — signs sessions, password-reset tokens and `django.core.signing` values. Leaked key → forged sessions for any user; with a pickle session serializer (old configurations) → RCE.
- **`/admin/`** — full data access with one weak or reused staff password.
- **DRF APIs** — object and field level authorization written per view; defaults are permissive.
- **Celery Flower** — task arguments (tokens, personal data) and task control.

## Attack Surface Signals

- Cookies `csrftoken`, `sessionid`, `django_language`; form field `csrfmiddlewaretoken`.
- `/admin/login/?next=/admin/` page title "Django administration".
- DRF browsable API (HTML page with "Django REST framework" and an `OPTIONS` button); `?format=api`, `?format=json`.
- Yellow debug pages, "Page not found (404)" listing URL patterns.
- `/__debug__/` (debug toolbar), `/flower/`, `/silk/`, `/static/admin/`.

## Step-by-Step Hunting Methodology

1. **Fingerprint.** Cookies, admin login page, static paths, DRF browsable API.
2. **Debug mode.** Request an unknown path: a 404 listing URL patterns means `DEBUG = True`. Then trigger a 500 (wrong type, overlong value, malformed JSON) to get a traceback with settings and local variables. Collect secrets; stop there.
3. **Consoles.** Check `/admin/`, `/__debug__/`, `/flower/`, `/silk/` and alternate admin paths from the URL list. Admin: test only default and program-provided credentials and rate limiting; do not spray (`hunt-brute-force`).
4. **DRF authorization.** For each viewset: list, retrieve, update, delete with a second account's ids (`hunt-idor`); `OPTIONS` to see writable fields; send fields not in the UI (`is_staff`, `is_superuser`, `owner`, `organization`) on create and update (mass assignment via `fields="__all__"`).
5. **ORM filters.** Where list endpoints accept filter parameters, try relational lookups on sensitive fields: `?user__password__startswith=pbkdf2`, `?owner__email__startswith=a`. A changing result count is an ORM leak. Try `order_by` with related fields.
6. **Version CVEs.** Map the version (debug page, admin static file hashes, behaviour) and check advisories: `cbh kb search "django" --kind cve`. Report version CVEs with proof of the vulnerable code path, not just the version.
7. **Leaked `SECRET_KEY`.** Prove impact without touching other users: sign a session or value for **your own** test account with the leaked key and show the server accepts it.

## Payload & Detection Patterns

### Fingerprint and debug
```bash
curl -s -o /dev/null -w '%{http_code}\n' https://target.example/admin/login/
curl -s https://target.example/this-does-not-exist-$RANDOM | grep -i 'urlpatterns\|Using the URLconf'
curl -s -X POST https://target.example/api/items/ -H 'Content-Type: application/json' -d '{"id":"x"*}'
```

### DRF probes
```bash
curl -s -X OPTIONS https://target.example/api/users/me/ -H "Authorization: Token $T" | python3 -m json.tool
curl -s -X PATCH https://target.example/api/users/me/ -H "Authorization: Token $T" \
  -H 'Content-Type: application/json' -d '{"is_staff": true}'
```

### ORM leak (count-based)
```
GET /api/articles/?author__password__startswith=pbkdf2_sha256$   → 12 results
GET /api/articles/?author__password__startswith=argon2           → 0 results
```

### Signed value with a leaked key (own account only)
```python
from django.core import signing
# settings.configure(SECRET_KEY=LEAKED) in an isolated venv with the target's Django version
print(signing.dumps({"user_id": MY_TEST_USER_ID}, salt="<salt used by the feature>"))
```

## Common Root Causes

- `DEBUG = True` or a debug toolbar in production; error reporting to the page instead of logs.
- `SECRET_KEY` committed to a repository, baked into images or shown in a debug page.
- DRF `DEFAULT_PERMISSION_CLASSES` left at `AllowAny`; `get_queryset()` not scoped to the user.
- `ModelSerializer` with `fields = "__all__"` or missing `read_only_fields`.
- `filter(**request.GET.dict())`, `Q(**params)`, `order_by(request.GET["sort"])`, or filter backends exposing all model fields.

## Bypass Techniques

- Settings filtering on debug pages hides `SECRET`/`KEY`/`TOKEN`/`PASS` names → secrets stored under other names, or in local variables in the traceback.
- Admin on a custom path → the debug 404 URL list reveals it.
- Field filters block `password` → traverse a relation (`author__password`) or a reverse relation.
- DRF throttling per user → per-endpoint scope missing on the sensitive view.

## Gate 0 Validation

1. Debug-mode reports: name the exposed secret classes, redact values, and show one that matters (key, database, cloud credential).
2. `SECRET_KEY` reports: forge only for your own account.
3. ORM leak: show the count difference for a field the user must not read, with a test account's data.
4. CVE reports: version evidence plus the vulnerable feature in use.

## Real Impact Examples

### Scenario A: debug page leaks the keys to everything
A debug page exposed cloud keys, SMTP and database credentials and the `SECRET_KEY` (<https://hackerone.com/reports/1083543>).

### Scenario B: ORM structure in the client's hands
The ORM formatted the `_connector` of a `Q` object into SQL; any application building `Q(**user_input)` let the client inject into the `WHERE` clause despite parameterization (<https://hackerone.com/reports/3335709>).

## Related Skills & Chains

- `hunt-info-disclosure` — debug pages, leaked settings and repositories.
- `hunt-idor`, `hunt-access-control-matrix` — DRF viewset authorization.
- `hunt-api-misconfig` — mass assignment through serializers.
- `hunt-sqli` — ORM injection and leaks.
- `hunt-ssti` — Django and Jinja2 templates built from user input.
- `cve-exposure-triage` — version advisories.
