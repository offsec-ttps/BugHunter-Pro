---
name: hunt-crypto-misuse
description: Hunting skill for application cryptography failures outside JWT — predictable reset/invite/session tokens (time-, id- or md5-derived, non-cryptographic RNG), weak or default framework signing secrets (secret_key_base, APP_KEY, machineKey, SECRET_KEY) leading to forged sessions and deserialization RCE, unauthenticated CBC/ECB encryption (padding oracles, bit flipping, block cut-and-paste), signatures that do not cover what they protect (length extension, partial HMAC, unsigned webhooks), certificate and pinning validation in mobile and desktop clients, timing side channels, hard-coded keys, and cleartext secret storage. Built from 35 cited HackerOne reports out of 694 in the class.
sources: hackerone_public, kb_corpus, owasp_cheatsheets, cwe
report_count: 35
---

## Crown Jewel Targets

- **Tokens that grant access**: password reset, email confirmation, invite, magic login,
  API keys, session identifiers.
- **Framework signing secrets**: a known secret means forged sessions and often RCE via
  signed serialized data.
- **Encrypted client-side state**: encrypted cookies, URL parameters, "secure" download
  links.
- **Webhooks and signed API requests**.
- **Mobile and desktop clients** talking to the backend (certificate validation).

TLS cipher-suite and protocol-version findings on their own are informative
(`hunt-tls-network`).

## Attack Surface Signals

- Tokens that look like hex of 32 (MD5) or 40 (SHA-1) characters, UUIDv1 (`xxxxxxxx-xxxx-1xxx-…`),
  numbers, or base64 of readable data.
- Long base64 cookies or parameters that change completely when one input character
  changes (encryption) or have a fixed-size tail (MAC).
- 16-byte block-aligned lengths; repeated blocks for repeated input (ECB).
- Error messages distinguishing "invalid padding", "bad decrypt", "MAC mismatch".
- Webhook receivers, partner callbacks, request signatures (`X-Signature`, `sig=`).
- Mobile apps, Electron apps, CLIs (`hunt-mobile-webview-deeplink`, `hunt-electron-desktop`).

## Step-by-Step Hunting Methodology

1. **Collect tokens.** Request 20+ reset, invite and confirmation tokens for accounts you
   own, quickly and spaced out; record times.
2. **Analyze.** Decode (hex, base64, base32, UUID version); look for timestamps, counters,
   user ids; compare consecutive tokens; test entropy (Burp Sequencer).
3. **Try derivations.** `md5(email)`, `md5(email+time)`, `sha1(id+time)`, `uniqid()`,
   `Math.random()` seeds — reproduce one of your own tokens before claiming predictability.
4. **Signed cookies.** Identify the framework; test its known default and sample secrets;
   crack weak HMACs offline (`flask-unsign`, `hashcat` modes for HS256/Rails/Django where
   applicable). A known secret → forge a session for your own second account; for
   serialized formats, prove RCE with a DNS gadget only (`hunt-deserialization`).
5. **Encrypted values.** Flip bytes at different offsets; compare errors (padding oracle);
   swap and reorder blocks (cut-and-paste); repeat input blocks to detect ECB.
6. **Signatures.** Change unsigned fields; append data (length extension on
   `hash(secret||data)`); replay a signed request to another endpoint; send unsigned
   webhooks.
7. **Clients.** Proxy with an untrusted CA and with a valid certificate for the wrong host;
   any accepted connection is a finding when it carries tokens.
8. **Timing.** Only with many samples and statistics; usually lower value.
9. **Storage.** Look for secrets and passwords in logs, exports, buckets, database
   backups you are allowed to see (`hunt-info-disclosure`).

## Payload & Detection Patterns

### Token analysis
```python
import base64, binascii, uuid
t = "…"
for dec in (bytes.fromhex, base64.b64decode, base64.urlsafe_b64decode):
    try: print(dec.__name__, dec(t + "=" * (-len(t) % 4)))
    except Exception: pass
try: u = uuid.UUID(t); print("uuid version", u.version, "time", u.time)
except Exception: pass
```

### Byte flipping
```python
import base64
c = bytearray(base64.b64decode(cookie))
for i in range(len(c)):
    m = c[:]; m[i] ^= 0x01
    # send base64.b64encode(m) and record status / error text
```

### Weak secret check (own token only)
```bash
flask-unsign --unsign --cookie "$COOKIE" --wordlist secrets.txt
hashcat -m 16500 jwt.txt wordlist.txt      # HS256 JWT
```

## Common Root Causes

- Non-cryptographic generators (`rand()`, `Math.random()`, `random.random()`,
  `uniqid()`, time) for security tokens.
- Secrets left at framework or sample defaults, committed to repos, or shared across
  environments.
- Encryption without authentication (CBC/ECB without a MAC) and decryption errors exposed.
- Signatures over a subset of the request; `hash(secret||data)` instead of HMAC.
- Trust-all certificate managers left from development; pinning not enforced.
- `==` comparison of secrets.

## Bypass Techniques

- Token "random" but short → brute force within lifetime and rate limits
  (`hunt-brute-force`).
- Token tied to time → request reset for victim and attacker at the same second.
- MAC present → check whether it covers all fields and whether old formats without a MAC
  are still accepted (downgrade).
- Pinning present → older app versions, other platform builds, debug builds.

## Gate 0 Validation

1. Reproduced on your own accounts: predicted one of your own tokens, forged your own
   second account's session, decrypted or modified your own encrypted value.
2. No real user's token predicted or used.
3. Explain the primitive, the mistake, and the security decision that breaks.
4. For RCE via secrets, a DNS or sleep proof only.

## Real Impact Examples

### Scenario A: insecure reset tokens
A password recovery module derived tokens from predictable values; an attacker could
compute a valid token for another user (<https://hackerone.com/reports/576504>).

### Scenario B: weak session signing to full compromise
A dashboard signed sessions with a weak secret; cracking it allowed forging an admin
session and compromising the host (<https://hackerone.com/reports/1380121>).

## Related Skills & Chains

- `hunt-jwt-crypto` — JWT-specific attacks.
- `hunt-deserialization` — forged signed objects to RCE.
- `hunt-forgot-password`, `hunt-ato` — what predictable tokens unlock.
- `hunt-tls-network` — transport configuration.
- `hunt-info-disclosure` — where leaked secrets come from.
- `remediation-advisor` — CSPRNG, AEAD, HMAC with constant-time compare, rotation.
