# hunt-crypto-misuse — Pattern Library

> Patterns and verifiable public examples behind `hunt-crypto-misuse`, distilled from 694 HackerOne reports labelled cryptographic issues, inadequate encryption strength, improper certificate validation, hard-coded keys and cleartext storage in the knowledge base. Targets are genericized. More with `cbh kb search "<primitive> <application>" --kind report`.

Application cryptography fails in a few repeatable ways: secrets that can be guessed or forged, ciphertext that can be modified, keys that are known, certificates that are not checked. `hunt-jwt-crypto` covers JSON Web Tokens; this library covers everything else an application signs, encrypts or generates. Weak TLS cipher findings on their own are informative (`hunt-tls-network`); the paid reports break a **specific security decision**.

## Cited Public Examples

### Predictable or forgeable tokens
- **Source:** authentication bypass by abusing insecure crypto tokens in password recovery (<https://hackerone.com/reports/576504>); full compromise via weak session signing (<https://hackerone.com/reports/1380121>); a weak session secret key (<https://hackerone.com/reports/1387366>); bulk enumeration of identifiers through invite codes (<https://hackerone.com/reports/145150>); a TOTP key shorter than the recommended minimum (<https://hackerone.com/reports/435648>); a leaked token with a reusable email confirmation link (<https://hackerone.com/reports/1817214>).
- **Pattern shape:** Reset, invite, confirmation and session tokens derived from time, user id, `md5(email + timestamp)` or a non-cryptographic generator; or session signing with a default or guessable secret.
- **Key trick:** Request many tokens in quick succession and diff them; look for timestamps, counters and short alphabets. For signed cookies, try known default secrets for the framework and crack weak HMAC secrets offline.

### Framework secrets leading to code execution
- **Source:** RCE through a message verifier/encryptor with a known secret (<https://hackerone.com/reports/473888>); RCE on a search application through its secret key (<https://hackerone.com/reports/134321>).
- **Pattern shape:** Frameworks sign serialized objects (`secret_key_base`, `APP_KEY`, `machineKey`, Django `SECRET_KEY`); a leaked or default secret lets the attacker forge a serialized payload (`hunt-deserialization`).
- **Key trick:** Any leaked framework secret (`hunt-info-disclosure`) is a candidate RCE — prove with a sleep or DNS gadget, not a shell.

### Unauthenticated encryption: padding oracles and bit flipping
- **Source:** padding-oracle and chosen-ciphertext attacks (<https://hackerone.com/reports/216746>); CBC cut-and-paste leading to open redirect and XSS (<https://hackerone.com/reports/126203>); exploiting an unauthenticated encryption mode (<https://hackerone.com/reports/108082>); a downgradable encryption scheme broken by known plaintext (<https://hackerone.com/reports/742588>); a padding oracle in an access manager (<https://hackerone.com/reports/728110>); IV reuse in GCM mode (<https://hackerone.com/reports/170548>).
- **Pattern shape:** Encrypted cookies, URLs or parameters using CBC or ECB without a MAC: the application decrypts whatever it receives, and its error behaviour or the decrypted value can be steered.
- **Key trick:** Flip one byte of the ciphertext and watch the response: different errors for padding vs content is an oracle; repeated 16-byte blocks indicate ECB.

### Signatures that do not cover what they protect
- **Source:** HMAC verification omitting the endpoint and payload, allowing request forgery (<https://hackerone.com/reports/3670955>); missing HMAC validation on a webhook (<https://hackerone.com/reports/3697491>); a length-extension attack leading to injection (<https://hackerone.com/reports/251572>); package signature forgery (<https://hackerone.com/reports/275269>).
- **Pattern shape:** `sha256(secret + data)` (length extension), signatures over a subset of fields, unsigned webhook endpoints.
- **Key trick:** Change fields outside the signed set; replay signed requests against other endpoints; send unsigned webhooks.

### Certificate and key validation
- **Source:** a mobile app not validating server certificates and sending an OAuth token (<https://hackerone.com/reports/168538>, $2,100); a tool not validating the common name of its own server certificate (<https://hackerone.com/reports/337680>); a public key not properly verified in end-to-end encryption (<https://hackerone.com/reports/1189162>); TLS client authentication bypassed through ticket resumption (<https://hackerone.com/reports/2978267>); a private key in the public domain used for media streams (<https://hackerone.com/reports/531032>); hard-coded private keys in a source repository (<https://hackerone.com/reports/3295650>, <https://hackerone.com/reports/2353237>).
- **Pattern shape:** Trust-all managers, disabled hostname checks, pinning that is not enforced, and keys shipped with the product.
- **Key trick:** Proxy the mobile or desktop client with an untrusted certificate; any request that succeeds carries data readable on a hostile network.

### Timing side channels
- **Source:** a timing attack in an authenticator prompt (<https://hackerone.com/reports/277534>); non-constant-time comparison in digest authentication (<https://hackerone.com/reports/3346118>); the Marvin attack in an RSA implementation (<https://hackerone.com/reports/2270225>, $2,540).
- **Pattern shape:** Secrets compared with `==` over the network; practical only with many samples and a stable network, so prove with statistics, not a single measurement.

### Cleartext storage and transmission
- **Source:** a mail app storing cleartext passwords until OAuth setup (<https://hackerone.com/reports/1806275>); the password of a failed 2FA login stored in a log (<https://hackerone.com/reports/244092>); cleartext password storage in a release bucket (<https://hackerone.com/reports/872190>); StartTLS stripping in an SMTP library (<https://hackerone.com/reports/144782>).
- **Pattern shape:** Secrets written where readers with lower trust can see them, or transmitted where a network attacker can strip encryption.

### Primitive-level breaks (library reports)
- **Source:** Diffie-Hellman not generating keys after a key is set (<https://hackerone.com/reports/2038484>, $1,800); key recovery on DH small subgroups (<https://hackerone.com/reports/113288>, $2,500); an invalid-curve attack on JWE (<https://hackerone.com/reports/213437>).
- **Pattern shape:** Library misuse that silently weakens keys. Route to `audit-oss-library` and `cve-exposure-triage` for affected deployments.
