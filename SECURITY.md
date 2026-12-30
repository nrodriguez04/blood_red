# Security

**Experimental and unaudited. Don't protect real accounts with it yet.** Blood is pre-alpha and
its ownership checker has known gaps. No library can
be unhackable; this one tries to make each attack fail at more than one place.

## What stops what

| Attack | Defence |
| --- | --- |
| Phishing | Passkeys, bound to the exact site origin, with user verification always required. An account's password is deleted when its first passkey is added |
| Password database theft | Argon2id (64 MiB, 3 passes, 4 lanes) over an HMAC with a pepper kept outside the database |
| Password guessing | Delay after 5 failures, doubling to 15 minutes, never a permanent lockout |
| Finding real accounts by timing | The same Argon2id work is done when the account doesn't exist |
| Token meant for another service | Issuer and audience can't be left out; exactly one audience is allowed |
| Algorithm confusion, `alg: none` | Ed25519 only, and HMAC keys can't be added to a verifier |
| Another kind of JWT used as an access token | `typ` must be `at+jwt` |
| Stolen access token | Lives 15 minutes at most, 5 by default |
| Stolen refresh token | Works once; a second use revokes the whole session |
| Session fixation | Sign-in always creates a new session id |
| Replayed or swapped passkey challenge | Used once, 5 minutes, tied to its purpose and account |
| Hijacked mailbox | Can't start a recovery: that takes a saved 128-bit code. The email link alone does nothing |
| Stolen recovery code | A day's wait with notices everywhere, then a link sent to the verified address |
| Hijacked recovery, both of the above | Any passkey or the "this wasn't me" link stops it during the wait and cancels every code |
| Requests raced against each other | Row locks and single statements; tested with 16 processes at once |
| Stolen session table | Only SHA-256 digests of 256-bit random tokens are stored |
| Database connection downgrade | TLS mode isn't a setting: the server certificate and name are always checked |

## Whose cryptography this is

| Job | Done by |
| --- | --- |
| Passkey signatures (P-256, Ed25519), token signing, SHA-256, HMAC, PBKDF2 | OpenSSL 3 |
| Password hashing (Argon2id) | libargon2, the reference implementation. OpenSSL has it only from 3.2 |
| TLS to PostgreSQL, certificates included | OpenSSL 3, through Blood's `tls.openssl` |
| Random numbers | The operating system |
| Constant-time comparison, wiping memory | Blood |
| One SHA-256 inside the PostgreSQL login, after TLS has verified the server | Blood |

OpenSSL and libargon2 are widely used and reviewed. The code joining them to Blood isn't:
`openssl/shim.c` here, and `tls_shim.c` in Blood. C runs with the whole process's privileges, and
Blood can't contain a mistake in it.

`shim.c` passed 928 Wycheproof vectors with none wrong, and ran clean under the address, undefined
behaviour and thread sanitizers with random input on eight threads. It refuses small-order and
non-canonical Ed25519 keys, which OpenSSL alone accepts. It accepts mixed-order keys, as OpenSSL does
and Blood's own code doesn't. Only the key's owner can make one, and it lets nobody else sign in.

## What you must do

- **Backends:** provide `blood_red.openssl.Live` and `tls.openssl.Live`, never `crypto.Unaudited` or
  `tls.Unaudited`. The compiler can't tell you if you mix them up.
- **Updates:** OpenSSL and libargon2 come from your operating system. Install its security updates and
  restart afterwards.

- **Keys:** keep the signing seed and the pepper in a KMS or secret manager, never in the
  repository or the database. Rotate the signing key with `add_key` and `remove_key`.
- **Stores:** use `blood_red.store`, or make your own as atomic as its tables and locks are.
- **Subjects:** give each account a random id. Never use an email address, which can change hands.
- **Cookies:** send the refresh token only in a `__Host-` cookie with `Secure`, `HttpOnly` and
  `SameSite=Strict`, and check `Origin` on the refresh endpoint.
- **TLS:** end HTTPS in Caddy, nginx or a load balancer, not in Blood's own TLS.
- **Two passkeys:** ask for a second one, so recovery is rarely needed. Offer recovery codes right
  after the first passkey sign-in.
- **Recovery notices:** when `start_recovery` succeeds, send the cancel link to every contact on file
  and warn every signed-in device. When the wait ends, send the finish link only to the verified
  address. Also tell the user when codes are made or a passkey is added or removed. Without these
  notices the wait protects nobody.
- **Changing the email address:** require a fresh passkey, tell the old address, and don't let the
  new one receive a finish link for a few days. Whoever controls that address holds half of recovery.
- **Support staff:** give them no way around recovery. Talking someone into it is the usual attack.
- **Throttling:** call `blood_red.store.charge` with the client address before `start_recovery`.
- **Hourly job:** run `blood_red.store.purge`.
- **Passwords:** check new ones against a breached-password list, and call `revoke_subject` after a
  password change.
- **Sensitive actions:** call `Principal.is_fresh(.Passkey, ...)` first, and
  `SessionStore.is_revoked` where 15 minutes is too long to wait for a revocation.
- **Alerts:** log every `Error.Reused`. It means a token was probably stolen.

## Known limits

- **An account with only a password can't be recovered.** Codes need a passkey, and there is no
  email reset, because that would make the mailbox the only lock.
- Someone who loses every passkey and all their codes loses the account. That's deliberate; if you
  can check identity documents, that is the place for it.
- Anyone can slow down password sign-ins for an account by guessing at it. Passkeys aren't affected.
- Access tokens stay valid until they expire, even after their session is revoked.
- Access tokens are bearer tokens. They aren't bound to a client key (DPoP or mTLS).
- A client that loses the reply to a refresh and retries is signed out.
- Passkey attestation is ignored, so authenticator models can't be restricted.
- Signatures are Ed25519 and P-256, which a large quantum computer would break.
- `blood_red.pg` can't add a minimum to `pkg/pg`'s password exchange. It makes sure the server is
  authenticated first; `upstream/0002` adds the minimum itself.
- Passwords aren't Unicode-normalized, so the same text typed on two systems can differ.

## For an auditor

Start with `openssl/shim.c`, `passkey/passkey.blood`, `passkey/recovery.blood` and
`store/layers.blood`, then `core/token.blood` and `core/session.blood`. Everything rests on
`pkg/jwt`, `pkg/tls/openssl`, `pkg/pg` and `pkg/sql` at Blood 0.0.27, and on the compiler. None of
those has been independently audited, so an audit of this repository alone can't vouch for the whole.

The author of this code, an AI model, also reviewed it. That isn't an independent audit.

## Reporting

Report problems privately through this repository's **Security** tab, not in an issue.
