# blood_red

Authentication for [Blood](https://blood-lang.org): passkeys, account recovery, passwords, sessions
and access tokens, with the unsafe options left out.

> **Experimental and unaudited. Don't protect real accounts with it yet.** See [SECURITY.md](SECURITY.md).

| Package | What it does |
| --- | --- |
| `blood_red` (`core/`) | Access tokens, password hashing, refresh sessions with theft detection, guess throttling |
| `blood_red.passkey` (`passkey/`) | WebAuthn registration and sign-in, ES256 and Ed25519; account recovery |
| `blood_red.store` (`store/`) | All of it on PostgreSQL: atomic stores and whole sign-up, sign-in and passkey flows |
| `blood_red.pg` (`pg/`) | PostgreSQL connections that can't fall back to plaintext |
| `blood_red.openssl` (`openssl/`) | The cryptography: OpenSSL 3 and libargon2 behind one small C file. Linux only |
| `blood_red.primitives` (`primitives/`) | The interface between them |

## Use it

Verify a token in any service. `issuer` and `audience` are required:

```blood
let v = blood_red.Verifier.new("https://auth.example.com", "api.example.com")?
v.add_key("2027-01", public_key)?
let who = v.verify(token, now)?
if !who.is_fresh(.Passkey, 300, now) { return ask_to_sign_in_again() }
```

Provide the cryptography once, at your program's root. Its `Dep` needs `allow_ffi: true`, and so does
`tls.openssl`, Blood's OpenSSL backend for the database connection:

```blood
provide { blood_red.openssl.Sys, blood_red.openssl.Live, blood_red.openssl.Checks, tls.openssl.Sys, tls.openssl.Live } {
    // everything below goes in here
}
```

Don't provide `crypto.Unaudited` or `tls.Unaudited`. They are Blood's own cryptography, and the
compiler will accept them in place of `Live`.

Run the whole thing on PostgreSQL. Load `store/schema.sql`, then provide the stores over any `sql.Db`:

```blood
provide { sql.pg.Open(sql.pg.PoolConfig { pg: blood_red.pg.secure_config(db)? }) } {
    provide { blood_red.store.Sessions, blood_red.store.Challenges, blood_red.store.Recoveries } {
        let site = blood_red.passkey.Site.new("example.com", "https://login.example.com")?
        let challenge = blood_red.passkey.begin(.SignIn, .None, now)?
        // The browser signs the challenge and sends back the passkey's id and three byte strings.
        let session = blood_red.store.sign_in(site, id, client_data, auth_data, signature, now)?
    }
}
```

## Recover an account

For someone who has lost every passkey:

1. Earlier, `new_recovery_codes` gave them ten codes to print.
2. `start_recovery` spends one. You send a "this wasn't me" link to every contact.
3. After 24 hours, `recovery_link` makes a finish link. You send it to the verified address. It lasts
   a day.
4. `recovery_challenge` and `finish_recovery` register a new passkey. Every old passkey, password,
   code and session is removed in the same transaction.

`stop_recovery` and `cancel_recovery` end it at any point. This follows the two-code option for AAL2
in [NIST SP 800-63B-4 section 4.2](https://pages.nist.gov/800-63-4/sp800-63b.html), plus the wait.

## Fixes for three problems in Blood's packages

Found in `anomalyco/blood` at commit `9613198`:

| Problem | Here | For Blood itself |
| --- | --- | --- |
| `pkg/jwt` accepts a token that names an audience when none is configured | `Verifier` can't be built without one | [`upstream/0001`](upstream/0001-jwt-refuse-unchecked-audience.patch) |
| `pkg/pg` falls back to plaintext by default | `blood_red.pg` always uses `verify-full` | None: the default matches libpq |
| `pkg/pg` accepts a single SCRAM iteration | The server must prove its identity before any password exchange | [`upstream/0002`](upstream/0002-pg-scram-min-iterations.patch) |

The patches aren't submitted or applied to the version this repository depends on.

## Develop

Needs Linux, Blood 0.0.27, `clang`, OpenSSL 3 and libargon2 (`libssl-dev` and `libargon2-dev` on
Debian and Ubuntu).

```sh
blood check
blood lint
blood test --release --skip-tag db
tests/test-db.sh   # needs PostgreSQL 14 or later and openssl
```
