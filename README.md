# blood_red

Authentication for [Blood](https://blood-lang.org): passkeys, passwords, sessions and access tokens,
with the unsafe options left out.

> **Experimental and unaudited. Don't protect real accounts with it yet.** See [SECURITY.md](SECURITY.md).

| Package | What it does |
| --- | --- |
| `blood_red` (`core/`) | Access tokens, password hashing, refresh sessions with theft detection, guess throttling |
| `blood_red.passkey` (`passkey/`) | WebAuthn registration and sign-in, ES256 and Ed25519 |
| `blood_red.pg` (`pg/`) | PostgreSQL connections that can't fall back to plaintext |

## Use it

Verify a token in any service. `issuer` and `audience` are required:

```blood
let v = blood_red.Verifier.new("https://auth.example.com", "api.example.com")?
v.add_key("2027-01", public_key)?
let who = v.verify(token, now)?
if !who.is_fresh(.Passkey, 300, now) { return ask_to_sign_in_again() }
```

Sign in with a passkey, then start a session:

```blood
let site = blood_red.passkey.Site.new("example.com", "https://login.example.com")?
let challenge = blood_red.passkey.begin(.SignIn, .None, now)?
// The browser signs the challenge and sends back three byte strings.
let count = blood_red.passkey.finish_sign_in(site, credential, client_data, auth_data, signature, now)?
let session = blood_red.start_session(credential.subject, .Passkey, now)?
```

You provide two stores, `SessionStore` and `ChallengeStore`, and a `crypto.Crypto` backend. Blood's
own backend is called `crypto.Unaudited`; the name is accurate.

## Fixes for three problems in Blood's packages

Found in `anomalyco/blood` at commit `9613198`:

| Problem | Here | For Blood itself |
| --- | --- | --- |
| `pkg/jwt` accepts a token that names an audience when none is configured | `Verifier` can't be built without one | [`upstream/0001`](upstream/0001-jwt-refuse-unchecked-audience.patch) |
| `pkg/pg` falls back to plaintext by default | `blood_red.pg` always uses `verify-full` | None: the default matches libpq |
| `pkg/pg` accepts a single SCRAM iteration | The server must prove its identity before any password exchange | [`upstream/0002`](upstream/0002-pg-scram-min-iterations.patch) |

The patches aren't submitted or applied to the version this repository depends on.

## Develop

Needs Blood 0.0.27 and `clang`.

```sh
blood check
blood lint
blood test --release
```
