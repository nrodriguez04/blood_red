-- PostgreSQL tables and statements for SessionStore, ChallengeStore and credentials.
-- Not run by this repository's tests: try them against your own database first.
-- Digests are SHA-256; no token or challenge is ever stored.

CREATE TABLE auth_session (
    id          text PRIMARY KEY,
    subject     text NOT NULL,
    revoked_at  timestamptz
);
CREATE INDEX ON auth_session (subject);

CREATE TABLE auth_refresh (
    token           bytea PRIMARY KEY CHECK (octet_length(token) = 32),
    session         text NOT NULL REFERENCES auth_session (id) ON DELETE CASCADE,
    auth_time       bigint NOT NULL,
    assurance       text NOT NULL CHECK (assurance IN ('pwd', 'passkey')),
    idle_expires_at bigint NOT NULL,
    spent           boolean NOT NULL DEFAULT false
);

CREATE TABLE auth_challenge (
    challenge   bytea PRIMARY KEY CHECK (octet_length(challenge) = 32),
    purpose     text NOT NULL CHECK (purpose IN ('register', 'sign_in')),
    subject     text,
    expires_at  bigint NOT NULL
);

CREATE TABLE auth_credential (
    id          bytea PRIMARY KEY,   -- unique across every account
    subject     text NOT NULL,
    public_key  bytea NOT NULL,
    sign_count  bigint NOT NULL
);

-- insert: one transaction. Return true only if the SELECT finds an unrevoked row. The row lock
-- makes a revocation running at the same time wait, or be seen.
INSERT INTO auth_session (id, subject) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING;
SELECT 1 FROM auth_session WHERE id = $1 AND revoked_at IS NULL FOR UPDATE;
INSERT INTO auth_refresh (token, session, auth_time, assurance, idle_expires_at) VALUES ($3, $1, $4, $5, $6);

-- spend: only one caller can get a row from the UPDATE, and that caller sees First.
UPDATE auth_refresh SET spent = true WHERE token = $1 AND NOT spent RETURNING *;
-- No row? Look again: a row here means Again, none means Unknown.
SELECT * FROM auth_refresh WHERE token = $1;

-- revoke_session / revoke_subject
UPDATE auth_session SET revoked_at = coalesce(revoked_at, now()) WHERE id = $1;
UPDATE auth_session SET revoked_at = coalesce(revoked_at, now()) WHERE subject = $1;

-- take a challenge, once
DELETE FROM auth_challenge WHERE challenge = $1 RETURNING *;

-- save a new sign count without letting it go backwards; no row updated means refuse the sign-in
UPDATE auth_credential SET sign_count = $2 WHERE id = $1 AND (sign_count < $2 OR (sign_count = 0 AND $2 = 0));
