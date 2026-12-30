-- Tables for blood_red.store on PostgreSQL 14 or later.
-- Tokens, codes and challenges are stored only as SHA-256 digests.
-- Give the application a role that can SELECT, INSERT, UPDATE and DELETE here and nothing else.

CREATE TABLE auth_account (
    subject     text PRIMARY KEY,
    password    text                 -- NULL once the account has a passkey
);

CREATE TABLE auth_credential (
    id          bytea PRIMARY KEY,   -- unique across every account
    subject     text NOT NULL REFERENCES auth_account (subject) ON DELETE CASCADE,
    public_key  bytea NOT NULL CHECK (octet_length(public_key) IN (32, 65)),
    sign_count  bigint NOT NULL
);
CREATE INDEX ON auth_credential (subject);

CREATE TABLE auth_session (
    id          text PRIMARY KEY,
    subject     text NOT NULL,
    auth_time   bigint NOT NULL,
    revoked     boolean NOT NULL DEFAULT false
);
CREATE INDEX ON auth_session (subject);

CREATE TABLE auth_refresh (
    token           bytea PRIMARY KEY CHECK (octet_length(token) = 32),
    session         text NOT NULL REFERENCES auth_session (id) ON DELETE CASCADE,
    subject         text NOT NULL,
    auth_time       bigint NOT NULL,
    passkey         boolean NOT NULL,
    idle_expires_at bigint NOT NULL,
    spent           boolean NOT NULL DEFAULT false
);
CREATE INDEX ON auth_refresh (session);

CREATE TABLE auth_challenge (
    challenge   bytea PRIMARY KEY CHECK (octet_length(challenge) = 32),
    purpose     text NOT NULL CHECK (purpose IN ('register', 'sign_in', 'recover')),
    subject     text,
    expires_at  bigint NOT NULL
);

CREATE TABLE auth_recovery_code (
    subject     text NOT NULL REFERENCES auth_account (subject) ON DELETE CASCADE,
    code        bytea NOT NULL CHECK (octet_length(code) = 32),
    PRIMARY KEY (subject, code)
);

CREATE TABLE auth_recovery (
    subject     text PRIMARY KEY REFERENCES auth_account (subject) ON DELETE CASCADE,
    cancel      bytea NOT NULL UNIQUE CHECK (octet_length(cancel) = 32),
    ready_at    bigint NOT NULL,
    expires_at  bigint NOT NULL,
    link            bytea UNIQUE CHECK (octet_length(link) = 32),
    link_expires_at bigint
);

CREATE TABLE auth_attempt (
    key         text PRIMARY KEY,
    failures    bigint NOT NULL,
    retry_at    bigint NOT NULL       -- never before the latest attempt that was let through
);
