CREATE TABLE goauth_flows (
  id         TEXT   NOT NULL PRIMARY KEY,
  kind       TEXT   NOT NULL,
  payload    BLOB  NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at    INTEGER
) STRICT;
CREATE INDEX goauth_flows_expires ON goauth_flows (expires_at);
CREATE TABLE goauth_subjects (
  subject   TEXT   NOT NULL PRIMARY KEY,
  rev       INTEGER NOT NULL,
  purged_at INTEGER
) STRICT;
CREATE TABLE goauth_families (
  family        TEXT   NOT NULL PRIMARY KEY,
  subject       TEXT   NOT NULL,
  state         INTEGER NOT NULL CHECK (state BETWEEN 1 AND 3),
  generation    INTEGER NOT NULL,
  methods       TEXT   NOT NULL,
  proofs        TEXT   NOT NULL,
  fingerprint   TEXT   NOT NULL,
  stand_in      INTEGER NOT NULL CHECK (stand_in IN (0, 1)),
  auth_time     INTEGER NOT NULL,
  created_at    INTEGER NOT NULL,
  activate_by   INTEGER,
  last_seen_at  INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL,
  revoked_at    INTEGER,
  attrs         BLOB,
  attrs_version INTEGER NOT NULL,
  attrs_rev     INTEGER NOT NULL
) STRICT;
CREATE INDEX goauth_families_subject ON goauth_families (subject);
CREATE INDEX goauth_families_expires ON goauth_families (expires_at);
CREATE TABLE goauth_session_tokens (
  digest     BLOB  NOT NULL PRIMARY KEY,
  family     TEXT   NOT NULL,
  generation INTEGER NOT NULL,
  state      INTEGER NOT NULL CHECK (state BETWEEN 1 AND 3),
  created_at INTEGER NOT NULL,
  rotated_at INTEGER,
  successor  BLOB
) STRICT;
CREATE INDEX goauth_session_tokens_family ON goauth_session_tokens (family, generation);
CREATE INDEX goauth_session_tokens_successor ON goauth_session_tokens (rotated_at)
  WHERE successor IS NOT NULL;
CREATE TABLE goauth_tokens (
  digest     BLOB  NOT NULL PRIMARY KEY,
  purpose    TEXT   NOT NULL,
  subject    TEXT   NOT NULL,
  binding    BLOB,
  issued_at  INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at    INTEGER
) STRICT;
CREATE INDEX goauth_tokens_owner ON goauth_tokens (purpose, subject);
CREATE INDEX goauth_tokens_expires ON goauth_tokens (expires_at);
CREATE TABLE goauth_attempts (
  k        TEXT   NOT NULL PRIMARY KEY,
  n        INTEGER NOT NULL,
  reset_at INTEGER NOT NULL
) STRICT;
CREATE INDEX goauth_attempts_reset ON goauth_attempts (reset_at);
CREATE TABLE goauth_attempt_marks (
  k         TEXT   NOT NULL PRIMARY KEY,
  marked_at INTEGER NOT NULL
) STRICT;
CREATE TABLE goauth_challenges (
  id              TEXT   NOT NULL PRIMARY KEY,
  token           BLOB  NOT NULL UNIQUE,
  subject         TEXT   NOT NULL,
  class           INTEGER NOT NULL CHECK (class BETWEEN 1 AND 4),
  action          TEXT   NOT NULL,
  session         TEXT   NOT NULL,
  stage           TEXT   NOT NULL,
  methods         TEXT   NOT NULL,
  proofs          TEXT   NOT NULL,
  since           TEXT   NOT NULL,
  facts           BLOB,
  attempts        INTEGER NOT NULL,
  created_at      INTEGER NOT NULL,
  expires_at      INTEGER NOT NULL,
  hard_expires_at INTEGER NOT NULL
) STRICT;
CREATE UNIQUE INDEX goauth_challenges_open ON goauth_challenges (subject, class, session);
CREATE INDEX goauth_challenges_expires ON goauth_challenges (hard_expires_at);
CREATE TABLE goauth_challenge_counters (
  subject     TEXT   NOT NULL,
  class       INTEGER NOT NULL,
  session     TEXT   NOT NULL,
  used        INTEGER NOT NULL,
  window_ends INTEGER NOT NULL,
  PRIMARY KEY (subject, class, session)
) STRICT;
CREATE TABLE goauth_totp (
  subject      TEXT   NOT NULL,
  slot         INTEGER NOT NULL CHECK (slot IN (1, 2)),
  id           TEXT   NOT NULL,
  secret       BLOB  NOT NULL,
  state        INTEGER NOT NULL CHECK (state BETWEEN 1 AND 3),
  last_step    INTEGER NOT NULL,
  failures     INTEGER NOT NULL,
  created_at   INTEGER NOT NULL,
  confirmed_at INTEGER,
  expires_at   INTEGER,
  PRIMARY KEY (subject, slot)
) STRICT;
CREATE TABLE goauth_recovery_sheets (
  subject    TEXT   NOT NULL PRIMARY KEY,
  id         TEXT   NOT NULL,
  created_at INTEGER NOT NULL
) STRICT;
CREATE TABLE goauth_recovery_codes (
  subject TEXT   NOT NULL,
  digest  BLOB  NOT NULL,
  used_at INTEGER,
  PRIMARY KEY (subject, digest)
) STRICT;
CREATE TABLE goauth_webauthn_handles (
  subject TEXT  NOT NULL PRIMARY KEY,
  handle  BLOB NOT NULL UNIQUE CHECK (length(handle) BETWEEN 1 AND 64)
) STRICT;
CREATE TABLE goauth_webauthn_credentials (
  credential_id      BLOB  NOT NULL PRIMARY KEY CHECK (length(credential_id) BETWEEN 1 AND 1023),
  subject            TEXT   NOT NULL,
  rp_id              TEXT   NOT NULL,
  version            INTEGER NOT NULL,
  public_key         BLOB  NOT NULL CHECK (length(public_key) > 0),
  algorithm          INTEGER NOT NULL,
  aaguid             BLOB  NOT NULL CHECK (length(aaguid) = 16),
  transports         TEXT   NOT NULL,
  sign_count         INTEGER NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
  backup_eligible    INTEGER NOT NULL CHECK (backup_eligible IN (0, 1)),
  backup_state       INTEGER NOT NULL CHECK (backup_state IN (0, 1)),
  uv_initialized     INTEGER NOT NULL CHECK (uv_initialized IN (0, 1)),
  confirmation       INTEGER NOT NULL CHECK (confirmation IN (1, 2)),
  discoverable       INTEGER CHECK (discoverable IN (0, 1)),
  created_at         INTEGER NOT NULL,
  last_used_at       INTEGER,
  clone_suspected_at INTEGER
) STRICT;
CREATE INDEX goauth_webauthn_credentials_owner ON goauth_webauthn_credentials (subject, rp_id);
