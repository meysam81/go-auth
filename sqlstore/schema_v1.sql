-- Step one of the schema, as PostgreSQL reads it; the SQLite text is derived from it.
-- It never changes once a release has carried it: a correction is a step of its own.
CREATE TABLE goauth_flows (
  id         TEXT   NOT NULL PRIMARY KEY COLLATE "C",
  kind       TEXT   NOT NULL,
  payload    BYTEA  NOT NULL,
  expires_at BIGINT NOT NULL,
  used_at    BIGINT
);
CREATE INDEX goauth_flows_expires ON goauth_flows (expires_at);
CREATE TABLE goauth_subjects (
  subject   TEXT   NOT NULL PRIMARY KEY COLLATE "C",
  rev       BIGINT NOT NULL,
  purged_at BIGINT
);
CREATE TABLE goauth_families (
  family        TEXT   NOT NULL PRIMARY KEY COLLATE "C",
  subject       TEXT   NOT NULL COLLATE "C",
  state         BIGINT NOT NULL CHECK (state BETWEEN 1 AND 3),
  generation    BIGINT NOT NULL,
  methods       TEXT   NOT NULL,
  proofs        TEXT   NOT NULL,
  fingerprint   TEXT   NOT NULL,
  stand_in      BIGINT NOT NULL CHECK (stand_in IN (0, 1)),  -- session.Record.FederatedStandIn
  auth_time     BIGINT NOT NULL,
  created_at    BIGINT NOT NULL,
  activate_by   BIGINT,
  last_seen_at  BIGINT NOT NULL,
  expires_at    BIGINT NOT NULL,
  revoked_at    BIGINT,
  attrs         BYTEA,
  attrs_version BIGINT NOT NULL,
  attrs_rev     BIGINT NOT NULL
);
CREATE INDEX goauth_families_subject ON goauth_families (subject);
CREATE INDEX goauth_families_expires ON goauth_families (expires_at);
CREATE TABLE goauth_session_tokens (
  digest     BYTEA  NOT NULL PRIMARY KEY,
  family     TEXT   NOT NULL COLLATE "C",
  generation BIGINT NOT NULL,
  state      BIGINT NOT NULL CHECK (state BETWEEN 1 AND 3),
  created_at BIGINT NOT NULL,
  rotated_at BIGINT,
  successor  BYTEA
);
CREATE INDEX goauth_session_tokens_family ON goauth_session_tokens (family, generation);
CREATE INDEX goauth_session_tokens_successor ON goauth_session_tokens (rotated_at)
  WHERE successor IS NOT NULL;
CREATE TABLE goauth_tokens (
  digest     BYTEA  NOT NULL PRIMARY KEY,
  purpose    TEXT   NOT NULL COLLATE "C",
  subject    TEXT   NOT NULL COLLATE "C",
  binding    BYTEA,
  issued_at  BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  used_at    BIGINT
);
CREATE INDEX goauth_tokens_owner ON goauth_tokens (purpose, subject);
CREATE INDEX goauth_tokens_expires ON goauth_tokens (expires_at);
CREATE TABLE goauth_attempts (
  k        TEXT   NOT NULL PRIMARY KEY COLLATE "C",
  n        BIGINT NOT NULL,
  reset_at BIGINT NOT NULL
);
CREATE INDEX goauth_attempts_reset ON goauth_attempts (reset_at);
CREATE TABLE goauth_attempt_marks (
  k         TEXT   NOT NULL PRIMARY KEY COLLATE "C",
  marked_at BIGINT NOT NULL
);
CREATE TABLE goauth_challenges (
  id              TEXT   NOT NULL PRIMARY KEY COLLATE "C",
  token           BYTEA  NOT NULL UNIQUE,
  subject         TEXT   NOT NULL COLLATE "C",
  class           BIGINT NOT NULL CHECK (class BETWEEN 1 AND 4),
  action          TEXT   NOT NULL,
  session         TEXT   NOT NULL COLLATE "C",
  stage           TEXT   NOT NULL,
  methods         TEXT   NOT NULL,
  proofs          TEXT   NOT NULL,
  since           TEXT   NOT NULL,
  facts           BYTEA,
  attempts        BIGINT NOT NULL,
  created_at      BIGINT NOT NULL,
  expires_at      BIGINT NOT NULL,
  hard_expires_at BIGINT NOT NULL
);
CREATE UNIQUE INDEX goauth_challenges_open ON goauth_challenges (subject, class, session);
CREATE INDEX goauth_challenges_expires ON goauth_challenges (hard_expires_at);
CREATE TABLE goauth_challenge_counters (
  subject     TEXT   NOT NULL COLLATE "C",
  class       BIGINT NOT NULL,
  session     TEXT   NOT NULL COLLATE "C",
  used        BIGINT NOT NULL,
  window_ends BIGINT NOT NULL,
  PRIMARY KEY (subject, class, session)
);
CREATE TABLE goauth_totp (
  subject      TEXT   NOT NULL COLLATE "C",
  slot         BIGINT NOT NULL CHECK (slot IN (1, 2)),  -- 1 pending, 2 current
  id           TEXT   NOT NULL,
  secret       BYTEA  NOT NULL,
  state        BIGINT NOT NULL CHECK (state BETWEEN 1 AND 3),
  last_step    BIGINT NOT NULL,
  failures     BIGINT NOT NULL,
  created_at   BIGINT NOT NULL,
  confirmed_at BIGINT,
  expires_at   BIGINT,
  PRIMARY KEY (subject, slot)
);
CREATE TABLE goauth_recovery_sheets (
  subject    TEXT   NOT NULL PRIMARY KEY COLLATE "C",
  id         TEXT   NOT NULL,
  created_at BIGINT NOT NULL
);
CREATE TABLE goauth_recovery_codes (
  subject TEXT   NOT NULL COLLATE "C",
  digest  BYTEA  NOT NULL,
  used_at BIGINT,
  PRIMARY KEY (subject, digest)
);
CREATE TABLE goauth_webauthn_handles (
  subject TEXT  NOT NULL PRIMARY KEY COLLATE "C",
  handle  BYTEA NOT NULL UNIQUE CHECK (length(handle) BETWEEN 1 AND 64)
);
CREATE TABLE goauth_webauthn_credentials (
  credential_id      BYTEA  NOT NULL PRIMARY KEY CHECK (length(credential_id) BETWEEN 1 AND 1023),
  subject            TEXT   NOT NULL COLLATE "C",
  rp_id              TEXT   NOT NULL,
  version            BIGINT NOT NULL,
  public_key         BYTEA  NOT NULL CHECK (length(public_key) > 0),
  algorithm          BIGINT NOT NULL,
  aaguid             BYTEA  NOT NULL CHECK (length(aaguid) = 16),
  transports         TEXT   NOT NULL,
  sign_count         BIGINT NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
  backup_eligible    BIGINT NOT NULL CHECK (backup_eligible IN (0, 1)),
  backup_state       BIGINT NOT NULL CHECK (backup_state IN (0, 1)),
  uv_initialized     BIGINT NOT NULL CHECK (uv_initialized IN (0, 1)),
  confirmation       BIGINT NOT NULL CHECK (confirmation IN (1, 2)),  -- webauthn.Confirmation
  discoverable       BIGINT CHECK (discoverable IN (0, 1)),
  created_at         BIGINT NOT NULL,
  last_used_at       BIGINT,
  clone_suspected_at BIGINT
);
CREATE INDEX goauth_webauthn_credentials_owner ON goauth_webauthn_credentials (subject, rp_id);
