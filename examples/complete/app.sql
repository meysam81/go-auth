-- The application's own tables. TEXT and BIGINT are all it needs, so one file serves
-- SQLite and PostgreSQL alike. Instants are microseconds, digests base64url.
CREATE TABLE IF NOT EXISTS users (
  id                   TEXT   NOT NULL PRIMARY KEY,
  address              TEXT   NOT NULL UNIQUE,
  verified             BIGINT NOT NULL,
  disabled             BIGINT NOT NULL, -- 0 no, 1 by the operator, 2 while the account is being erased
  password             TEXT   NOT NULL, -- '' is none
  password_version     BIGINT NOT NULL, -- never falls and never restarts
  password_invalidated BIGINT NOT NULL,
  credential_epoch     BIGINT NOT NULL, -- from 1; one up with every credential change
  review               BIGINT NOT NULL, -- 1 after a reset, until the owner has looked at what signs in
  carried_value        TEXT   NOT NULL, -- the second factor another system left, '' is none
  carried_enabled      BIGINT NOT NULL,
  carried_consumed     TEXT   NOT NULL  -- the id of the carried value that was consumed
);
-- The epoch at which a change was opened that a later request completes. The id is that
-- of its flow or of the pending authenticator.
CREATE TABLE IF NOT EXISTS opened (
  id         TEXT   NOT NULL PRIMARY KEY,
  subject    TEXT   NOT NULL,
  family     TEXT   NOT NULL,
  action     TEXT   NOT NULL,
  epoch      BIGINT NOT NULL,
  expires_at BIGINT NOT NULL
);
-- Written with the change where the sessions are in another database, and deleted once
-- they are revoked. The epoch names the change, so nobody deletes the row of a later one.
CREATE TABLE IF NOT EXISTS owed_revokes (
  subject TEXT   NOT NULL PRIMARY KEY,
  keep    TEXT   NOT NULL,
  epoch   BIGINT NOT NULL
);
-- The identities at a provider that sign in to an account. The provider names one by its
-- issuer and its subject, never by an address. The id is random and new on every linking: it
-- is what a session rests on, so a link that was removed and made again is another one.
CREATE TABLE IF NOT EXISTS links (
  id         TEXT   NOT NULL PRIMARY KEY,
  subject    TEXT   NOT NULL,
  provider   TEXT   NOT NULL,
  issuer     TEXT   NOT NULL,
  identity   TEXT   NOT NULL, -- the subject at the provider
  created_at BIGINT NOT NULL,
  UNIQUE (provider, issuer, identity)
);
CREATE INDEX IF NOT EXISTS links_subject ON links (subject);
-- A row lets a sign-in through that provider stand in for a second factor. No row: it does not.
CREATE TABLE IF NOT EXISTS stand_ins (
  provider TEXT NOT NULL PRIMARY KEY
);
-- A row stays until its message was sent or given up, so an erasure finds what is under way.
CREATE TABLE IF NOT EXISTS mail_queue (
  id         TEXT   NOT NULL PRIMARY KEY,
  kind       TEXT   NOT NULL,
  address    TEXT   NOT NULL,
  subject    TEXT   NOT NULL,
  facts      TEXT   NOT NULL,
  send       BIGINT NOT NULL,
  attempts   BIGINT NOT NULL, -- how often it was claimed; it names the claim that holds the row
  charged    BIGINT NOT NULL, -- 1 once its message has been taken from a budget
  not_before BIGINT NOT NULL, -- nobody claims it earlier; 0 is at once
  created_at BIGINT NOT NULL
);
