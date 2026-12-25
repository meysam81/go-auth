CREATE TABLE IF NOT EXISTS goauth_schema (
  id            BIGINT NOT NULL PRIMARY KEY CHECK (id = 1),
  version       BIGINT NOT NULL,
  readable_from BIGINT NOT NULL
);
