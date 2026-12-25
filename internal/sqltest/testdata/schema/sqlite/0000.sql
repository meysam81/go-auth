CREATE TABLE IF NOT EXISTS goauth_schema (
  id            INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
  version       INTEGER NOT NULL,
  readable_from INTEGER NOT NULL
) STRICT;
