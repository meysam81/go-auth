-- Step two: indexes alone, so a release that knows step one goes on working.
CREATE INDEX goauth_tokens_subject ON goauth_tokens (subject);
CREATE INDEX goauth_challenge_counters_ends ON goauth_challenge_counters (window_ends);
