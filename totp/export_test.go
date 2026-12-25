package totp

// The pure functions, for the published vectors, the input tables and the
// benchmarks.
var (
	HOTP         = hotp
	Match        = match
	Clean        = clean
	DecodeSecret = decodeSecret
)
