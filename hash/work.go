package hash

// run is one run of a KDF, as the hook of the tests sees it.
type run struct {
	algorithm       string // "argon2id" or "bcrypt"
	memoryKiB, time uint32
	threads         uint8
	cost, inputLen  int // inputLen: the bytes given to the KDF
}
