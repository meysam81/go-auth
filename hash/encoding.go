package hash

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	saltLen, tagLen = 16, 32 // what Hash writes

	minSaltLen, maxSaltLen = 8, 64
	minTagLen, maxTagLen   = 16, 64

	minBcryptCost, maxBcryptCost = 4, 15

	// maxEncoded stops a huge string before it is split. No string within the
	// other bounds is as long.
	maxEncoded = 255
	bcryptLen  = 60
)

// stored is one string a KDF may be run for: argon2id, or bcrypt when
// bcryptCost is above zero.
type stored struct {
	cost       Argon2id
	salt, tag  []byte
	bcryptCost int
	encoded    string // bcrypt only: the string itself, which is what the KDF takes
}

func (s *stored) isBcrypt() bool { return s.bcryptCost > 0 }

// encode spells an argon2id string.
func (s *stored) encode() string {
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", s.cost.MemoryKiB, s.cost.Time, s.cost.Threads,
		base64.RawStdEncoding.EncodeToString(s.salt), base64.RawStdEncoding.EncodeToString(s.tag))
}

// ValidateImported refuses a string Verify could never match, without running a KDF.
func (p *Policy) ValidateImported(encoded string) error {
	if err := p.usable(); err != nil {
		return err
	}
	if _, err := p.read(encoded); err != nil {
		return fail(ErrUnsupported, err.Error())
	}
	return nil
}

// read is parse under the ceiling and the bcrypt import of p.
func (p *Policy) read(encoded string) (stored, error) {
	s, err := parse(encoded, p.cfg.MaxStoredMemoryKiB)
	if err == nil && s.isBcrypt() && p.cfg.Bcrypt.none {
		return stored{}, errors.New("bcrypt is not imported")
	}
	return s, err
}

// parse is the only way from a stored string to a KDF. It accepts exactly the
// forms the package documents, because the libraries behind it do not check
// them: argon2 panics on a zero tag length and takes any amount of memory, and
// bcrypt accepts any letter after $2 and ignores what follows the tag. An error
// names the failed check and nothing of the string.
func parse(encoded string, maxMemoryKiB uint32) (stored, error) {
	switch {
	case encoded == "":
		return stored{}, errors.New("empty")
	case len(encoded) > maxEncoded:
		return stored{}, errors.New("longer than 255 bytes")
	case strings.HasPrefix(encoded, "$argon2id$"):
		return parseArgon2id(encoded, maxMemoryKiB)
	case strings.HasPrefix(encoded, "$2"):
		return parseBcrypt(encoded)
	}
	return stored{}, errors.New("unknown format")
}

func parseArgon2id(encoded string, maxMemoryKiB uint32) (stored, error) {
	fields := strings.Split(encoded, "$") // the first is empty
	if len(fields) != 6 {
		return stored{}, errors.New("wrong number of fields")
	}
	if fields[2] != "v=19" {
		return stored{}, errors.New("version is not 19")
	}
	cost, err := parseCost(fields[3])
	if err != nil {
		return stored{}, err
	}
	if reason := outOfBounds(cost, maxMemoryKiB); reason != "" {
		return stored{}, errors.New(reason)
	}
	salt, err := decode("salt", fields[4], minSaltLen, maxSaltLen)
	if err != nil {
		return stored{}, err
	}
	tag, err := decode("tag", fields[5], minTagLen, maxTagLen)
	if err != nil {
		return stored{}, err
	}
	return stored{cost: cost, salt: salt, tag: tag}, nil
}

// parseCost reads m, t and p, in this order and no other parameter. A number has
// one spelling: digits, no leading zero, within its integer type.
func parseCost(params string) (Argon2id, error) {
	names := [3]string{"m", "t", "p"}
	parts := strings.Split(params, ",")
	if len(parts) != len(names) {
		return Argon2id{}, errors.New("parameters are not m, t, p")
	}
	for i, name := range names {
		digits, ok := strings.CutPrefix(parts[i], name+"=")
		if !ok {
			return Argon2id{}, errors.New("parameters are not m, t, p")
		}
		parts[i] = digits
	}
	var values [3]uint64
	for i, bits := range [3]int{32, 32, 8} {
		n, err := strconv.ParseUint(parts[i], 10, bits)
		if err != nil || strconv.FormatUint(n, 10) != parts[i] {
			return Argon2id{}, errors.New(names[i] + " is not a plain number")
		}
		values[i] = n
	}
	return Argon2id{MemoryKiB: uint32(values[0]), Time: uint32(values[1]), Threads: uint8(values[2])}, nil
}

// decode reads a field of lo to hi bytes. Go's decoder skips CR and LF, also
// when strict.
func decode(name, field string, lo, hi int) ([]byte, error) {
	b, err := base64.RawStdEncoding.Strict().DecodeString(field)
	if err != nil || strings.ContainsAny(field, "\r\n") {
		return nil, errors.New(name + " is not canonical base64")
	}
	if len(b) < lo || len(b) > hi {
		return nil, errors.New(name + " length out of bounds")
	}
	return b, nil
}

func parseBcrypt(encoded string) (stored, error) {
	if len(encoded) != bcryptLen {
		return stored{}, errors.New("bcrypt string is not 60 bytes")
	}
	switch encoded[:4] {
	case "$2a$", "$2b$", "$2y$":
	default:
		return stored{}, errors.New("unknown bcrypt prefix")
	}
	tens, ones := encoded[4]-'0', encoded[5]-'0'
	if tens > 9 || ones > 9 || encoded[6] != '$' {
		return stored{}, errors.New("bcrypt cost is not two digits")
	}
	cost := int(10*tens + ones)
	if cost < minBcryptCost || cost > maxBcryptCost {
		return stored{}, errors.New("bcrypt cost out of bounds")
	}
	if strings.Trim(encoded[7:], bcryptAlphabet) != "" {
		return stored{}, errors.New("bcrypt character outside the alphabet")
	}
	// bcrypt compares the tag as text and writes its two unused bits as zero.
	if strings.IndexByte(bcryptAlphabet, encoded[bcryptLen-1])%4 != 0 {
		return stored{}, errors.New("bcrypt tag is not canonical")
	}
	return stored{bcryptCost: cost, encoded: encoded}, nil
}

// outOfBounds names the bound that a stored string at cost breaks, or returns
// "". The lower bounds are far below those of Params: a weak imported string
// still verifies once and is then reported for rehash.
func outOfBounds(cost Argon2id, maxMemoryKiB uint32) string {
	switch {
	case cost.Threads < 1 || cost.Threads > maxThreads:
		return "p out of bounds"
	case cost.Time < 1 || cost.Time > maxTime:
		return "t out of bounds"
	case cost.MemoryKiB < 8*uint32(cost.Threads):
		return "m below 8p"
	case cost.MemoryKiB > maxMemoryKiB:
		return "m above the ceiling"
	}
	return ""
}

// bcrypt64 is the base64 of bcrypt: an alphabet of its own, without padding.
var (
	bcryptAlphabet = alphabet()
	bcrypt64       = base64.NewEncoding(bcryptAlphabet).WithPadding(base64.NoPadding)
)

func alphabet() string {
	out := []byte("./")
	for _, r := range [][2]byte{{'A', 'Z'}, {'a', 'z'}, {'0', '9'}} {
		for c := r[0]; c <= r[1]; c++ {
			out = append(out, c)
		}
	}
	return string(out)
}

// dummyBcrypt returns a bcrypt string at cost that no password is known for.
func dummyBcrypt(cost int) stored {
	return stored{
		bcryptCost: cost,
		encoded:    fmt.Sprintf("$2b$%02d$", cost) + bcrypt64.EncodeToString(random(16)) + bcrypt64.EncodeToString(random(23)),
	}
}
