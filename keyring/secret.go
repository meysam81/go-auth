package keyring

import (
	"fmt"
	"io"
	"log/slog"
)

const redaction = "[redacted]"

// Secret is a value that grants access. It prints, logs and marshals as
// "[redacted]", and yields its content only through Reveal. It is not comparable.
//
// This covers printing and encoding only: Reveal, a debugger and a heap dump
// still see the value, and Go offers no reliable erasure.
type Secret struct {
	// Zero-size and not comparable, so == on secrets does not compile. It comes
	// first because a zero-size last field would add padding.
	_ [0]func()
	// fmt cannot call methods on an unexported field and prints what is there.
	// Of a pointer to a string it prints the address.
	v *string
}

// NewSecret wraps v. NewSecret("") is the absent secret.
func NewSecret(v string) Secret {
	if v == "" {
		return Secret{}
	}
	return Secret{v: &v}
}

// Reveal returns the value, the only way to read it.
func (s Secret) Reveal() string {
	if s.v == nil {
		return ""
	}
	return *s.v
}

// IsZero is true exactly when Reveal returns "".
func (s Secret) IsZero() bool { return s.v == nil }

// Format writes a redaction for every verb.
func (s Secret) Format(f fmt.State, verb rune) { write(f, redaction) }

// String returns a redaction.
func (s Secret) String() string { return redaction }

// GoString returns a redaction.
func (s Secret) GoString() string { return redaction }

// LogValue returns a redaction.
func (s Secret) LogValue() slog.Value { return slog.StringValue(redaction) }

// MarshalJSON writes the string "[redacted]", never the value.
func (s Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redaction + `"`), nil }

// write sends text to f. A Format method has no way to report a failed write,
// and the writer fmt passes never fails.
func write(f fmt.State, text string) {
	if _, err := io.WriteString(f, text); err != nil {
		return
	}
}
