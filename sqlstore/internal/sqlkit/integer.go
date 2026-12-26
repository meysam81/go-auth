package sqlkit

import (
	"errors"
	"fmt"
)

// Integer reads a column of whole numbers. database/sql also turns text and bytes into
// a number, and a SQLite table that is not STRICT can hold them there. Read a column
// that may be NULL through a sql.Null[Integer].
type Integer int64

// Scan takes an integer and refuses every other class of value, NULL among them.
func (n *Integer) Scan(stored any) error {
	v, ok := stored.(int64)
	if !ok {
		return fmt.Errorf("a stored %T where an integer is stored", stored)
	}
	*n = Integer(v)
	return nil
}

// ReadNumber decodes what [Number] encoded. A negative number is a store fault.
func ReadNumber(n Integer) (uint64, error) {
	if n < 0 {
		return 0, errors.New("a negative number where a count is stored")
	}
	return uint64(n), nil
}

// ReadAs returns n as the type of a field, and refuses a number that the field cannot
// hold: cut to its width it would be another one.
func ReadAs[T ~int | ~uint16 | ~uint32](n Integer) (T, error) {
	v := T(n)
	if Integer(v) != n {
		return 0, errors.New("a stored number does not fit")
	}
	return v, nil
}
