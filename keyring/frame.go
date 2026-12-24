package keyring

import "encoding/binary"

const lengthSize = 4

// Frame encodes parts one after another, each behind its 4-byte big-endian
// length. It is the module's only canonical encoding.
//
// Two different lists of parts never share an encoding. A part must be shorter
// than 4 GiB, the most its length field can state.
func Frame(parts ...[]byte) []byte {
	size := 0
	for _, part := range parts {
		size += lengthSize + len(part)
	}
	out := make([]byte, 0, size)
	for _, part := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(part)))
		out = append(out, part...)
	}
	return out
}
