package session

import (
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

// ConfirmWindow is how long a ticket of ConfirmTicket is accepted: the longest a
// WebAuthn ceremony may stay open.
const ConfirmWindow = 15 * time.Minute

const ticketVersion = 0x01

// ticket is what the registration of a first passkey leaves for the request that
// confirms it.
type ticket struct {
	generation uint64 // of the family when it was sealed
	expiry     uint64 // Unix microseconds
	since      amr.Fingerprint
	added      []amr.Proof
}

// encode returns Frame(version, generation, expiry, fingerprint, and for each
// added proof its kind and its id).
func (t *ticket) encode() []byte {
	parts := make([][]byte, 0, 4+2*len(t.added))
	parts = append(parts,
		[]byte{ticketVersion},
		binary.BigEndian.AppendUint64(nil, t.generation),
		binary.BigEndian.AppendUint64(nil, t.expiry),
		[]byte(t.since),
	)
	for _, p := range t.added {
		parts = append(parts, []byte{byte(p.Kind)}, p.ID)
	}
	return keyring.Frame(parts...)
}

// parseTicket reverses encode and accepts nothing else.
func parseTicket(b []byte) (ticket, bool) {
	parts, ok := unframe(b)
	if !ok || len(parts) < 4 || len(parts)%2 != 0 ||
		!slices.Equal(parts[0], []byte{ticketVersion}) || len(parts[1]) != 8 || len(parts[2]) != 8 {
		return ticket{}, false
	}
	t := ticket{
		generation: binary.BigEndian.Uint64(parts[1]),
		expiry:     binary.BigEndian.Uint64(parts[2]),
		since:      amr.Fingerprint(parts[3]),
	}
	for pair := range slices.Chunk(parts[4:], 2) {
		if len(pair[0]) != 1 {
			return ticket{}, false
		}
		t.added = append(t.added, amr.Proof{Kind: amr.InputKind(pair[0][0]), ID: pair[1]})
	}
	return t, true
}

// unframe splits what keyring.Frame encoded.
func unframe(b []byte) ([][]byte, bool) {
	const size = 4
	var parts [][]byte
	for len(b) > 0 {
		if len(b) < size {
			return nil, false
		}
		n := uint64(binary.BigEndian.Uint32(b))
		b = b[size:]
		if n > uint64(len(b)) {
			return nil, false
		}
		parts = append(parts, b[:n])
		b = b[n:]
	}
	return parts, true
}

// bound is the associated data of a ticket: another subject or family opens
// nothing.
func bound(subject, family string) []byte {
	return keyring.Frame([]byte(subject), []byte(family))
}

// ConfirmTicket applies Restamp's two checks to a family whose subject has just
// added its first passkey and seals what the confirming request needs. It writes
// nothing.
//
// A registration with attestation none carries no signature by the new key, so
// it proves nothing, and the floor has just risen above the session. Call this in
// the registration request, after its commit, with Before read before it; keep
// the ticket with the ceremony; then pass it to Reauthenticate with the verified
// assertion and the request's cookie. A refusal is a [RefusedError].
func (m *Manager) ConfirmTicket(ctx context.Context, st Store, cr CredentialReader, req RestampRequest, now time.Time) (keyring.Sealed, error) {
	now, err := m.enter(now)
	if err != nil {
		return nil, err
	}
	if st == nil || cr == nil {
		return nil, errNilDependency
	}
	r, _, state, err := m.added(ctx, st, cr, &req, now)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(req.Added, func(p amr.Proof) bool { return p.Kind == amr.PasskeyInput }) {
		return nil, m.refuse(ctx, r.Family, audit.ReasonCredentialChanged, "")
	}
	since, err := m.stamp(r.Subject, state)
	if err != nil {
		return nil, err
	}
	t := ticket{
		generation: r.Generation,
		expiry:     uint64(now.Add(ConfirmWindow).UnixMicro()), //nolint:gosec // G115: the bits are read back the same way
		since:      since,
		added:      req.Added,
	}
	sealed, err := m.cfg.Ring.Seal(purposeConfirm, bound(r.Subject, r.Family), t.encode())
	if err != nil {
		return nil, infra("seal the ticket", err)
	}
	return sealed, nil
}

// confirm checks the token and the ticket of a confirming request and completes
// b from the record and the ticket: nothing the session already proved, and no
// time, comes from the caller.
func (m *Manager) confirm(ctx context.Context, c *call, st Store, req *ReauthRequest, r *Record, b *basis) error {
	unknown := func() error { return m.refuse(ctx, r.Family, audit.ReasonUnknown, "") }
	if !validToken(req.Token.Reveal()) {
		return unknown()
	}
	_, row, err := m.find(ctx, st, req.Token.Reveal())
	missing := errors.Is(err, errNoMatch)
	if err != nil && !missing {
		return err
	}
	if !missing && (row.Family != r.Family || row.State != TokenCurrent) {
		return unknown()
	}
	// Before a token that is not found is called unknown: it names no key, and a ticket under
	// a key the ring lacks says that the token beside it may be under that key too.
	err = m.judgeable("the ticket", req.Ticket)
	if err != nil {
		return err
	}
	if missing {
		return unknown()
	}
	t, ok := m.openTicket(req, r, c.now)
	if !ok {
		return m.refuse(ctx, r.Family, audit.ReasonCredentialChanged, "")
	}
	b.methods = union(r.Methods, req.Methods, func(a, b amr.Method) bool { return a == b })
	b.proofs = union(r.Proofs, cloneProofs(req.Proofs), sameProof)
	b.since, b.authTime = t.since, r.AuthTime
	return nil
}

// openTicket returns the ticket of req when it was sealed for this family at this
// generation, is young enough and names an added passkey that req proves.
func (m *Manager) openTicket(req *ReauthRequest, r *Record, now time.Time) (ticket, bool) {
	plain, err := m.cfg.Ring.Open(purposeConfirm, bound(r.Subject, r.Family), req.Ticket)
	if err != nil {
		return ticket{}, false
	}
	t, ok := parseTicket(plain)
	if !ok || t.generation != r.Generation || now.UnixMicro() >= int64(t.expiry) { //nolint:gosec // G115: the bits ConfirmTicket wrote
		return ticket{}, false
	}
	return t, slices.ContainsFunc(t.added, func(added amr.Proof) bool {
		return added.Kind == amr.PasskeyInput &&
			slices.ContainsFunc(req.Proofs, func(p amr.Proof) bool { return sameProof(p, added) })
	})
}

func sameProof(a, b amr.Proof) bool { return a.Kind == b.Kind && slices.Equal(a.ID, b.ID) }

// union returns a followed by what of b it lacks.
func union[T any](a, b []T, same func(T, T) bool) []T {
	out := slices.Clone(a)
	for _, v := range b {
		if !slices.ContainsFunc(out, func(held T) bool { return same(held, v) }) {
			out = append(out, v)
		}
	}
	return out
}
