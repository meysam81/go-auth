package sessiontest

import (
	"bytes"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/session"
)

// rotateRow is one line of the outcome table of [session.Rotator].
type rotateRow struct {
	name string
	run  func(t *testing.T, p *probe)
}

var rotateRows = []rotateRow{
	{"EndedFamilyIsRefused", rotateEndedFamily},
	{"UnknownToken", rotateUnknownToken},
	{"PendingTokenIsRefused", rotatePendingToken},
	{"YoungPendingIsRetry", rotateYoungPending},
	{"CurrentIsRotated", rotateCurrent},
	{"NoGraceIsReuse", rotateNoGrace},
	{"EarlyClockIsRefused", rotateEarlyClock},
	{"InsideWindowIsReplayed", rotateInsideWindow},
	{"ErasedSuccessorIsRefused", rotateErasedSuccessor},
	{"NotHeadMinusOneIsReuse", rotateNotHeadMinusOne},
	{"PastWindowIsReuse", rotatePastWindow},
}

// rotateTable proves the outcome table line by line, each with both sides of
// every boundary and with the writes it allows.
func rotateTable(t *testing.T, p *probe) {
	for _, row := range rotateRows {
		t.Run(row.name, func(t *testing.T) {
			sub := *p
			sub.subject = p.h.NewSubject(t)
			row.run(t, &sub)
		})
	}
}

// present asks for a rotation of row at now and requires the outcome want and
// that nothing was written, but for the end of the family on a reuse.
func (p *probe) present(t *testing.T, why string, f *fam, row *session.TokenRow, now time.Time, want session.RotateOutcome) session.RotateResult {
	t.Helper()
	r := p.rotationOf(t, f, row, now)
	got := p.rotates(t, why, r, now, want)
	if want == session.RotateReuseDetected {
		f.end(now)
	}
	p.unchanged(t, why, *f)
	p.noToken(t, why+": the token offered as successor", r.Next.Digest)
	return got
}

func rotateEndedFamily(t *testing.T, p *probe) {
	pending, revoked, f := p.pending(t, exact), p.revoked(t, exact), p.live(t, exact)
	p.present(t, "a pending family", &pending, &pending.rows[0], exact, session.RotateRefused)
	p.present(t, "a revoked family", &revoked, &revoked.rows[0], exact, session.RotateRefused)
	end := f.rec.ExpiresAt
	p.present(t, "at the expiry of the family", &f, &f.rows[0], end, session.RotateRefused)
	p.present(t, "one microsecond after the expiry of the family", &f, &f.rows[0], end.Add(tick), session.RotateRefused)
	p.startRotation(t, &f, end.Add(-tick))
	p.unchanged(t, "one microsecond before the expiry of the family", f)
	// The window of a rotated token does not outlive the family either.
	g := p.live(t, exact)
	p.rotate(t, &g, end.Add(-time.Second))
	p.present(t, "a rotated token at the expiry of the family", &g, &g.rows[0], end, session.RotateRefused)
}

func rotateUnknownToken(t *testing.T, p *probe) {
	f, other := p.live(t, exact), p.live(t, exact)
	unknown := session.TokenRow{Digest: p.digest(t), Generation: 1}
	p.present(t, "a digest nobody holds", &f, &unknown, exact, session.RotateUnknown)
	p.present(t, "the token of another family", &f, &other.rows[0], exact, session.RotateUnknown)
	p.unchanged(t, "the other family", other)
}

func rotatePendingToken(t *testing.T, p *probe) {
	f := p.live(t, exact)
	p.startRotation(t, &f, exact)
	for _, after := range []time.Duration{0, pendingFor, time.Hour} {
		p.present(t, "a successor that was never activated", &f, &f.rows[1], exact.Add(after), session.RotateRefused)
	}
}

// Two tabs refresh at once. The second must neither get a second successor nor
// be taken for a thief.
func rotateYoungPending(t *testing.T, p *probe) {
	f := p.live(t, exact)
	p.startRotation(t, &f, exact)
	p.present(t, "while another rotation runs", &f, &f.rows[0], exact, session.RotateRetry)
	p.present(t, "from a clock that runs behind", &f, &f.rows[0], exact.Add(-time.Minute), session.RotateRetry)
	p.present(t, "one microsecond before the pending successor is too old", &f, &f.rows[0], exact.Add(pendingFor-tick), session.RotateRetry)
	p.startRotation(t, &f, exact.Add(pendingFor))
	p.unchanged(t, "when the pending successor is too old", f)
}

// A crash between the two steps must cost the client nothing, so the presented
// token stays current until the successor is activated.
func rotateCurrent(t *testing.T, p *probe) {
	f := p.live(t, exact)
	other := p.live(t, exact)
	abandoned := p.startRotation(t, &f, exact)
	p.unchanged(t, "after a rotation", f)
	p.startRotation(t, &f, exact.Add(time.Minute))
	p.unchanged(t, "after a rotation that replaced an abandoned one", f)
	p.noToken(t, "the abandoned successor", abandoned.Next.Digest)
	p.unchanged(t, "another family of the subject", other)

	bare := p.live(t, exact)
	r := p.rotationOf(t, &bare, &bare.rows[0], exact)
	r.Successor, r.Grace = nil, 0
	p.rotates(t, "a rotation without a grace window", r, exact, session.RotateRotated)
	bare.rows = append(bare.rows, r.Next)
	p.unchanged(t, "after a rotation without a grace window", bare)
}

// Without a window the second use of a token ends the family at once (RFC 9700,
// section 4.14.2).
func rotateNoGrace(t *testing.T, p *probe) {
	for _, now := range []time.Time{exact, exact.Add(-time.Minute), exact.Add(time.Hour)} {
		f := p.live(t, exact.Add(-time.Hour))
		p.rotate(t, &f, exact)
		r := p.rotationOf(t, &f, &f.rows[0], now)
		r.Successor, r.Grace = nil, 0
		p.rotates(t, "a rotated token without a grace window", r, now, session.RotateReuseDetected)
		f.end(now)
		p.unchanged(t, "after the reuse", f)
	}
}

// A request that began before the activation carries an earlier instant, by at
// most the deadline and the skew. Anything earlier comes from a wrong clock.
func rotateEarlyClock(t *testing.T, p *probe) {
	f := p.live(t, exact.Add(-time.Hour))
	p.rotate(t, &f, exact)
	bound := exact.Add(-pendingFor - skew)
	p.present(t, "one microsecond too early", &f, &f.rows[0], bound.Add(-tick), session.RotateRefused)
	p.present(t, "as early as a slow request can be", &f, &f.rows[0], bound, session.RotateReplayed)
}

func rotateInsideWindow(t *testing.T, p *probe) {
	f := p.live(t, exact)
	p.rotate(t, &f, exact)
	for _, after := range []time.Duration{0, time.Second, grace, grace + skew - tick} {
		p.present(t, "inside the window", &f, &f.rows[0], exact.Add(after), session.RotateReplayed)
	}
}

// A successor that is gone early was erased by a sweep or made without a
// window. Neither is a sign of theft.
func rotateErasedSuccessor(t *testing.T, p *probe) {
	f := p.live(t, exact)
	r := p.rotationOf(t, &f, &f.rows[0], exact)
	r.Successor = nil
	p.rotates(t, "a rotation that seals no successor", r, exact, session.RotateRotated)
	f.rows = append(f.rows, r.Next)
	p.activate(t, "it", &f, r.Next.Digest, exact, true)
	p.present(t, "one microsecond before the end of the window", &f, &f.rows[0], exact.Add(grace+skew-tick), session.RotateRefused)
	p.present(t, "at the end of the window", &f, &f.rows[0], exact.Add(grace+skew), session.RotateReuseDetected)
}

// The attack: a thief rotated the token, and rotated again. The owner's token
// is older than the head by two, also when all of it took a second.
func rotateNotHeadMinusOne(t *testing.T, p *probe) {
	f := p.live(t, exact)
	p.rotate(t, &f, exact)
	p.rotate(t, &f, exact.Add(time.Second))
	p.present(t, "a token whose successor was rotated", &f, &f.rows[0], exact.Add(2*time.Second), session.RotateReuseDetected)
}

func rotatePastWindow(t *testing.T, p *probe) {
	for _, after := range []time.Duration{grace + skew, grace + skew + tick, time.Hour} {
		f := p.live(t, exact)
		p.rotate(t, &f, exact)
		p.present(t, "past the window", &f, &f.rows[0], exact.Add(after), session.RotateReuseDetected)
	}
}

func replayAnswersTheHead(t *testing.T, p *probe) {
	f := p.live(t, exact)
	for i := range 3 {
		now := exact.Add(time.Duration(i) * time.Minute)
		r := p.rotate(t, &f, now)
		got := p.present(t, "a replay", &f, &f.rows[i], now.Add(time.Second), session.RotateReplayed)
		if !bytes.Equal(got.Successor, r.Successor) {
			t.Fatalf("replay %d: the successor is not the one sealed for this rotation", i)
		}
		if !bytes.Equal(got.SuccessorDigest, r.Next.Digest) {
			t.Fatalf("replay %d: the digest is not the one of the head token", i)
		}
		if want := f.rec.Generation; got.Generation != want {
			t.Fatalf("replay %d: generation = %d, want %d", i, got.Generation, want)
		}
	}
	// The head has a rotation in flight: the replay still answers the head, not
	// the pending successor behind it.
	p.startRotation(t, &f, exact.Add(2*time.Minute))
	got := p.present(t, "a replay beside a rotation of the head", &f, &f.rows[2], exact.Add(2*time.Minute), session.RotateReplayed)
	if field := roundtrip.Diff(got.SuccessorDigest, f.rows[3].Digest); field != "" {
		t.Fatal("a replay beside a rotation of the head answered another token than the head")
	}
}

// The store ends the family in the step that detects the reuse: were it left to
// the caller, a crash between the two would leave a thief signed in.
func reuseEndsTheFamily(t *testing.T, p *probe) {
	f := p.live(t, exact)
	other := p.live(t, exact)
	p.rotate(t, &f, exact)
	now := exact.Add(time.Hour)
	r := p.startRotation(t, &f, now)
	p.present(t, "a reuse beside a rotation in flight", &f, &f.rows[0], now, session.RotateReuseDetected)
	p.activate(t, "the rotation in flight after a reuse", &f, r.Next.Digest, now, false)
	p.present(t, "the reused token once more", &f, &f.rows[0], now, session.RotateRefused)
	p.present(t, "the head after a reuse", &f, &f.rows[1], now, session.RotateRefused)
	p.unchanged(t, "another family of the subject", other)
}
