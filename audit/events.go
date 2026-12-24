package audit

import "github.com/meysam81/go-auth/v2/amr"

// Event is one thing that happened. It is implemented only by the structs of
// this package, each passed by value: the set is closed, so that no caller can
// add a field that carries a credential. (Go cannot stop another package from
// embedding one of the structs. No package of this module does it, and [Slog]
// refuses the result.)
type Event interface {
	// Kind is the stable snake_case name.
	Kind() Kind
	// Refusal selects warning level.
	Refusal() bool
	sealed()
}

// Kind is a stable event name. The zero value is never emitted.
type Kind string

// NoKind is the zero Kind. No event has it.
const NoKind Kind = ""

// The kind of each event. Alerting is built on these values: they do not change.
const (
	KindSessionMinted          Kind = "session_minted"
	KindSessionRefused         Kind = "session_refused"
	KindSessionRefreshed       Kind = "session_refreshed"
	KindSessionReuseDetected   Kind = "session_reuse_detected"
	KindSessionReauthenticated Kind = "session_reauthenticated"
	KindSessionRevoked         Kind = "session_revoked"
	KindSubjectSessionsRevoked Kind = "subject_sessions_revoked"
	KindSubjectSessionsPurged  Kind = "subject_sessions_purged"
	KindTokenIssued            Kind = "token_issued"
	KindTokenConsumed          Kind = "token_consumed"
	KindTokenRefused           Kind = "token_refused"
	KindAttemptsExceeded       Kind = "attempts_exceeded"
	KindTOTPEnrolled           Kind = "totp_enrolled"
	KindTOTPConfirmed          Kind = "totp_confirmed"
	KindTOTPVerified           Kind = "totp_verified"
	KindTOTPRefused            Kind = "totp_refused"
	KindTOTPDisabled           Kind = "totp_disabled"
	KindTOTPRemoved            Kind = "totp_removed"
	KindRecoveryGenerated      Kind = "recovery_generated"
	KindRecoveryUsed           Kind = "recovery_used"
	KindRecoveryRefused        Kind = "recovery_refused"
	KindRecoveryRemoved        Kind = "recovery_removed"
	KindPasswordRefused        Kind = "password_refused"
	KindPasswordSucceeded      Kind = "password_succeeded"
	KindStepUpMarked           Kind = "step_up_marked"
	KindStepUpLifted           Kind = "step_up_lifted"
	KindChallengeStarted       Kind = "challenge_started"
	KindChallengeCompleted     Kind = "challenge_completed"
	KindChallengeRefused       Kind = "challenge_refused"
	KindPasskeyRegistered      Kind = "passkey_registered"
	KindPasskeySignedIn        Kind = "passkey_signed_in"
	KindSecondFactorVerified   Kind = "second_factor_verified"
	KindWebAuthnRefused        Kind = "webauthn_refused"
	KindPasskeyCloneSuspected  Kind = "passkey_clone_suspected" //nolint:gosec // G101: an event name, not a credential
	KindFederationStarted      Kind = "federation_started"
	KindFederationVerified     Kind = "federation_verified"
	KindFederationRefused      Kind = "federation_refused"
	KindRequestRefused         Kind = "request_refused"
)

// Reason is a closed set of refusal causes. The zero value is not a cause.
type Reason string

// NoReason is the zero Reason. It is not a cause.
const NoReason Reason = ""

// The refusal causes. They are for the log, never for a client.
const (
	ReasonMalformed         Reason = "malformed"
	ReasonUnknown           Reason = "unknown"
	ReasonNotActive         Reason = "not_active"
	ReasonExpired           Reason = "expired"
	ReasonIdle              Reason = "idle"
	ReasonUsed              Reason = "used"
	ReasonCredentialChanged Reason = "credential_changed" //nolint:gosec // G101: a refusal cause, not a credential
	ReasonMintRaced         Reason = "mint_raced"
	ReasonNotAdmitted       Reason = "not_admitted"
	ReasonFactorRequired    Reason = "factor_required"
	ReasonLocked            Reason = "locked"
	ReasonReplayed          Reason = "replayed"
	ReasonFlow              Reason = "flow"
	ReasonBinding           Reason = "binding"
	ReasonSignature         Reason = "signature"
	ReasonClaims            Reason = "claims"
	ReasonProvider          Reason = "provider"
	ReasonInput             Reason = "input"
	ReasonSubject           Reason = "subject"
	ReasonOrigin            Reason = "origin"
	ReasonFetchSite         Reason = "fetch_site"
	ReasonTooManyFailures   Reason = "too_many_failures"
)

// SessionMinted records a new session family. Replaced names the family it takes the
// place of, if any.
type SessionMinted struct {
	Subject  string
	Family   string
	Replaced string
	Methods  []amr.Method
}

// Kind returns [KindSessionMinted].
func (SessionMinted) Kind() Kind { return KindSessionMinted }

// Refusal reports false: the event is logged at info.
func (SessionMinted) Refusal() bool { return false }

func (SessionMinted) sealed() {}

// SessionRefused records a session that was not accepted. Family is empty when no
// family matched.
type SessionRefused struct {
	Family string
	Reason Reason
}

// Kind returns [KindSessionRefused].
func (SessionRefused) Kind() Kind { return KindSessionRefused }

// Refusal reports true: the event is logged at warning.
func (SessionRefused) Refusal() bool { return true }

func (SessionRefused) sealed() {}

// SessionRefreshed records a rotated refresh token. Replayed is true when an earlier
// rotation was answered again with the same successor.
type SessionRefreshed struct {
	Subject    string
	Family     string
	Generation uint64
	Replayed   bool
}

// Kind returns [KindSessionRefreshed].
func (SessionRefreshed) Kind() Kind { return KindSessionRefreshed }

// Refusal reports false: the event is logged at info.
func (SessionRefreshed) Refusal() bool { return false }

func (SessionRefreshed) sealed() {}

// SessionReuseDetected records a refresh token presented after it was spent; its
// family is ended.
type SessionReuseDetected struct {
	Subject string
	Family  string
}

// Kind returns [KindSessionReuseDetected].
func (SessionReuseDetected) Kind() Kind { return KindSessionReuseDetected }

// Refusal reports true: the event is logged at warning.
func (SessionReuseDetected) Refusal() bool { return true }

func (SessionReuseDetected) sealed() {}

// SessionReauthenticated records a new proof of the subject in a live family.
type SessionReauthenticated struct {
	Subject string
	Family  string
	Methods []amr.Method
}

// Kind returns [KindSessionReauthenticated].
func (SessionReauthenticated) Kind() Kind { return KindSessionReauthenticated }

// Refusal reports false: the event is logged at info.
func (SessionReauthenticated) Refusal() bool { return false }

func (SessionReauthenticated) sealed() {}

// SessionRevoked records the end of one session family.
type SessionRevoked struct {
	Subject string
	Family  string
}

// Kind returns [KindSessionRevoked].
func (SessionRevoked) Kind() Kind { return KindSessionRevoked }

// Refusal reports false: the event is logged at info.
func (SessionRevoked) Refusal() bool { return false }

func (SessionRevoked) sealed() {}

// SubjectSessionsRevoked records the end of a subject's session families, Count of
// them. Kept names the one family left live, if any.
type SubjectSessionsRevoked struct {
	Subject string
	Kept    string
	Count   int
}

// Kind returns [KindSubjectSessionsRevoked].
func (SubjectSessionsRevoked) Kind() Kind { return KindSubjectSessionsRevoked }

// Refusal reports false: the event is logged at info.
func (SubjectSessionsRevoked) Refusal() bool { return false }

func (SubjectSessionsRevoked) sealed() {}

// SubjectSessionsPurged records that every session record of a subject was removed.
type SubjectSessionsPurged struct {
	Subject string
}

// Kind returns [KindSubjectSessionsPurged].
func (SubjectSessionsPurged) Kind() Kind { return KindSubjectSessionsPurged }

// Refusal reports false: the event is logged at info.
func (SubjectSessionsPurged) Refusal() bool { return false }

func (SubjectSessionsPurged) sealed() {}

// TokenIssued records a one-time token made for a purpose.
type TokenIssued struct {
	Purpose string
	Subject string
}

// Kind returns [KindTokenIssued].
func (TokenIssued) Kind() Kind { return KindTokenIssued }

// Refusal reports false: the event is logged at info.
func (TokenIssued) Refusal() bool { return false }

func (TokenIssued) sealed() {}

// TokenConsumed records a one-time token spent.
type TokenConsumed struct {
	Purpose string
	Subject string
}

// Kind returns [KindTokenConsumed].
func (TokenConsumed) Kind() Kind { return KindTokenConsumed }

// Refusal reports false: the event is logged at info.
func (TokenConsumed) Refusal() bool { return false }

func (TokenConsumed) sealed() {}

// TokenRefused records a one-time token that was not accepted.
type TokenRefused struct {
	Purpose string
	Reason  Reason
}

// Kind returns [KindTokenRefused].
func (TokenRefused) Kind() Kind { return KindTokenRefused }

// Refusal reports true: the event is logged at warning.
func (TokenRefused) Refusal() bool { return true }

func (TokenRefused) sealed() {}

// AttemptsExceeded records an attempt budget that ran out. It never names the key
// that was counted.
type AttemptsExceeded struct {
	Budget   string
	Scope    string
	Decision string
}

// Kind returns [KindAttemptsExceeded].
func (AttemptsExceeded) Kind() Kind { return KindAttemptsExceeded }

// Refusal reports true: the event is logged at warning.
func (AttemptsExceeded) Refusal() bool { return true }

func (AttemptsExceeded) sealed() {}

// TOTPEnrolled records a pending TOTP enrolment.
type TOTPEnrolled struct {
	Subject string
}

// Kind returns [KindTOTPEnrolled].
func (TOTPEnrolled) Kind() Kind { return KindTOTPEnrolled }

// Refusal reports false: the event is logged at info.
func (TOTPEnrolled) Refusal() bool { return false }

func (TOTPEnrolled) sealed() {}

// TOTPConfirmed records a TOTP enrolment that became active.
type TOTPConfirmed struct {
	Subject string
}

// Kind returns [KindTOTPConfirmed].
func (TOTPConfirmed) Kind() Kind { return KindTOTPConfirmed }

// Refusal reports false: the event is logged at info.
func (TOTPConfirmed) Refusal() bool { return false }

func (TOTPConfirmed) sealed() {}

// TOTPVerified records an accepted TOTP code.
type TOTPVerified struct {
	Subject string
}

// Kind returns [KindTOTPVerified].
func (TOTPVerified) Kind() Kind { return KindTOTPVerified }

// Refusal reports false: the event is logged at info.
func (TOTPVerified) Refusal() bool { return false }

func (TOTPVerified) sealed() {}

// TOTPRefused records a TOTP code that was not accepted.
type TOTPRefused struct {
	Subject string
	Reason  Reason
}

// Kind returns [KindTOTPRefused].
func (TOTPRefused) Kind() Kind { return KindTOTPRefused }

// Refusal reports true: the event is logged at warning.
func (TOTPRefused) Refusal() bool { return true }

func (TOTPRefused) sealed() {}

// TOTPDisabled records a TOTP factor switched off by the library. It is logged at
// warning: the owner should be told.
type TOTPDisabled struct {
	Subject string
	Reason  Reason
}

// Kind returns [KindTOTPDisabled].
func (TOTPDisabled) Kind() Kind { return KindTOTPDisabled }

// Refusal reports true: the event is logged at warning.
func (TOTPDisabled) Refusal() bool { return true }

func (TOTPDisabled) sealed() {}

// TOTPRemoved records a TOTP factor removed by the application.
type TOTPRemoved struct {
	Subject string
}

// Kind returns [KindTOTPRemoved].
func (TOTPRemoved) Kind() Kind { return KindTOTPRemoved }

// Refusal reports false: the event is logged at info.
func (TOTPRemoved) Refusal() bool { return false }

func (TOTPRemoved) sealed() {}

// RecoveryGenerated records a new set of Count recovery codes.
type RecoveryGenerated struct {
	Subject string
	Count   int
}

// Kind returns [KindRecoveryGenerated].
func (RecoveryGenerated) Kind() Kind { return KindRecoveryGenerated }

// Refusal reports false: the event is logged at info.
func (RecoveryGenerated) Refusal() bool { return false }

func (RecoveryGenerated) sealed() {}

// RecoveryUsed records a spent recovery code; Remaining are left.
type RecoveryUsed struct {
	Subject   string
	Remaining int
}

// Kind returns [KindRecoveryUsed].
func (RecoveryUsed) Kind() Kind { return KindRecoveryUsed }

// Refusal reports false: the event is logged at info.
func (RecoveryUsed) Refusal() bool { return false }

func (RecoveryUsed) sealed() {}

// RecoveryRefused records a recovery code that was not accepted.
type RecoveryRefused struct {
	Subject string
	Reason  Reason
}

// Kind returns [KindRecoveryRefused].
func (RecoveryRefused) Kind() Kind { return KindRecoveryRefused }

// Refusal reports true: the event is logged at warning.
func (RecoveryRefused) Refusal() bool { return true }

func (RecoveryRefused) sealed() {}

// RecoveryRemoved records the removal of a subject's recovery codes.
type RecoveryRemoved struct {
	Subject string
}

// Kind returns [KindRecoveryRemoved].
func (RecoveryRemoved) Kind() Kind { return KindRecoveryRemoved }

// Refusal reports false: the event is logged at info.
func (RecoveryRemoved) Refusal() bool { return false }

func (RecoveryRemoved) sealed() {}

// PasswordRefused records a refused password sign-in. Matched is true when the
// password was right and the sign-in was refused all the same. It carries no
// identifier, because that is an address.
type PasswordRefused struct {
	Decision string
	Matched  bool
}

// Kind returns [KindPasswordRefused].
func (PasswordRefused) Kind() Kind { return KindPasswordRefused }

// Refusal reports true: the event is logged at warning.
func (PasswordRefused) Refusal() bool { return true }

func (PasswordRefused) sealed() {}

// PasswordSucceeded records a successful password sign-in. It carries no
// identifier, because that is an address.
type PasswordSucceeded struct{}

// Kind returns [KindPasswordSucceeded].
func (PasswordSucceeded) Kind() Kind { return KindPasswordSucceeded }

// Refusal reports false: the event is logged at info.
func (PasswordSucceeded) Refusal() bool { return false }

func (PasswordSucceeded) sealed() {}

// StepUpMarked records an identifier that now needs a second step. It carries no
// identifier, because that is an address.
type StepUpMarked struct{}

// Kind returns [KindStepUpMarked].
func (StepUpMarked) Kind() Kind { return KindStepUpMarked }

// Refusal reports true: the event is logged at warning.
func (StepUpMarked) Refusal() bool { return true }

func (StepUpMarked) sealed() {}

// StepUpLifted records that such a mark was removed. It carries no identifier,
// because that is an address.
type StepUpLifted struct{}

// Kind returns [KindStepUpLifted].
func (StepUpLifted) Kind() Kind { return KindStepUpLifted }

// Refusal reports false: the event is logged at info.
func (StepUpLifted) Refusal() bool { return false }

func (StepUpLifted) sealed() {}

// ChallengeStarted records a second-step or step-up challenge handed out.
type ChallengeStarted struct {
	Subject string
	Class   string
	Action  string
}

// Kind returns [KindChallengeStarted].
func (ChallengeStarted) Kind() Kind { return KindChallengeStarted }

// Refusal reports false: the event is logged at info.
func (ChallengeStarted) Refusal() bool { return false }

func (ChallengeStarted) sealed() {}

// ChallengeCompleted records a challenge that was met, and the methods that met it.
type ChallengeCompleted struct {
	Subject string
	Class   string
	Action  string
	Methods []amr.Method
}

// Kind returns [KindChallengeCompleted].
func (ChallengeCompleted) Kind() Kind { return KindChallengeCompleted }

// Refusal reports false: the event is logged at info.
func (ChallengeCompleted) Refusal() bool { return false }

func (ChallengeCompleted) sealed() {}

// ChallengeRefused records a challenge that was not met. Subject is empty when it is
// not known.
type ChallengeRefused struct {
	Subject string
	Class   string
	Reason  Reason
}

// Kind returns [KindChallengeRefused].
func (ChallengeRefused) Kind() Kind { return KindChallengeRefused }

// Refusal reports true: the event is logged at warning.
func (ChallengeRefused) Refusal() bool { return true }

func (ChallengeRefused) sealed() {}

// PasskeyRegistered records a verified registration that is offered to the store.
type PasskeyRegistered struct {
	Subject       string
	CredentialRef string
	UserVerified  bool
}

// Kind returns [KindPasskeyRegistered].
func (PasskeyRegistered) Kind() Kind { return KindPasskeyRegistered }

// Refusal reports false: the event is logged at info.
func (PasskeyRegistered) Refusal() bool { return false }

func (PasskeyRegistered) sealed() {}

// PasskeySignedIn records a verified sign-in with a passkey. CounterRegressed says
// that a backup-eligible credential's counter did not advance past a non-zero
// stored one (WebAuthn Level 3 section 7.2); it is a signal and is not acted on.
type PasskeySignedIn struct {
	Subject          string
	CredentialRef    string
	UserVerified     bool
	CounterRegressed bool
}

// Kind returns [KindPasskeySignedIn].
func (PasskeySignedIn) Kind() Kind { return KindPasskeySignedIn }

// Refusal reports false: the event is logged at info.
func (PasskeySignedIn) Refusal() bool { return false }

func (PasskeySignedIn) sealed() {}

// SecondFactorVerified records a verified WebAuthn second factor. CounterRegressed
// means what it means in PasskeySignedIn.
type SecondFactorVerified struct {
	Subject          string
	CredentialRef    string
	UserVerified     bool
	CounterRegressed bool
}

// Kind returns [KindSecondFactorVerified].
func (SecondFactorVerified) Kind() Kind { return KindSecondFactorVerified }

// Refusal reports false: the event is logged at info.
func (SecondFactorVerified) Refusal() bool { return false }

func (SecondFactorVerified) sealed() {}

// WebAuthnRefused records a WebAuthn ceremony that was not accepted.
type WebAuthnRefused struct {
	Purpose string
	Subject string
	Reason  Reason
}

// Kind returns [KindWebAuthnRefused].
func (WebAuthnRefused) Kind() Kind { return KindWebAuthnRefused }

// Refusal reports true: the event is logged at warning.
func (WebAuthnRefused) Refusal() bool { return true }

func (WebAuthnRefused) sealed() {}

// PasskeyCloneSuspected records a credential whose signature counter suggests a
// copy of it exists. New is true when the suspicion was not already marked.
type PasskeyCloneSuspected struct {
	Subject       string
	CredentialRef string
	New           bool
}

// Kind returns [KindPasskeyCloneSuspected].
func (PasskeyCloneSuspected) Kind() Kind { return KindPasskeyCloneSuspected }

// Refusal reports true: the event is logged at warning.
func (PasskeyCloneSuspected) Refusal() bool { return true }

func (PasskeyCloneSuspected) sealed() {}

// FederationStarted records the start of a sign-in or link with an identity provider.
type FederationStarted struct {
	Provider string
	Purpose  string
}

// Kind returns [KindFederationStarted].
func (FederationStarted) Kind() Kind { return KindFederationStarted }

// Refusal reports false: the event is logged at info.
func (FederationStarted) Refusal() bool { return false }

func (FederationStarted) sealed() {}

// FederationVerified records verified facts from an identity provider.
type FederationVerified struct {
	Provider string
	Purpose  string
}

// Kind returns [KindFederationVerified].
func (FederationVerified) Kind() Kind { return KindFederationVerified }

// Refusal reports false: the event is logged at info.
func (FederationVerified) Refusal() bool { return false }

func (FederationVerified) sealed() {}

// FederationRefused records an answer from an identity provider that was not
// accepted.
type FederationRefused struct {
	Provider string
	Reason   Reason
}

// Kind returns [KindFederationRefused].
func (FederationRefused) Kind() Kind { return KindFederationRefused }

// Refusal reports true: the event is logged at warning.
func (FederationRefused) Refusal() bool { return true }

func (FederationRefused) sealed() {}

// RequestRefused records a request refused before any credential was read, such as
// one from another origin.
type RequestRefused struct {
	Reason Reason
}

// Kind returns [KindRequestRefused].
func (RequestRefused) Kind() Kind { return KindRequestRefused }

// Refusal reports true: the event is logged at warning.
func (RequestRefused) Refusal() bool { return true }

func (RequestRefused) sealed() {}
