package domain

// Provider identifiers. "passive" is internal (no user interaction).
const (
	ProviderPassive    = "passive"
	ProviderPoW        = "pow"
	ProviderArithmetic = "arithmetic"
	ProviderImage      = "image"
	ProviderText       = "text"
	ProviderAudio      = "audio"
	ProviderCognitive  = "cognitive"
)

// ProviderTypes returns the user-facing challenge providers.
func ProviderTypes() []string {
	return []string{ProviderPoW, ProviderArithmetic, ProviderImage, ProviderText, ProviderAudio, ProviderCognitive}
}

// ChallengeState is the explicit lifecycle state of a challenge.
type ChallengeState string

const (
	StateCreated   ChallengeState = "CREATED"
	StateIssued    ChallengeState = "ISSUED"
	StateVerifying ChallengeState = "VERIFYING"
	StateVerified  ChallengeState = "VERIFIED"
	StateFailed    ChallengeState = "FAILED"
	StateExhausted ChallengeState = "EXHAUSTED"
	StateExpired   ChallengeState = "EXPIRED"
)

// CanTransition reports whether s may move to next.
func (s ChallengeState) CanTransition(next ChallengeState) bool {
	switch s {
	case StateCreated:
		return next == StateIssued || next == StateExpired
	case StateIssued:
		return next == StateVerifying || next == StateExpired
	case StateVerifying:
		return next == StateVerified || next == StateFailed || next == StateExpired
	case StateFailed:
		return next == StateVerifying || next == StateExhausted || next == StateExpired
	case StateExhausted:
		return next == StateExpired
	}
	return false
}

// Terminal reports whether the state can never transition again (except late expiry cleanup).
func (s ChallengeState) Terminal() bool {
	return s == StateVerified || s == StateExhausted || s == StateExpired
}

// Risk bands and resulting actions.
const (
	BandPassive   = "passive"
	BandMonitor   = "monitor"
	BandChallenge = "challenge"
	BandStrong    = "strong"
	BandBlock     = "block"

	ActionAllow           = "allow"
	ActionMonitor         = "monitor"
	ActionChallenge       = "challenge"
	ActionStrongChallenge = "strong_challenge"
	ActionBlock           = "block"
)

// Signal dispositions.
const (
	DispositionNormal         = "normal"
	DispositionSuspicious     = "suspicious"
	DispositionConfirmedAbuse = "confirmed_abuse"
	DispositionUnknown        = "unknown"
)

// Signal categories.
const (
	CategoryUserAgent = "useragent"
	CategoryHeaders   = "headers"
	CategoryBrowser   = "browser"
	CategorySession   = "session"
	CategoryBehavior  = "behavior"
	CategoryNetwork   = "network"
)

// Audit / rate-limit event scopes.
const (
	ScopeChallenge     = "challenge"       // challenge creation throttled
	ScopeVerify        = "verify"          // verification throttled
	ScopeSiteVerify    = "siteverify"      // server-side redemption throttled
	ScopeLogin         = "login"           // admin login throttled
	ScopeTokenReuse    = "token_reuse"     // verification token replay attempt
	ScopeSessionBad    = "session_bad"     // verify attempt with mismatched session
	ScopeEndpointAbuse = "endpoint_abuse"  // verify attempts against unknown challenges
	ScopeOriginDenied  = "origin_denied"   // disallowed browser origin
	ScopeFastComplete  = "fast_completion" // implausibly fast interactive solve (bucket = session id)
)
