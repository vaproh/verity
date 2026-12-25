package domain

import (
	"net/http"
	"time"
)

// Signal is one explainable observation produced by a risk collector.
// Points is the base risk contribution before confidence and policy weights
// are applied; positive raises risk, negative lowers it. Unavailable signals
// contribute nothing and must have Available=false.
type Signal struct {
	Name        string  `json:"name"`
	Category    string  `json:"category"`
	Value       any     `json:"value"`
	Confidence  float64 `json:"confidence"`
	Available   bool    `json:"available"`
	Explanation string  `json:"explanation"`
	Disposition string  `json:"disposition"`
	Points      int     `json:"points"`
}

// RiskReport is the explainable result of evaluating a request.
type RiskReport struct {
	Score   int      `json:"score"`
	Band    string   `json:"band"`
	Action  string   `json:"action"`
	Signals []Signal `json:"signals"`
	Summary string   `json:"summary,omitempty"`
}

// BrowserReport is privacy-preserving telemetry claimed by the widget.
// It is treated as an unverified claim, never as proof.
type BrowserReport struct {
	Present   bool `json:"-"`
	JS        bool `json:"js"`
	WebCrypto bool `json:"webcrypto"`
	Worker    bool `json:"worker"`
	InitMS    int  `json:"init_ms"`
}

// RequestMeta is the server-observed request context available to collectors.
type RequestMeta struct {
	UserAgent     string
	Method        string
	Path          string
	Origin        string
	Host          string
	Scheme        string // "https" or "http" as seen by the server
	Header        http.Header
	IP            string // resolved client IP (honours trusted proxies only)
	IPHash        string
	SessionCookie string // value of the verity_session cookie, if any
}

// SessionFacts summarises server-side session state for risk analysis.
type SessionFacts struct {
	New             bool // no valid session existed; a new one was created
	TokenSupplied   bool // a session token was supplied by the client
	TokenValid      bool // the supplied token matched a live session of this site
	TokenInvalid    bool // a token was supplied but was unknown, expired or for another site
	ID              string
	AgeSeconds      int
	VerifiedCount   int
	PriorChallenges int
	UAChanged       bool   // request UA hash differs from the session's original UA
	CookieStatus    string // "none", "match" or "mismatch"
}

// BehaviorFacts are recent abuse counters for this session/IP.
type BehaviorFacts struct {
	SessionChallenges10m int // challenge creations for this session in the last 10 minutes
	IPChallenges10m      int // challenge creations for this IP in the last 10 minutes
	IPRequests1m         int // challenge creation requests for this IP in the last minute
	SessionFailures10m   int // failed verifications for this session in the last 10 minutes
	FastCompletions10m   int // implausibly fast successful interactive solves for this session
	TokenReuse10m        int // verification token reuse attempts recorded for this IP
	SessionMismatch10m   int // verify attempts with a foreign/missing session for this IP
	EndpointAbuse10m     int // verify attempts against unknown challenges for this IP
}

// NetworkFacts is the optional network reputation lookup result for an IP.
// FeedConfigured is false when no reputation feed is loaded.
type NetworkFacts struct {
	FeedConfigured bool
	FeedNames      []string
	Blocklisted    bool
	BlocklistFeed  string
	Hosting        bool
	HostingFeed    string
	VPN            bool
	Proxy          bool
}

// RiskInput is everything the risk engine is allowed to look at.
type RiskInput struct {
	Now      time.Time
	SiteID   string
	Action   string
	Config   SiteConfig
	Request  RequestMeta
	Browser  BrowserReport
	Session  SessionFacts
	Behavior BehaviorFacts
	Network  NetworkFacts
}
