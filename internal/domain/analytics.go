package domain

// Analytics is the admin analytics aggregate response. Times are Unix milliseconds.
type Analytics struct {
	Range           string              `json:"range"`
	From            int64               `json:"from"`
	To              int64               `json:"to"`
	Interval        string              `json:"interval"` // "hour" or "day"
	Totals          AnalyticsTotals     `json:"totals"`
	Series          []AnalyticsPoint    `json:"series"`
	ChallengeTypes  []ChallengeTypeStat `json:"challenge_types"`
	RiskBands       []RiskBandStat      `json:"risk_bands"`
	Latency         LatencyStats        `json:"latency"`
	Completion      CompletionStats     `json:"completion"`
	RateLimitEvents int                 `json:"rate_limit_events"`
	TopActions      []ActionStat        `json:"top_actions"`
}

type AnalyticsTotals struct {
	Requests         int     `json:"requests"`
	ChallengesIssued int     `json:"challenges_issued"`
	PassiveApproved  int     `json:"passive_approved"`
	Verified         int     `json:"verified"`
	Failed           int     `json:"failed"`
	SuccessRate      float64 `json:"success_rate"`
	Blocked          int     `json:"blocked"`
	RateLimited      int     `json:"rate_limited"`
}

type AnalyticsPoint struct {
	T           int64 `json:"t"`
	Requests    int   `json:"requests"`
	Verified    int   `json:"verified"`
	Failed      int   `json:"failed"`
	Blocked     int   `json:"blocked"`
	RateLimited int   `json:"rate_limited"`
}

type ChallengeTypeStat struct {
	Type            string   `json:"type"`
	Issued          int      `json:"issued"`
	Verified        int      `json:"verified"`
	Failed          int      `json:"failed"`
	AvgVerifyMS     float64  `json:"avg_verify_ms"`
	P50CompletionMS *float64 `json:"p50_completion_ms"`
	P95CompletionMS *float64 `json:"p95_completion_ms"`
}

type RiskBandStat struct {
	Band  string `json:"band"`
	Count int    `json:"count"`
}

type LatencyStats struct {
	VerifyP50MS *float64 `json:"verify_p50_ms"`
	VerifyP95MS *float64 `json:"verify_p95_ms"`
}

type CompletionStats struct {
	P50MS *float64 `json:"p50_ms"`
	P95MS *float64 `json:"p95_ms"`
}

type ActionStat struct {
	Action string `json:"action"`
	Count  int    `json:"count"`
}
