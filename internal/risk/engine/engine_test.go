package engine_test

import (
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/risk/engine"
	"github.com/vaproh/verity/internal/risk/policies"
)

const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

func chromeHeaders() http.Header {
	h := make(http.Header)
	h.Set("Accept", "application/json")
	h.Set("Accept-Language", "en-US,en;q=0.9")
	h.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	h.Set("Sec-Fetch-Site", "cross-site")
	h.Set("Sec-Fetch-Mode", "cors")
	h.Set("Sec-Fetch-Dest", "empty")
	h.Set("Sec-CH-UA", `"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"`)
	h.Set("Sec-CH-UA-Platform", `"Windows"`)
	h.Set("Sec-CH-UA-Mobile", "?0")
	return h
}

func cleanBrowser() domain.BrowserReport {
	return domain.BrowserReport{Present: true, JS: true, WebCrypto: true, Worker: true, InitMS: 14}
}

// chromeInput is calibration case 1: a real Chrome request over https with full
// fetch headers, matching client hints, valid telemetry and a new session.
func chromeInput() *domain.RiskInput {
	return &domain.RiskInput{
		Request: domain.RequestMeta{
			UserAgent: chromeUA,
			Method:    "POST",
			Path:      "/api/v1/challenges",
			Origin:    "https://app.example.com",
			Host:      "captcha.example.com",
			Scheme:    "https",
			Header:    chromeHeaders(),
		},
		Browser: cleanBrowser(),
		Session: domain.SessionFacts{New: true},
	}
}

func pythonInput() *domain.RiskInput {
	h := make(http.Header)
	h.Set("Accept", "*/*")
	h.Set("Accept-Encoding", "identity")
	return &domain.RiskInput{
		Request: domain.RequestMeta{
			UserAgent: "python-requests/2.32.3",
			Method:    "POST",
			Path:      "/api/v1/challenges",
			Scheme:    "https",
			Header:    h,
		},
		Session: domain.SessionFacts{New: true},
	}
}

func curlInput() *domain.RiskInput {
	h := make(http.Header)
	h.Set("Accept", "*/*")
	return &domain.RiskInput{
		Request: domain.RequestMeta{
			UserAgent: "curl/8.4.0",
			Method:    "POST",
			Path:      "/api/v1/challenges",
			Scheme:    "https",
			Header:    h,
		},
		Session: domain.SessionFacts{New: true},
	}
}

func headlessInput() *domain.RiskInput {
	in := chromeInput()
	in.Request.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36"
	return in
}

func returningChromeInput() *domain.RiskInput {
	in := chromeInput()
	in.Session = domain.SessionFacts{
		New:           false,
		TokenSupplied: true,
		TokenValid:    true,
		ID:            "ses_existing",
		AgeSeconds:    3600,
		VerifiedCount: 2,
		UAChanged:     false,
		CookieStatus:  "match",
	}
	return in
}

func evalDefault(t *testing.T, in *domain.RiskInput) domain.RiskReport {
	t.Helper()
	return engine.New(policies.Default()).Evaluate(in)
}

func findSignal(t *testing.T, rep domain.RiskReport, name string) domain.Signal {
	t.Helper()
	for _, s := range rep.Signals {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("signal %q not found in report %+v", name, rep)
	return domain.Signal{}
}

func mustBand(t *testing.T, rep domain.RiskReport, band, action string) {
	t.Helper()
	if rep.Band != band || rep.Action != action {
		t.Fatalf("score %d: got band/action %s/%s, want %s/%s (summary %q)", rep.Score, rep.Band, rep.Action, band, action, rep.Summary)
	}
}

func TestCalibrationRealChromePassive(t *testing.T) {
	rep := evalDefault(t, chromeInput())
	if rep.Score > 19 {
		t.Fatalf("clean Chrome score = %d, want <= 19", rep.Score)
	}
	if rep.Score != 8 {
		t.Fatalf("clean Chrome score = %d, want 8", rep.Score)
	}
	mustBand(t, rep, domain.BandPassive, domain.ActionAllow)
	if rep.Summary != "score 8 (passive): session.token +8" {
		t.Fatalf("unexpected summary %q", rep.Summary)
	}
	for _, name := range []string{"ua.present", "ua.browser", "ua.os", "ua.consistency", "headers.accept", "headers.sec_fetch", "headers.sec_ch_ua", "browser.report", "browser.capabilities", "browser.init"} {
		s := findSignal(t, rep, name)
		if !s.Available || s.Points != 0 || s.Disposition != domain.DispositionNormal {
			t.Fatalf("signal %s = %+v, want available normal 0", name, s)
		}
	}
	if s := findSignal(t, rep, "session.token"); s.Points != 8 || s.Disposition != domain.DispositionUnknown || !s.Available {
		t.Fatalf("session.token = %+v, want available unknown +8", s)
	}
}

func TestCalibrationSameChromeNoBrowserReportMonitor(t *testing.T) {
	in := chromeInput()
	in.Browser = domain.BrowserReport{Present: false}
	rep := evalDefault(t, in)
	if rep.Score < 20 || rep.Score > 39 {
		t.Fatalf("no-report score = %d, want [20,39]", rep.Score)
	}
	if rep.Score != 20 {
		t.Fatalf("no-report score = %d, want 20", rep.Score)
	}
	mustBand(t, rep, domain.BandMonitor, domain.ActionMonitor)
	if s := findSignal(t, rep, "browser.report"); !s.Available || s.Points != 12 || s.Disposition != domain.DispositionSuspicious {
		t.Fatalf("browser.report = %+v, want suspicious +12", s)
	}
	for _, name := range []string{"browser.capabilities", "browser.init"} {
		s := findSignal(t, rep, name)
		if s.Available || s.Points != 0 || s.Disposition != domain.DispositionUnknown {
			t.Fatalf("%s = %+v, want unavailable unknown 0", name, s)
		}
	}
}

func TestCalibrationPythonRequestsChallenge(t *testing.T) {
	rep := evalDefault(t, pythonInput())
	if rep.Score < 40 || rep.Score > 69 {
		t.Fatalf("python-requests score = %d, want [40,69]", rep.Score)
	}
	if rep.Score != 52 {
		t.Fatalf("python-requests score = %d, want 52", rep.Score)
	}
	mustBand(t, rep, domain.BandChallenge, domain.ActionChallenge)
	if s := findSignal(t, rep, "ua.http_library"); !s.Available || s.Points != 27 || s.Disposition != domain.DispositionSuspicious || s.Value != "python-requests" {
		t.Fatalf("ua.http_library = %+v", s)
	}
	if s := findSignal(t, rep, "ua.browser"); !s.Available || s.Points != 5 || s.Disposition != domain.DispositionSuspicious {
		t.Fatalf("ua.browser = %+v", s)
	}
	if rep.Summary != "score 52 (challenge): ua.http_library +27, browser.report +12, session.token +8, ua.browser +5" {
		t.Fatalf("unexpected summary %q", rep.Summary)
	}
}

func TestCalibrationCurlChallenge(t *testing.T) {
	rep := evalDefault(t, curlInput())
	if rep.Score < 40 || rep.Score > 69 {
		t.Fatalf("curl score = %d, want [40,69]", rep.Score)
	}
	mustBand(t, rep, domain.BandChallenge, domain.ActionChallenge)
	if s := findSignal(t, rep, "ua.http_library"); !s.Available || s.Value != "curl" || s.Points != 27 {
		t.Fatalf("ua.http_library = %+v", s)
	}
}

func TestCalibrationHeadlessChromeChallenge(t *testing.T) {
	rep := evalDefault(t, headlessInput())
	if rep.Score < 40 || rep.Score > 69 {
		t.Fatalf("headless score = %d, want [40,69]", rep.Score)
	}
	if rep.Score != 44 {
		t.Fatalf("headless score = %d, want 44", rep.Score)
	}
	mustBand(t, rep, domain.BandChallenge, domain.ActionChallenge)
	if s := findSignal(t, rep, "ua.automation"); !s.Available || s.Points != 36 || s.Value != "headlesschrome" || s.Disposition != domain.DispositionSuspicious {
		t.Fatalf("ua.automation = %+v", s)
	}
}

func TestCalibrationReturningChromeTrustLower(t *testing.T) {
	fresh := evalDefault(t, chromeInput())
	rep := evalDefault(t, returningChromeInput())
	if !(rep.Score < fresh.Score) {
		t.Fatalf("returning session score %d not lower than fresh %d", rep.Score, fresh.Score)
	}
	if rep.Score != 0 {
		t.Fatalf("returning verified score = %d, want clamped 0", rep.Score)
	}
	mustBand(t, rep, domain.BandPassive, domain.ActionAllow)
	if s := findSignal(t, rep, "session.history"); !s.Available || s.Points != -6 || s.Disposition != domain.DispositionNormal {
		t.Fatalf("session.history = %+v, want normal -6", s)
	}
	if s := findSignal(t, rep, "session.ua"); !s.Available || s.Points != 0 {
		t.Fatalf("session.ua = %+v", s)
	}
}

func TestCalibrationTokenReuseStrong(t *testing.T) {
	in := chromeInput()
	in.Behavior.TokenReuse10m = 1
	rep := evalDefault(t, in)
	if rep.Score < 70 {
		t.Fatalf("token reuse score = %d, want >= 70", rep.Score)
	}
	if rep.Band == domain.BandPassive || rep.Band == domain.BandMonitor {
		t.Fatalf("token reuse band = %s, want strong or block", rep.Band)
	}
	mustBand(t, rep, domain.BandStrong, domain.ActionStrongChallenge)
	if s := findSignal(t, rep, "behavior.token_reuse"); !s.Available || s.Points != 77 || s.Disposition != domain.DispositionConfirmedAbuse {
		t.Fatalf("behavior.token_reuse = %+v", s)
	}

	// Even a returning verified session must stay >= 70 on token reuse.
	ret := returningChromeInput()
	ret.Behavior.TokenReuse10m = 1
	rep2 := evalDefault(t, ret)
	if rep2.Score < 70 {
		t.Fatalf("returning token reuse score = %d, want >= 70", rep2.Score)
	}

	// Three or more reuse events escalates.
	in.Behavior.TokenReuse10m = 3
	rep3 := evalDefault(t, in)
	if rep3.Score <= rep.Score {
		t.Fatalf("repeated token reuse score %d not higher than single %d", rep3.Score, rep.Score)
	}
	if s := findSignal(t, rep3, "behavior.token_reuse"); s.Points != 86 || s.Disposition != domain.DispositionConfirmedAbuse {
		t.Fatalf("repeated token_reuse = %+v", s)
	}
}

func TestCalibrationNetworkUnavailableAndBlocked(t *testing.T) {
	cfg := domain.DefaultSiteConfig().Risk
	cfg.Collectors.Network = true
	ev := engine.New(policies.FromSiteConfig(cfg))

	noFeed := chromeInput()
	repNoFeed := ev.Evaluate(noFeed)
	for _, name := range []string{"network.reputation", "network.hosting", "network.vpn_proxy"} {
		s := findSignal(t, repNoFeed, name)
		if s.Available || s.Points != 0 || s.Disposition != domain.DispositionUnknown {
			t.Fatalf("%s without feed = %+v, want unavailable 0", name, s)
		}
	}

	enabledNothing := chromeInput()
	enabledNothing.Network = domain.NetworkFacts{FeedConfigured: true, FeedNames: []string{"blocklist", "hosting", "vpn"}}
	repNothing := ev.Evaluate(enabledNothing)
	if repNothing.Score != repNoFeed.Score {
		t.Fatalf("feed-configured clean score %d != no-feed score %d", repNothing.Score, repNoFeed.Score)
	}
	if s := findSignal(t, repNothing, "network.reputation"); !s.Available || s.Points != 0 || s.Disposition != domain.DispositionNormal {
		t.Fatalf("clean reputation = %+v", s)
	}

	blocked := chromeInput()
	blocked.Network = domain.NetworkFacts{FeedConfigured: true, FeedNames: []string{"blocklist"}, Blocklisted: true, BlocklistFeed: "blocklist"}
	repBlocked := ev.Evaluate(blocked)
	if s := findSignal(t, repBlocked, "network.reputation"); !s.Available || s.Points != 54 || s.Value != "blocklist" || s.Disposition != domain.DispositionConfirmedAbuse {
		t.Fatalf("blocked reputation = %+v", s)
	}
	if repBlocked.Score != repNoFeed.Score+54 {
		t.Fatalf("blocked score %d != clean %d + 54", repBlocked.Score, repNoFeed.Score)
	}

	hosted := chromeInput()
	hosted.Network = domain.NetworkFacts{FeedConfigured: true, FeedNames: []string{"hosting"}, Hosting: true, HostingFeed: "hosting"}
	repHosted := ev.Evaluate(hosted)
	if s := findSignal(t, repHosted, "network.hosting"); !s.Available || s.Points != 5 || s.Disposition != domain.DispositionUnknown {
		t.Fatalf("hosting signal = %+v", s)
	}
	if repHosted.Score != repNoFeed.Score+5 {
		t.Fatalf("hosted score = %d, want %d", repHosted.Score, repNoFeed.Score+5)
	}
}

func TestCalibrationBrowserReportIsNeverNegativeTrust(t *testing.T) {
	with := evalDefault(t, chromeInput())
	if s := findSignal(t, with, "browser.report"); !s.Available || s.Points != 0 || s.Disposition != domain.DispositionNormal {
		t.Fatalf("present report must contribute 0: %+v", s)
	}
	without := chromeInput()
	without.Browser = domain.BrowserReport{Present: false}
	repWithout := evalDefault(t, without)
	if !(repWithout.Score > with.Score) {
		t.Fatalf("missing report score %d not higher than present %d", repWithout.Score, with.Score)
	}
	if s := findSignal(t, repWithout, "browser.report"); s.Points != 12 || s.Disposition != domain.DispositionSuspicious {
		t.Fatalf("missing report signal = %+v", s)
	}
	jsOff := chromeInput()
	jsOff.Browser.JS = false
	repJSOff := evalDefault(t, jsOff)
	if s := findSignal(t, repJSOff, "browser.report"); s.Points != 23 || s.Disposition != domain.DispositionSuspicious {
		t.Fatalf("js=false report signal = %+v", s)
	}
	if repJSOff.Score <= with.Score {
		t.Fatalf("js=false score %d not higher than clean %d", repJSOff.Score, with.Score)
	}
}

func TestCalibrationEmptyEverythingStrong(t *testing.T) {
	rep := evalDefault(t, &domain.RiskInput{})
	if rep.Score < 70 {
		t.Fatalf("empty input score = %d, want >= 70", rep.Score)
	}
	if rep.Band != domain.BandStrong && rep.Band != domain.BandBlock {
		t.Fatalf("empty input band = %s, want strong or block", rep.Band)
	}
	if rep.Score != 80 {
		t.Fatalf("empty input score = %d, want 80", rep.Score)
	}
	if rep.Summary != "score 80 (strong): ua.present +63, browser.report +12, ua.browser +5" {
		t.Fatalf("unexpected summary %q", rep.Summary)
	}
	nilRep := evalDefault(t, nil)
	if nilRep.Score != rep.Score || nilRep.Band != rep.Band {
		t.Fatalf("nil input report = %+v, want same as empty", nilRep)
	}
}

func TestCalibrationDisabledCollectorsAndMissingSignals(t *testing.T) {
	p := policies.Default()
	p.Collectors = domain.RiskCollectors{}
	rep := engine.New(p).Evaluate(&domain.RiskInput{})
	if rep.Score != 0 || rep.Band != domain.BandPassive || rep.Action != domain.ActionAllow {
		t.Fatalf("all collectors disabled = %+v, want 0 passive allow", rep)
	}
	if len(rep.Signals) != 0 {
		t.Fatalf("all collectors disabled produced %d signals", len(rep.Signals))
	}
	if rep.Summary != "score 0 (passive): no risk signals" {
		t.Fatalf("unexpected summary %q", rep.Summary)
	}

	// Disabling the browser collector must not increase risk.
	p2 := policies.Default()
	p2.Collectors.Browser = false
	rep2 := engine.New(p2).Evaluate(&domain.RiskInput{})
	full := evalDefault(t, &domain.RiskInput{})
	if rep2.Score > full.Score {
		t.Fatalf("disabling browser collector raised score from %d to %d", full.Score, rep2.Score)
	}
	// Missing signals / unavailable signals never contribute.
	for _, s := range rep2.Signals {
		if strings.HasPrefix(s.Name, "browser.") {
			t.Fatalf("disabled browser collector emitted %s", s.Name)
		}
	}
}

func TestCalibrationThresholdConfigChangesBands(t *testing.T) {
	in := pythonInput()
	base := evalDefault(t, in)
	if base.Score != 52 || base.Band != domain.BandChallenge {
		t.Fatalf("base python report = %+v", base)
	}

	cfg := domain.DefaultSiteConfig().Risk
	cfg.Thresholds = domain.RiskThresholds{PassiveApprove: 60, Monitor: 70, Challenge: 80, Strong: 90}
	rep := engine.New(policies.FromSiteConfig(cfg)).Evaluate(in)
	if rep.Score != 52 {
		t.Fatalf("score changed with thresholds: %d", rep.Score)
	}
	mustBand(t, rep, domain.BandPassive, domain.ActionAllow)

	cfg.Thresholds = domain.RiskThresholds{PassiveApprove: 10, Monitor: 30, Challenge: 50, Strong: 80}
	rep = engine.New(policies.FromSiteConfig(cfg)).Evaluate(in)
	mustBand(t, rep, domain.BandStrong, domain.ActionStrongChallenge)

	cfg.Thresholds = domain.RiskThresholds{PassiveApprove: 10, Monitor: 30, Challenge: 50, Strong: 70}
	cfg.WeightOverrides = map[string]float64{"behavior.token_reuse": 5}
	reuse := chromeInput()
	reuse.Behavior.TokenReuse10m = 1
	rep = engine.New(policies.FromSiteConfig(cfg)).Evaluate(reuse)
	if rep.Score != 100 {
		t.Fatalf("max clamp score = %d, want 100", rep.Score)
	}
	mustBand(t, rep, domain.BandBlock, domain.ActionBlock)
}

func TestWeightOverrides(t *testing.T) {
	cfg := domain.DefaultSiteConfig().Risk

	cfg.WeightOverrides = map[string]float64{"ua.http_library": 0}
	rep := engine.New(policies.FromSiteConfig(cfg)).Evaluate(pythonInput())
	if s := findSignal(t, rep, "ua.http_library"); s.Points != 0 {
		t.Fatalf("weight 0 signal points = %d, want 0", s.Points)
	}
	if rep.Score != 25 {
		t.Fatalf("weight 0 score = %d, want 25", rep.Score)
	}
	mustBand(t, rep, domain.BandMonitor, domain.ActionMonitor)

	cfg.WeightOverrides = map[string]float64{"ua.http_library": 2}
	rep = engine.New(policies.FromSiteConfig(cfg)).Evaluate(pythonInput())
	if s := findSignal(t, rep, "ua.http_library"); s.Points != 54 {
		t.Fatalf("weight 2 signal points = %d, want 54", s.Points)
	}
	if rep.Score != 79 {
		t.Fatalf("weight 2 score = %d, want 79", rep.Score)
	}
	mustBand(t, rep, domain.BandStrong, domain.ActionStrongChallenge)
}

func TestScoreClamping(t *testing.T) {
	p := policies.Default()
	p.Baseline = -100
	rep := engine.New(p).Evaluate(chromeInput())
	if rep.Score != 0 || rep.Band != domain.BandPassive {
		t.Fatalf("negative baseline report = %+v", rep)
	}

	p = policies.Default()
	p.Baseline = 500
	rep = engine.New(p).Evaluate(chromeInput())
	if rep.Score != 100 || rep.Band != domain.BandBlock || rep.Action != domain.ActionBlock {
		t.Fatalf("high baseline report = %+v", rep)
	}

	p = policies.Default()
	p.MaxScore = 40
	rep = engine.New(p).Evaluate(pythonInput())
	if rep.Score != 40 {
		t.Fatalf("custom max score = %d, want 40", rep.Score)
	}

	p = policies.Default()
	p.MinScore = 30
	rep = engine.New(p).Evaluate(chromeInput())
	if rep.Score != 30 {
		t.Fatalf("custom min score = %d, want 30", rep.Score)
	}
}

func TestEvaluateDoesNotMutateInputAndIsDeterministic(t *testing.T) {
	in := chromeInput()
	in.Behavior.TokenReuse10m = 1
	in.Session = domain.SessionFacts{New: false, TokenValid: true, VerifiedCount: 1, CookieStatus: "match"}
	beforeUA := in.Request.UserAgent
	beforeScheme := in.Request.Scheme
	beforeHeaders := in.Request.Header.Clone()
	beforeBrowser := in.Browser
	beforeSession := in.Session
	beforeBehavior := in.Behavior
	beforeNetwork := in.Network

	ev := engine.New(policies.Default())
	rep1 := ev.Evaluate(in)
	rep2 := ev.Evaluate(in)

	if !reflect.DeepEqual(in.Session, beforeSession) || !reflect.DeepEqual(in.Behavior, beforeBehavior) ||
		!reflect.DeepEqual(in.Browser, beforeBrowser) || !reflect.DeepEqual(in.Network, beforeNetwork) ||
		!reflect.DeepEqual(in.Request.Header, beforeHeaders) || in.Request.UserAgent != beforeUA ||
		in.Request.Scheme != beforeScheme {
		t.Fatalf("Evaluate mutated its input")
	}
	if !reflect.DeepEqual(rep1, rep2) {
		t.Fatalf("Evaluate is not deterministic:\n%+v\n%+v", rep1, rep2)
	}
	if !strings.HasPrefix(rep1.Summary, "score ") {
		t.Fatalf("summary missing score prefix: %q", rep1.Summary)
	}
}

func TestEvaluateConcurrent(t *testing.T) {
	ev := engine.New(policies.Default())
	in := chromeInput()
	first := ev.Evaluate(in)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rep := ev.Evaluate(in)
			if rep.Score != first.Score || rep.Summary != first.Summary || len(rep.Signals) != len(first.Signals) {
				t.Errorf("concurrent evaluation mismatch: %+v", rep)
			}
		}()
	}
	wg.Wait()
}

func TestSummaryTopFourContributors(t *testing.T) {
	in := chromeInput()
	in.Behavior.TokenReuse10m = 1
	in.Behavior.SessionMismatch10m = 1
	in.Browser = domain.BrowserReport{}
	rep := evalDefault(t, in)
	// Verify the summary lists at most four positive contributors.
	colon := strings.Index(rep.Summary, ": ")
	if colon < 0 {
		t.Fatalf("summary missing colon: %q", rep.Summary)
	}
	parts := strings.Split(rep.Summary[colon+2:], ", ")
	if len(parts) > 4 {
		t.Fatalf("summary lists %d contributors, want <= 4: %q", len(parts), rep.Summary)
	}
}
