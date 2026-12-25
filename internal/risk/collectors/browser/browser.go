// Package browser collects risk signals from client browser telemetry.
// Telemetry is an unverified claim and is never treated as negative trust.
package browser

import (
	"fmt"

	"github.com/vaproh/verity/internal/domain"
)

func sig(name string, value any, conf float64, available bool, explanation, disposition string, points int) domain.Signal {
	return domain.Signal{
		Name:        name,
		Category:    domain.CategoryBrowser,
		Value:       value,
		Confidence:  conf,
		Available:   available,
		Explanation: explanation,
		Disposition: disposition,
		Points:      points,
	}
}

// Collect returns the browser telemetry risk signals for in.
func Collect(in *domain.RiskInput) []domain.Signal {
	var r domain.BrowserReport
	if in != nil {
		r = in.Browser
	}
	out := make([]domain.Signal, 0, 3)

	// browser.report
	if !r.Present {
		out = append(out, sig("browser.report", "missing", 0.8, true, "no browser telemetry: script did not run or was not reported", domain.DispositionSuspicious, 15))
	} else if !r.JS {
		out = append(out, sig("browser.report", "js=false", 0.9, true, "browser telemetry present but JavaScript is disabled", domain.DispositionSuspicious, 25))
	} else {
		out = append(out, sig("browser.report", "js=true", 0.5, true, "browser telemetry present with JavaScript enabled", domain.DispositionNormal, 0))
	}

	// browser.capabilities
	if !r.Present {
		out = append(out, sig("browser.capabilities", "unavailable", 0, false, "no browser telemetry to evaluate capabilities", domain.DispositionUnknown, 0))
	} else {
		switch {
		case !r.WebCrypto:
			out = append(out, sig("browser.capabilities", fmt.Sprintf("webcrypto=false,worker=%t", r.Worker), 0.6, true, "browser report claims WebCrypto is unavailable", domain.DispositionSuspicious, 6))
		case !r.Worker:
			out = append(out, sig("browser.capabilities", "webcrypto=true,worker=false", 0.5, true, "browser report claims Web Worker is unavailable", domain.DispositionUnknown, 4))
		default:
			out = append(out, sig("browser.capabilities", "webcrypto=true,worker=true", 0.5, true, "WebCrypto and Web Worker available per report", domain.DispositionNormal, 0))
		}
	}

	// browser.init
	if !r.Present {
		out = append(out, sig("browser.init", "unavailable", 0, false, "no browser telemetry to evaluate initialization time", domain.DispositionUnknown, 0))
	} else if r.InitMS <= 0 || r.InitMS > 5000 {
		out = append(out, sig("browser.init", r.InitMS, 0.6, true, "browser initialization time is implausible", domain.DispositionSuspicious, 6))
	} else {
		out = append(out, sig("browser.init", r.InitMS, 0.5, true, "browser initialization time is plausible", domain.DispositionNormal, 0))
	}

	return out
}
