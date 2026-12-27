package admin

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/vaproh/verity/internal/api/middleware"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/policy"
	"github.com/vaproh/verity/internal/storage"
)

type policyPreviewRequest struct {
	Expression string               `json:"expression,omitempty"`
	Policy     *domain.PolicyConfig `json:"policy,omitempty"`
	Request    policyRequest        `json:"request"`
}

type policyRequest struct {
	SiteID           string            `json:"site_id"`
	Action           string            `json:"action"`
	Hostname         string            `json:"hostname"`
	Path             string            `json:"path"`
	Method           string            `json:"method"`
	UserAgent        string            `json:"user_agent"`
	Browser          string            `json:"browser"`
	OS               string            `json:"os"`
	Device           string            `json:"device"`
	Origin           string            `json:"origin"`
	Language         string            `json:"language"`
	Country          string            `json:"country"`
	ASN              string            `json:"asn"`
	Network          string            `json:"network"`
	IP               string            `json:"ip"`
	TrustState       string            `json:"trust_state"`
	AgentClass       string            `json:"agent_class"`
	AgentVerified    bool              `json:"agent_verified"`
	Risk             int               `json:"risk"`
	SolveMS          int               `json:"solve_ms"`
	ChallengesPerMin int               `json:"challenges_per_min"`
	VisitorID        string            `json:"visitor_id"`
	Headers          map[string]string `json:"headers"`
}

func (r policyRequest) toPolicyRequest(now time.Time) policy.Request {
	return policy.Request{
		SiteID: r.SiteID, Action: r.Action, Hostname: r.Hostname, Path: r.Path, Method: r.Method,
		UserAgent: r.UserAgent, Browser: r.Browser, OS: r.OS, Device: r.Device, Origin: r.Origin,
		Language: r.Language, Country: r.Country, ASN: r.ASN, Network: r.Network, IP: r.IP,
		TrustState: r.TrustState, AgentClass: r.AgentClass, AgentVerified: r.AgentVerified,
		Risk: r.Risk, SolveMS: r.SolveMS, ChallengesPerMin: r.ChallengesPerMin,
		VisitorID: r.VisitorID, Headers: r.Headers, Now: now,
	}
}

// EvaluatePolicy handles POST /api/v1/admin/sites/{id}/policies/evaluate.
// It previews a site's policy (or an unsaved policy draft in the body) against
// a context, and optionally evaluates a single expression.
func (h *Handler) EvaluatePolicy(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	ctx := r.Context()
	id := r.PathValue("id")
	site, cfg, err := h.Store.GetSiteWithConfig(ctx, id)
	if err != nil {
		if err == storage.ErrNotFound {
			middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
			return
		}
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if site.Internal {
		middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
		return
	}
	var body policyPreviewRequest
	if err := middleware.DecodeJSON(r, 64<<10, &body); err != nil {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	preq := body.Request.toPolicyRequest(h.now().UTC())
	preq.SiteID = id
	p := cfg.Policies.ToPolicy()
	if body.Policy != nil {
		p = body.Policy.ToPolicy()
	}
	if err := policy.Validate(p); err != nil {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	resp := map[string]any{}
	if body.Expression != "" {
		ok, eerr := policy.EvalExpression(body.Expression, preq, p.SharedLists)
		resp["expression"] = body.Expression
		resp["matched"] = ok
		if eerr != nil {
			resp["expression_error"] = eerr.Error()
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	decision := policy.Evaluate(preq, p)
	resp["decision"] = decision
	writeJSON(w, http.StatusOK, resp)
}

// PolicyPresets handles GET /api/v1/admin/policies/presets.
func (h *Handler) PolicyPresets(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	out := map[string]policy.Policy{}
	for _, name := range []string{"balanced", "strict", "privacy", "permissive"} {
		if p, err := policy.Preset(name); err == nil {
			out[name] = p
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"presets": out})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
