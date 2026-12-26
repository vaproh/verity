package public

import (
	"context"
	"net/http"
	"time"

	"github.com/vaproh/verity/internal/api/middleware"
	"github.com/vaproh/verity/internal/storage"
)

type arenaStatsResponse struct {
	Window             string `json:"window"`
	ChallengesCreated  int    `json:"challenges_created"`
	ChallengesVerified int    `json:"challenges_verified"`
	TokensVerified     int    `json:"tokens_verified"`
	Blocked            int    `json:"blocked"`
	AgentBlocked       int    `json:"agent_blocked"`
	AgentLimited       int    `json:"agent_limited"`
	IntegrityHits      int    `json:"integrity_hits"`
	GeneratedAt        string `json:"generated_at"`
}

// ArenaStats serves coarse public 24-hour aggregate counters for the showcase
// Arena. It is unauthenticated and deliberately carries no site, user or IP
// detail; field definitions are documented in docs/API.md.
func (h *Handler) ArenaStats(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	if h.Engine != nil && !h.Engine.AllowArenaStats(h.IP.Resolve(r), now) {
		w.Header().Set("Retry-After", "60")
		middleware.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return
	}
	// Cache the aggregate for 30s server-side so unauthenticated bursts do not
	// repeatedly scan SQLite (production only; tests need fresh counts).
	cacheEnabled := h.Cfg != nil && h.Cfg.Env == "production"
	h.arenaMu.Lock()
	if cacheEnabled && h.arenaCache != nil && now.Sub(h.arenaAt) < 30*time.Second {
		st := *h.arenaCache
		at := h.arenaAt
		h.arenaMu.Unlock()
		h.writeArenaStats(w, st, at)
		return
	}
	h.arenaMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	st, err := h.Store.PublicArenaStats(ctx, now.Add(-24*time.Hour))
	if err != nil {
		h.Log.Error("arena stats lookup failed", "error", err)
		w.Header().Set("Cache-Control", "no-store")
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if cacheEnabled {
		h.arenaMu.Lock()
		h.arenaCache = &st
		h.arenaAt = now
		h.arenaMu.Unlock()
	}
	h.writeArenaStats(w, st, now)
}

func (h *Handler) writeArenaStats(w http.ResponseWriter, st storage.ArenaStats, at time.Time) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "public, max-age=30")
	middleware.WriteJSON(w, http.StatusOK, arenaStatsResponse{
		Window:             "24h",
		ChallengesCreated:  st.ChallengesCreated,
		ChallengesVerified: st.ChallengesVerified,
		TokensVerified:     st.TokensVerified,
		Blocked:            st.Blocked,
		AgentBlocked:       st.AgentBlocked,
		AgentLimited:       st.AgentLimited,
		IntegrityHits:      st.IntegrityHits,
		GeneratedAt:        at.Format(time.RFC3339),
	})
}
