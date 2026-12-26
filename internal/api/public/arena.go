package public

import (
	"context"
	"net/http"
	"time"

	"github.com/vaproh/verity/internal/api/middleware"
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
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	st, err := h.Store.PublicArenaStats(ctx, now.Add(-24*time.Hour))
	if err != nil {
		h.Log.Error("arena stats lookup failed", "error", err)
		w.Header().Set("Cache-Control", "no-store")
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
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
		GeneratedAt:        now.Format(time.RFC3339),
	})
}
