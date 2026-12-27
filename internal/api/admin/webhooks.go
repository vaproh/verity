package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/vaproh/verity/internal/api/middleware"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/pq"
	"github.com/vaproh/verity/internal/storage"
	"github.com/vaproh/verity/internal/token"
)

var webhookEventTypes = []string{
	"challenge.blocked",
	"agent.blocked",
	"agent.policy_decision",
	"traffic.mode_changed",
	"integrity.canary_hit",
	"integrity.public_marker_hit",
	"auth.login_locked",
	"poison.hit",
	"policy.match",
}

func isWebhookEvent(ev string) bool {
	for _, v := range webhookEventTypes {
		if v == ev {
			return true
		}
	}
	return false
}

func validWebhookURL(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" || u.User != nil {
		return "", false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", false
	}
	return u.String(), true
}

type webhookJob struct {
	siteID string
	event  string
	data   json.RawMessage
	ts     time.Time
}

type webhookDispatcher struct {
	store   storage.Store
	log     *slog.Logger
	client  *http.Client
	backoff []time.Duration
	ch      chan webhookJob
}

func newWebhookDispatcher(store storage.Store, log *slog.Logger) *webhookDispatcher {
	if log == nil {
		log = slog.Default()
	}
	d := &webhookDispatcher{
		store: store, log: log, ch: make(chan webhookJob, 256),
		backoff: []time.Duration{time.Second, 5 * time.Second, 30 * time.Second},
		client: &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	go d.loop()
	return d
}

// Emit enqueues an event for asynchronous webhook delivery. It never blocks
// request handling; when the bounded queue is full the event is dropped.
func (d *webhookDispatcher) Emit(siteID, event string, data any) {
	if d == nil {
		return
	}
	raw := []byte("{}")
	if data != nil {
		if b, err := json.Marshal(data); err == nil {
			raw = b
		}
	}
	select {
	case d.ch <- webhookJob{siteID: siteID, event: event, data: json.RawMessage(raw), ts: time.Now()}:
	default:
		d.log.Warn("webhook queue full; event dropped", "event", event)
	}
}

func (d *webhookDispatcher) loop() {
	for job := range d.ch {
		d.dispatch(job)
	}
}

func (d *webhookDispatcher) dispatch(job webhookJob) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	hooks, err := d.store.ListWebhooks(ctx, "")
	cancel()
	if err != nil {
		d.log.Warn("webhook lookup failed", "event", job.event, "error", err)
		return
	}
	for _, wh := range hooks {
		if !wh.Enabled {
			continue
		}
		if wh.SiteID != nil && *wh.SiteID != "" && *wh.SiteID != job.siteID {
			continue
		}
		if !webhookSubscribed(wh.Events, job.event) {
			continue
		}
		d.deliver(wh, job)
	}
}

func webhookSubscribed(events []string, event string) bool {
	if len(events) == 0 {
		return true
	}
	for _, ev := range events {
		if ev == event {
			return true
		}
	}
	return false
}

func (d *webhookDispatcher) deliver(wh domain.Webhook, job webhookJob) {
	type payload struct {
		Event  string          `json:"event"`
		SiteID string          `json:"site_id,omitempty"`
		TS     int64           `json:"ts"`
		Data   json.RawMessage `json:"data"`
	}
	body, err := json.Marshal(payload{Event: job.event, SiteID: job.siteID, TS: job.ts.Unix(), Data: job.data})
	if err != nil {
		return
	}
	attempts := len(d.backoff) + 1
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			time.Sleep(d.backoff[attempt-1])
		}
		ts := time.Now().Unix()
		msg := strconv.FormatInt(ts, 10) + "." + string(body)
		sig := pq.MAC([]byte(wh.Secret), msg)
		req, rerr := http.NewRequest(http.MethodPost, wh.URL, bytes.NewReader(body))
		if rerr != nil {
			lastErr = rerr
			break
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "Verity-Webhook/1")
		req.Header.Set("Verity-Event", job.event)
		req.Header.Set("Verity-Signature", "t="+strconv.FormatInt(ts, 10)+",v1="+sig)
		resp, derr := d.client.Do(req)
		if derr != nil {
			lastErr = derr
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return
		}
		lastErr = fmt.Errorf("status %d", resp.StatusCode)
	}
	d.log.Warn("webhook delivery failed", "event", job.event, "url", wh.URL, "error", lastErr)
}

// --- admin webhook endpoints ---

// ListWebhooks handles GET /api/v1/admin/webhooks.
func (h *Handler) ListWebhooks(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	siteID := strings.TrimSpace(r.URL.Query().Get("site_id"))
	if siteID != "" {
		if _, ok := h.requireSite(w, r, siteID); !ok {
			return
		}
	}
	hooks, err := h.Store.ListWebhooks(r.Context(), siteID)
	if err != nil {
		h.Log.Error("list webhooks failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"webhooks": hooks})
}

// CreateWebhook handles POST /api/v1/admin/webhooks.
func (h *Handler) CreateWebhook(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	var req struct {
		SiteID string   `json:"site_id"`
		URL    string   `json:"url"`
		Events []string `json:"events"`
	}
	if err := middleware.DecodeJSON(r, 16<<10, &req); err != nil {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	target, ok := validWebhookURL(req.URL)
	if !ok {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "url must be an absolute http(s) URL without userinfo")
		return
	}
	events := make([]string, 0, len(req.Events))
	seen := map[string]bool{}
	for _, ev := range req.Events {
		ev = strings.TrimSpace(ev)
		if !isWebhookEvent(ev) {
			middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "unsupported webhook event type")
			return
		}
		if !seen[ev] {
			seen[ev] = true
			events = append(events, ev)
		}
	}
	var siteIDPtr *string
	if sid := strings.TrimSpace(req.SiteID); sid != "" {
		site, ok := h.requireSite(w, r, sid)
		if !ok {
			return
		}
		siteIDPtr = &site.ID
	}
	sec, err := token.Random(32)
	if err != nil {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	secret := "whsec_" + sec
	wh := &domain.Webhook{
		ID: token.NewID("wh", 12), SiteID: siteIDPtr, URL: target, Secret: secret,
		Events: events, Enabled: true, CreatedAt: h.now().UTC(),
	}
	if err := h.Store.CreateWebhook(r.Context(), wh); err != nil {
		h.Log.Error("create webhook failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	h.audit(r.Context(), h.siteIDOf(wh.SiteID), "webhook.created", "info", "webhook created", map[string]any{
		"webhook_id": wh.ID, "url": wh.URL, "events": events,
	})
	middleware.WriteJSON(w, http.StatusCreated, map[string]any{"webhook": wh, "secret": secret})
}

// UpdateWebhook handles PATCH /api/v1/admin/webhooks/{id} (enable/disable or events).
func (h *Handler) UpdateWebhook(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	id := r.PathValue("id")
	var req struct {
		Enabled *bool    `json:"enabled"`
		Events  []string `json:"events"`
	}
	if err := middleware.DecodeJSON(r, 16<<10, &req); err != nil {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	var events []string
	if req.Events != nil {
		seen := map[string]bool{}
		for _, ev := range req.Events {
			ev = strings.TrimSpace(ev)
			if !isWebhookEvent(ev) {
				middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "unsupported webhook event type")
				return
			}
			if !seen[ev] {
				seen[ev] = true
				events = append(events, ev)
			}
		}
	}
	wh, err := h.Store.UpdateWebhook(r.Context(), id, req.Enabled, events)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			middleware.WriteError(w, http.StatusNotFound, "not_found", "webhook not found")
			return
		}
		h.Log.Error("update webhook failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	h.audit(r.Context(), h.siteIDOf(wh.SiteID), "webhook.updated", "info", "webhook updated", map[string]any{
		"webhook_id": wh.ID, "enabled": wh.Enabled, "events": wh.Events,
	})
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"webhook": wh})
}

// DeleteWebhook handles DELETE /api/v1/admin/webhooks/{id}.
func (h *Handler) DeleteWebhook(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	id := r.PathValue("id")
	ok, err := h.Store.DeleteWebhook(r.Context(), id)
	if err != nil {
		h.Log.Error("delete webhook failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if !ok {
		middleware.WriteError(w, http.StatusNotFound, "not_found", "webhook not found")
		return
	}
	h.audit(r.Context(), "", "webhook.deleted", "warn", "webhook deleted", map[string]any{"webhook_id": id})
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) siteIDOf(siteID *string) string {
	if siteID == nil {
		return ""
	}
	return *siteID
}

func (h *Handler) requireSite(w http.ResponseWriter, r *http.Request, siteID string) (*domain.Site, bool) {
	site, err := h.Store.GetSite(r.Context(), siteID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
			return nil, false
		}
		h.Log.Error("get site failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return nil, false
	}
	if site.Internal {
		middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
		return nil, false
	}
	return site, true
}
