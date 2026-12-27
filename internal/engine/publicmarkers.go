package engine

import (
	"context"
	"errors"
)

// Built-in public integrity markers planted in repository documentation.
// These tokens are public by design: they are not credentials and only
// trigger detection when a request follows a planted marker URL.
const (
	PublicMarkerRepoREADME = "vc_pub_ecxX3EUciEvlho2busOcRoZ8"
	PublicMarkerLegacyDoc  = "vc_pub_ZkFecnaSRGYaOxHsXHnzG578"
)

// ErrNotPublicMarker is returned when a token is not a built-in public marker.
var ErrNotPublicMarker = errors.New("engine: not a public marker")

var publicMarkers = map[string]struct{}{
	PublicMarkerRepoREADME: {},
	PublicMarkerLegacyDoc:  {},
}

// RecordPublicIntegrityHit records a hit on a built-in public marker. It is
// throttled per IP hash to at most five audit rows per minute and never
// creates marker records or exposes marker state.
func (e *Engine) RecordPublicIntegrityHit(ctx context.Context, tokenStr, ip string) error {
	if _, ok := publicMarkers[tokenStr]; !ok {
		return ErrNotPublicMarker
	}
	now := e.nowUTC()
	ipHash := e.HashIP(ip)
	if ok, _ := e.limiter.Allow("pub-marker:"+ipHash, 5, now); !ok {
		return nil
	}
	sites, err := e.store.ListSites(ctx)
	if err != nil {
		return err
	}
	siteID := ""
	for _, s := range sites {
		if !s.Internal {
			siteID = s.ID
			break
		}
	}
	data := map[string]any{"marker": tokenStr, "ip_hash": ipHash}
	entry := e.buildAudit(siteID, "system", "integrity.public_marker_hit", "warn", "public integrity marker accessed", data)
	// Public markers are common knowledge; they record an audit event but do
	// not escalate traffic modes (otherwise anyone could force under_attack).
	if siteID == "" {
		if err := e.store.InsertAudit(ctx, entry); err != nil {
			return err
		}
		e.emitWebhook(siteID, "integrity.public_marker_hit", data)
		return nil
	}
	if err := e.store.InsertAudit(ctx, entry); err != nil {
		return err
	}
	e.emitWebhook(siteID, "integrity.public_marker_hit", data)
	e.event(ctx, "integrity_hit", ipHash, siteID, "marker="+tokenStr)
	return nil
}
