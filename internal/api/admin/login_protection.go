package admin

import (
	"context"
	"time"
)

const (
	// adminLoginFailureWindow resets a failure streak after this much
	// inactivity, and bounds how long an entry stays in memory.
	adminLoginFailureWindow = 15 * time.Minute
	maxLoginFailureEntries  = 4096
	adminLoginLockedAudit   = time.Minute
)

// loginFailure tracks consecutive failed password attempts for one IP hash.
// Access is guarded by Handler.mu.
type loginFailure struct {
	count           int
	lastFailed      time.Time
	lockedUntil     time.Time
	lastLockedAudit time.Time
}

// loginLocked reports whether sign-in for ipHash is currently locked and, if
// so, how long remains. Expired locks and stale streaks are removed.
func (h *Handler) loginLocked(ipHash string, now time.Time) (bool, time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	f := h.loginFailures[ipHash]
	if f == nil {
		return false, 0
	}
	if !f.lockedUntil.IsZero() {
		if f.lockedUntil.After(now) {
			return true, f.lockedUntil.Sub(now)
		}
		delete(h.loginFailures, ipHash)
		return false, 0
	}
	if now.Sub(f.lastFailed) > adminLoginFailureWindow {
		delete(h.loginFailures, ipHash)
	}
	return false, 0
}

// recordLoginFailure increments the consecutive failure count for ipHash and
// starts a lockout once the threshold is reached. The audit entry is written
// immediately when a new lock starts.
func (h *Handler) recordLoginFailure(ctx context.Context, ipHash string, now time.Time) {
	lockedNow := false
	h.mu.Lock()
	if len(h.loginFailures) > 512 {
		h.pruneLoginFailuresLocked(now)
	}
	f := h.loginFailures[ipHash]
	if f == nil || (!f.lockedUntil.IsZero() && !f.lockedUntil.After(now)) || (f.lockedUntil.IsZero() && now.Sub(f.lastFailed) > adminLoginFailureWindow) {
		f = &loginFailure{}
		h.loginFailures[ipHash] = f
	}
	if f.lockedUntil.After(now) {
		h.mu.Unlock()
		return
	}
	f.count++
	f.lastFailed = now
	if f.count >= adminLoginMaxFailures {
		f.lockedUntil = now.Add(adminLoginLockout)
		lockedNow = true
	}
	h.mu.Unlock()
	if lockedNow {
		h.auditLoginLocked(ctx, ipHash, now, adminLoginLockout)
	}
}

// auditLoginLocked records auth.login_locked at most once per minute per IP so
// repeated attempts during a lockout cannot flood the audit log.
func (h *Handler) auditLoginLocked(ctx context.Context, ipHash string, now time.Time, retry time.Duration) {
	h.mu.Lock()
	f := h.loginFailures[ipHash]
	if f == nil {
		h.mu.Unlock()
		return
	}
	if !f.lastLockedAudit.IsZero() && now.Sub(f.lastLockedAudit) < adminLoginLockedAudit {
		h.mu.Unlock()
		return
	}
	f.lastLockedAudit = now
	h.mu.Unlock()
	secs := int(retry.Seconds() + 0.999)
	if secs < 1 {
		secs = 1
	}
	h.audit(ctx, "", "auth.login_locked", "warn", "administrator sign-in locked after repeated failures", map[string]any{
		"ip_hash": ipHash, "retry_after": secs,
	})
}

// clearLoginFailures resets the failure streak after a successful sign-in.
func (h *Handler) clearLoginFailures(ipHash string) {
	h.mu.Lock()
	delete(h.loginFailures, ipHash)
	h.mu.Unlock()
}

// pruneLoginFailuresLocked removes stale entries and bounds memory. Callers
// must hold h.mu.
func (h *Handler) pruneLoginFailuresLocked(now time.Time) {
	for k, f := range h.loginFailures {
		if !f.lockedUntil.IsZero() {
			if !f.lockedUntil.After(now) {
				delete(h.loginFailures, k)
			}
		} else if now.Sub(f.lastFailed) > adminLoginFailureWindow {
			delete(h.loginFailures, k)
		}
	}
	for len(h.loginFailures) > maxLoginFailureEntries {
		var victim string
		var victimAt time.Time
		// Prefer evicting unlocked entries; fall back to the oldest locked one.
		for k, f := range h.loginFailures {
			if !f.lockedUntil.IsZero() {
				continue
			}
			if victim == "" || f.lastFailed.Before(victimAt) {
				victim, victimAt = k, f.lastFailed
			}
		}
		if victim == "" {
			for k, f := range h.loginFailures {
				if victim == "" || f.lastFailed.Before(victimAt) {
					victim, victimAt = k, f.lastFailed
				}
			}
		}
		if victim == "" {
			break
		}
		delete(h.loginFailures, victim)
	}
}

// SetClockForTesting overrides the handler clock. Intended for tests that need
// to check lockout and idle-session behaviour without sleeping.
func (h *Handler) SetClockForTesting(now func() time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if now == nil {
		h.now = time.Now
		return
	}
	h.now = now
}
