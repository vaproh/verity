// Package ratelimit provides small, lock-light in-memory limiters for the
// single-process Verity server. Enforcement state is intentionally ephemeral:
// restarts reset counters, which is acceptable for abuse throttling.
package ratelimit

import (
	"sync"
	"time"
)

// Limiter is a fixed-window (one minute) limiter keyed by arbitrary strings.
type Limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	calls   int
}

type bucket struct {
	minute int64
	count  int
}

// NewLimiter returns an empty limiter.
func NewLimiter() *Limiter {
	return &Limiter{buckets: make(map[string]*bucket, 1024)}
}

// Allow consumes one unit from the key's per-minute budget. When the limit is
// exceeded it returns false and the time until the window resets.
func (l *Limiter) Allow(key string, limit int, now time.Time) (bool, time.Duration) {
	if limit <= 0 {
		return true, 0
	}
	minute := now.Unix() / 60
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls++
	if l.calls%2048 == 0 {
		l.prune(minute)
	}
	b := l.buckets[key]
	if b == nil || b.minute != minute {
		l.buckets[key] = &bucket{minute: minute, count: 1}
		return true, 0
	}
	if b.count >= limit {
		next := time.Unix((minute+1)*60, 0)
		d := next.Sub(now)
		if d < 0 {
			d = 0
		}
		return false, d
	}
	b.count++
	return true, 0
}

// prune drops buckets from previous minutes. Callers must hold l.mu.
func (l *Limiter) prune(currentMinute int64) {
	for k, b := range l.buckets {
		if b.minute < currentMinute {
			delete(l.buckets, k)
		}
	}
}

// WindowCounter counts events per key over sliding windows using per-minute
// buckets. It is used for behavior signals (e.g. challenge requests per IP).
type WindowCounter struct {
	mu      sync.Mutex
	buckets map[string]map[int64]int
	entries int
}

// NewWindowCounter returns an empty counter.
func NewWindowCounter() *WindowCounter {
	return &WindowCounter{buckets: make(map[string]map[int64]int, 1024)}
}

// Inc records one event for key at now.
func (c *WindowCounter) Inc(key string, now time.Time) {
	minute := now.Unix() / 60
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries > 50_000 {
		c.prune(minute - 11)
	}
	m := c.buckets[key]
	if m == nil {
		m = make(map[int64]int, 4)
		c.buckets[key] = m
	}
	if _, ok := m[minute]; !ok {
		if len(m) >= 11 {
			oldest := int64(1<<62 - 1)
			for k := range m {
				if k < oldest {
					oldest = k
				}
			}
			delete(m, oldest)
		}
		c.entries++
	}
	m[minute]++
}

// Sum returns how many events were recorded for key within the last window.
func (c *WindowCounter) Sum(key string, window time.Duration, now time.Time) int {
	nowMinute := now.Unix() / 60
	span := int64(window/time.Minute) + 1
	if int64(window%time.Minute) == 0 {
		span = int64(window / time.Minute)
	}
	fromMinute := nowMinute - span + 1
	c.mu.Lock()
	defer c.mu.Unlock()
	m := c.buckets[key]
	if m == nil {
		return 0
	}
	total := 0
	for minute, count := range m {
		if minute >= fromMinute && minute <= nowMinute {
			total += count
		}
	}
	return total
}

func (c *WindowCounter) prune(beforeMinute int64) {
	for key, m := range c.buckets {
		for minute := range m {
			if minute < beforeMinute {
				delete(m, minute)
				c.entries--
			}
		}
		if len(m) == 0 {
			delete(c.buckets, key)
		}
	}
}
