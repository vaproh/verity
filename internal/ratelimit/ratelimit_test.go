package ratelimit

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLimiterFixedWindow(t *testing.T) {
	l := NewLimiter()
	now := time.Date(2026, 1, 1, 12, 0, 10, 0, time.UTC)
	for i := 0; i < 3; i++ {
		if ok, _ := l.Allow("k", 3, now); !ok {
			t.Fatalf("request %d should be allowed", i)
		}
	}
	ok, retry := l.Allow("k", 3, now)
	if ok {
		t.Fatal("4th request in the same minute should be denied")
	}
	if retry <= 0 || retry > time.Minute {
		t.Fatalf("unexpected retry-after %v", retry)
	}
	// Another key is independent.
	if ok, _ := l.Allow("other", 3, now); !ok {
		t.Fatal("other key should be allowed")
	}
	// Next minute resets the window.
	next := now.Add(time.Minute)
	if ok, _ := l.Allow("k", 3, next); !ok {
		t.Fatal("request in next minute should be allowed")
	}
	// A zero limit means unlimited.
	for i := 0; i < 100; i++ {
		if ok, _ := l.Allow("unlimited", 0, now); !ok {
			t.Fatal("limit 0 must allow everything")
		}
	}
}

func TestLimiterConcurrent(t *testing.T) {
	l := NewLimiter()
	now := time.Now()
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _ := l.Allow("shared", 25, now); ok {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if allowed.Load() != 25 {
		t.Fatalf("expected exactly 25 allowed, got %d", allowed.Load())
	}
}

func TestLimiterPrunesOldBuckets(t *testing.T) {
	l := NewLimiter()
	base := time.Unix(1_700_000_000, 0)
	for i := 0; i < 5000; i++ {
		l.Allow("k"+itoa(i), 5, base.Add(time.Duration(i)*time.Minute))
	}
	l.mu.Lock()
	n := len(l.buckets)
	l.mu.Unlock()
	if n > 4096 {
		t.Fatalf("old buckets were not pruned, have %d", n)
	}
}

func TestWindowCounter(t *testing.T) {
	c := NewWindowCounter()
	now := time.Date(2026, 1, 1, 12, 0, 30, 0, time.UTC)
	if got := c.Sum("ip", time.Minute, now); got != 0 {
		t.Fatalf("empty counter returned %d", got)
	}
	c.Inc("ip", now)
	c.Inc("ip", now)
	c.Inc("other", now)
	if got := c.Sum("ip", time.Minute, now); got != 2 {
		t.Fatalf("expected 2 in current minute, got %d", got)
	}
	if got := c.Sum("ip", 10*time.Minute, now); got != 2 {
		t.Fatalf("expected 2 in 10 minute window, got %d", got)
	}
	// Two minutes later the one-minute window is empty but the 10-minute window
	// still contains the events.
	later := now.Add(2 * time.Minute)
	if got := c.Sum("ip", time.Minute, later); got != 0 {
		t.Fatalf("one-minute window should have expired, got %d", got)
	}
	if got := c.Sum("ip", 10*time.Minute, later); got != 2 {
		t.Fatalf("ten-minute window should still count 2, got %d", got)
	}
	c.Inc("ip", later)
	if got := c.Sum("ip", 10*time.Minute, later); got != 3 {
		t.Fatalf("expected 3, got %d", got)
	}
	// Once every event is more than ten minutes old, the counter is empty.
	muchLater := now.Add(13 * time.Minute)
	if got := c.Sum("ip", 10*time.Minute, muchLater); got != 0 {
		t.Fatalf("expected 0 after window, got %d", got)
	}
}

func TestWindowCounterConcurrent(t *testing.T) {
	c := NewWindowCounter()
	now := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				c.Inc("k", now)
			}
		}()
	}
	wg.Wait()
	if got := c.Sum("k", time.Minute, now); got != 1000 {
		t.Fatalf("expected 1000, got %d", got)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}
