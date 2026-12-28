package sqlite

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/storage"
)

func TestGateDeviceLifecycle(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	d := &domain.GateDevice{ID: "dev_1", Label: "Pixel", Host: "media.example.com", Mode: "url", Token: "vd_abc.def", TokenHash: "hash1", CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour)}
	if err := s.CreateGateDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListGateDevices(ctx)
	if err != nil || len(list) != 1 || list[0].Label != "Pixel" {
		t.Fatalf("list = %+v, %v", list, err)
	}
	got, err := s.GetGateDeviceByTokenHash(ctx, "hash1")
	if err != nil || got.ID != "dev_1" || got.RevokedAt != nil {
		t.Fatalf("get = %+v, %v", got, err)
	}
	if err := s.TouchGateDevice(ctx, "dev_1", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetGateDeviceByTokenHash(ctx, "hash1")
	if got.LastSeenAt == nil || !got.LastSeenAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("last seen = %v", got.LastSeenAt)
	}
	rev, err := s.RevokeGateDevice(ctx, "dev_1", now.Add(2*time.Minute))
	if err != nil || rev.RevokedAt == nil {
		t.Fatalf("revoke = %+v, %v", rev, err)
	}
	if _, err := s.GetGateDeviceByTokenHash(ctx, "missing"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("missing err = %v", err)
	}
	if _, err := s.RevokeGateDevice(ctx, "missing", now); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("missing revoke err = %v", err)
	}
}
