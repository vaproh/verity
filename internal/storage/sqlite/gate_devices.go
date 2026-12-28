package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/storage"
)

const gateDeviceCols = `id, label, host, mode, token, token_hash, created_at, expires_at, revoked_at, last_seen_at`

func scanGateDevice(sc interface{ Scan(dest ...any) error }) (*domain.GateDevice, error) {
	var d domain.GateDevice
	var created, expires int64
	var revoked, lastSeen sql.NullInt64
	if err := sc.Scan(&d.ID, &d.Label, &d.Host, &d.Mode, &d.Token, &d.TokenHash, &created, &expires, &revoked, &lastSeen); err != nil {
		return nil, err
	}
	d.CreatedAt = fromMs(created)
	d.ExpiresAt = fromMs(expires)
	d.RevokedAt = nullTimePtr(revoked)
	d.LastSeenAt = nullTimePtr(lastSeen)
	return &d, nil
}

// CreateGateDevice inserts a signed device passport record.
func (s *Store) CreateGateDevice(ctx context.Context, d *domain.GateDevice) error {
	if d == nil || d.ID == "" || d.TokenHash == "" || d.Token == "" {
		return errors.New("sqlite: gate device fields required")
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO gate_devices(id, label, host, mode, token, token_hash, created_at, expires_at, revoked_at, last_seen_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.ID, d.Label, d.Host, d.Mode, d.Token, d.TokenHash, ms(d.CreatedAt), ms(d.ExpiresAt), timePtrMs(d.RevokedAt), timePtrMs(d.LastSeenAt))
	if err != nil {
		return fmt.Errorf("sqlite: create gate device: %w", mapErr(err))
	}
	return nil
}

// ListGateDevices returns all devices, newest first.
func (s *Store) ListGateDevices(ctx context.Context) ([]domain.GateDevice, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+gateDeviceCols+` FROM gate_devices ORDER BY created_at DESC, id DESC`)
	if err != nil {
		return nil, fmt.Errorf("sqlite: list gate devices: %w", err)
	}
	defer rows.Close()
	out := make([]domain.GateDevice, 0)
	for rows.Next() {
		d, err := scanGateDevice(rows)
		if err != nil {
			return nil, fmt.Errorf("sqlite: scan gate device: %w", err)
		}
		out = append(out, *d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: list gate devices: %w", err)
	}
	return out, nil
}

// GetGateDeviceByTokenHash finds a device by its token hash.
func (s *Store) GetGateDeviceByTokenHash(ctx context.Context, hash string) (*domain.GateDevice, error) {
	d, err := scanGateDevice(s.db.QueryRowContext(ctx, `SELECT `+gateDeviceCols+` FROM gate_devices WHERE token_hash = ?`, hash))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		return nil, fmt.Errorf("sqlite: get gate device: %w", mapErr(err))
	}
	return d, nil
}

// RevokeGateDevice marks a device revoked; an already revoked device is returned unchanged.
func (s *Store) RevokeGateDevice(ctx context.Context, id string, now time.Time) (*domain.GateDevice, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE gate_devices SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?`, ms(now), id)
	if err != nil {
		return nil, fmt.Errorf("sqlite: revoke gate device: %w", mapErr(err))
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, storage.ErrNotFound
	}
	d, err := scanGateDevice(s.db.QueryRowContext(ctx, `SELECT `+gateDeviceCols+` FROM gate_devices WHERE id = ?`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		return nil, fmt.Errorf("sqlite: get revoked gate device: %w", mapErr(err))
	}
	return d, nil
}

// TouchGateDevice records device last-seen time.
func (s *Store) TouchGateDevice(ctx context.Context, id string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE gate_devices SET last_seen_at = ? WHERE id = ?`, ms(now), id)
	if err != nil {
		return fmt.Errorf("sqlite: touch gate device: %w", mapErr(err))
	}
	return nil
}
