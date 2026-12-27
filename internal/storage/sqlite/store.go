// Package sqlite implements storage.Store on SQLite using modernc.org/sqlite.
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/vaproh/verity/internal/storage"
)

var _ storage.Store = (*Store)(nil)

// Store is the SQLite-backed persistence layer. It is safe for concurrent use.
type Store struct {
	db *sql.DB
}

// Open opens (or creates) the database at path and applies pending migrations.
func Open(path string, maxOpenConns int) (*Store, error) {
	if path == "" {
		return nil, errors.New("sqlite: empty database path")
	}
	var dsn string
	memory := path == ":memory:" || path == "file::memory:"
	if memory {
		if maxOpenConns <= 0 {
			maxOpenConns = 1
		}
		// Separate connections to :memory: see separate databases, so always pin to one.
		maxOpenConns = 1
		dsn = "file::memory:?_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)&_txlock=immediate"
	} else {
		if maxOpenConns <= 0 {
			maxOpenConns = 1
		}
		abs, err := filepath.Abs(path)
		if err != nil {
			return nil, fmt.Errorf("sqlite: resolve path: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(abs), 0o750); err != nil {
			return nil, fmt.Errorf("sqlite: create data dir: %w", err)
		}
		esc := strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23").Replace(abs)
		dsn = "file:" + esc + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)&_txlock=immediate"
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("sqlite: open: %w", err)
	}
	db.SetMaxOpenConns(maxOpenConns)
	db.SetMaxIdleConns(maxOpenConns)
	db.SetConnMaxLifetime(0)

	s := &Store{db: db}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Ping verifies database connectivity.
func (s *Store) Ping(ctx context.Context) error {
	var one int
	if err := s.db.QueryRowContext(ctx, "SELECT 1").Scan(&one); err != nil {
		return fmt.Errorf("sqlite: ping: %w", err)
	}
	return nil
}

// Close closes the underlying database.
func (s *Store) Close() error { return s.db.Close() }

// GetMeta returns the stored meta value or storage.ErrNotFound.
func (s *Store) GetMeta(ctx context.Context, key string) (string, error) {
	var value string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key = ?", key).Scan(&value)
	if err != nil {
		return "", fmt.Errorf("sqlite: get meta %q: %w", key, mapErr(err))
	}
	return value, nil
}

// SetMeta stores a meta value, replacing any existing one.
func (s *Store) SetMeta(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx,
		"INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
		key, value)
	if err != nil {
		return fmt.Errorf("sqlite: set meta %q: %w", key, err)
	}
	return nil
}

// ms converts a time to Unix milliseconds (UTC).
func ms(t time.Time) int64 { return t.UTC().UnixMilli() }

// fromMs converts Unix milliseconds to a UTC time.
func fromMs(v int64) time.Time { return time.UnixMilli(v).UTC() }

func nullTime(n sql.NullInt64) time.Time {
	if n.Valid {
		return fromMs(n.Int64)
	}
	return time.Time{}
}

func nullTimePtr(n sql.NullInt64) *time.Time {
	if !n.Valid {
		return nil
	}
	t := fromMs(n.Int64)
	return &t
}

func timePtrMs(t *time.Time) any {
	if t == nil {
		return nil
	}
	return ms(*t)
}

func intPtrNull(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}

// mapErr maps sql.ErrNoRows to storage.ErrNotFound and SQLite unique constraint
// failures to storage.ErrConflict.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return storage.ErrNotFound
	}
	if errors.Is(err, storage.ErrNotFound) || errors.Is(err, storage.ErrConflict) {
		return err
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "unique constraint failed") || strings.Contains(msg, "constraint failed: unique") {
		return fmt.Errorf("%w: %v", storage.ErrConflict, err)
	}
	return err
}

// MigrateCryptoV3 invalidates credentials issued under v2 primitives. The
// caller then stores a fresh 64-byte installation secret.
func (s *Store) MigrateCryptoV3(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmts := []string{
		`DELETE FROM sessions`,
		`DELETE FROM verification_tokens`,
		`DELETE FROM challenge_tickets`,
		`DELETE FROM client_states`,
		`DELETE FROM rate_limits`,
		`UPDATE site_keys SET revoked_at = CAST(strftime('%s','now') AS INTEGER) * 1000 WHERE revoked_at IS NULL`,
		`DELETE FROM meta WHERE key IN ('admin_password_hash','admin_login_site_id')`,
		`UPDATE meta SET value = '0' WHERE key = 'admin_login_challenge'`,
		`DELETE FROM sites WHERE internal = 1`,
	}
	for _, q := range stmts {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			// Some tables only exist after later migrations; ignore missing table errors.
			if strings.Contains(err.Error(), "no such table") {
				continue
			}
			return fmt.Errorf("sqlite: migrate crypto v3: %w", err)
		}
	}
	return tx.Commit()
}
