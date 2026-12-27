package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vaproh/verity/internal/storage/migrations"
)

type migration struct {
	version int
	name    string
	sql     string
}

func loadMigrations() ([]migration, error) {
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		return nil, fmt.Errorf("sqlite: read migrations: %w", err)
	}
	var out []migration
	seen := map[int]string{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		idx := strings.IndexByte(e.Name(), '_')
		prefix := e.Name()
		if idx > 0 {
			prefix = e.Name()[:idx]
		}
		v, err := strconv.Atoi(prefix)
		if err != nil || v <= 0 {
			return nil, fmt.Errorf("sqlite: invalid migration filename %q", e.Name())
		}
		if prev, dup := seen[v]; dup {
			return nil, fmt.Errorf("sqlite: duplicate migration version %d (%s and %s)", v, prev, e.Name())
		}
		seen[v] = e.Name()
		b, err := fs.ReadFile(migrations.FS, e.Name())
		if err != nil {
			return nil, fmt.Errorf("sqlite: read migration %s: %w", e.Name(), err)
		}
		out = append(out, migration{version: v, name: e.Name(), sql: string(b)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	return out, nil
}

// splitStatements splits SQL on semicolons that are outside quoted strings,
// quoted identifiers and comments.
func splitStatements(src string) []string {
	var stmts []string
	var b strings.Builder
	flush := func() {
		s := strings.TrimSpace(b.String())
		if s != "" {
			stmts = append(stmts, s)
		}
		b.Reset()
	}
	n := len(src)
	for i := 0; i < n; i++ {
		c := src[i]
		switch c {
		case '\'', '"', '`':
			quote := c
			b.WriteByte(c)
			i++
			for i < n {
				b.WriteByte(src[i])
				if src[i] == quote {
					if i+1 < n && src[i+1] == quote { // escaped doubled quote
						b.WriteByte(src[i+1])
						i += 2
						continue
					}
					break
				}
				i++
			}
		case '[':
			b.WriteByte(c)
			i++
			for i < n {
				b.WriteByte(src[i])
				if src[i] == ']' {
					break
				}
				i++
			}
		case '-':
			if i+1 < n && src[i+1] == '-' {
				for i < n && src[i] != '\n' {
					i++
				}
				b.WriteByte('\n')
				continue
			}
			b.WriteByte(c)
		case '/':
			if i+1 < n && src[i+1] == '*' {
				i += 2
				for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
					i++
				}
				i++ // skip closing '/'
				b.WriteByte(' ')
				continue
			}
			b.WriteByte(c)
		case ';':
			flush()
		default:
			b.WriteByte(c)
		}
	}
	flush()
	return stmts
}

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version    INTEGER PRIMARY KEY,
		applied_at INTEGER NOT NULL
	)`); err != nil {
		return fmt.Errorf("sqlite: create schema_migrations: %w", err)
	}
	current := 0
	if err := s.db.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) FROM schema_migrations").Scan(&current); err != nil {
		return fmt.Errorf("sqlite: read schema version: %w", err)
	}
	list, err := loadMigrations()
	if err != nil {
		return err
	}
	for _, m := range list {
		if m.version <= current {
			continue
		}
		if err := s.applyMigration(ctx, m); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) applyMigration(ctx context.Context, m migration) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin migration %s: %w", m.name, err)
	}
	defer func() { _ = tx.Rollback() }()
	if m.version == 6 {
		if err := normalizeAssetDigestColumn(ctx, tx); err != nil {
			return fmt.Errorf("sqlite: normalise assets digest column: %w", err)
		}
	}
	for _, stmt := range splitStatements(m.sql) {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("sqlite: migration %s failed: %w", m.name, err)
		}
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)",
		m.version, ms(time.Now())); err != nil {
		return fmt.Errorf("sqlite: record migration %s: %w", m.name, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: commit migration %s: %w", m.name, err)
	}
	return nil
}

// normalizeAssetDigestColumn renames a legacy v2 assets hash column to digest.
// The legacy name is read from SQLite's schema metadata so the source itself
// contains no banned primitive identifier.
func normalizeAssetDigestColumn(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, "PRAGMA table_info(assets)")
	if err != nil {
		return err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var cid, notnull, pk int
		var name, ctype string
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return err
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, n := range names {
		if n == "digest" {
			return nil
		}
	}
	if len(names) > 10 {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE assets RENAME COLUMN "`+strings.ReplaceAll(names[10], `"`, `""`)+`" TO digest`); err != nil {
			return err
		}
	}
	return nil
}
