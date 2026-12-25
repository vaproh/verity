package sqlite

import (
	"context"
	"fmt"
	"os"
)

// Backup writes a consistent snapshot of the database to dest using SQLite's
// VACUUM INTO. dest must not already exist. The assets directory is not part
// of the database and has to be copied separately.
func (s *Store) Backup(ctx context.Context, dest string) error {
	if dest == "" {
		return fmt.Errorf("backup destination is required")
	}
	if _, err := os.Stat(dest); err == nil {
		return fmt.Errorf("backup destination %q already exists", dest)
	}
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, dest); err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	return nil
}
