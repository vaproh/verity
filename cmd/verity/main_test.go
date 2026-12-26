package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupRefusesMissingDatabase(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "does-not-exist.db")
	t.Setenv("VERITY_ENV", "development")
	t.Setenv("VERITY_ADMIN_PASSWORD", "test-backup-password")
	t.Setenv("VERITY_DATA_DIR", dir)
	t.Setenv("VERITY_DATABASE_PATH", missing)
	t.Setenv("VERITY_BASE_URL", "")

	dest := filepath.Join(dir, "backup.db")
	err := backupCmd([]string{dest})
	if err == nil {
		t.Fatal("backup of a missing database must fail, not create an empty snapshot")
	}
	if !strings.Contains(err.Error(), "not accessible") {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, serr := os.Stat(dest); !os.IsNotExist(serr) {
		t.Fatalf("backup destination must not be written, stat err = %v", serr)
	}
	if _, serr := os.Stat(missing); !os.IsNotExist(serr) {
		t.Fatalf("backup must not create the configured database file, stat err = %v", serr)
	}
}

func TestBackupExistingDatabase(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "verity.db")
	t.Setenv("VERITY_ENV", "development")
	t.Setenv("VERITY_ADMIN_PASSWORD", "test-backup-password")
	t.Setenv("VERITY_DATA_DIR", dir)
	t.Setenv("VERITY_DATABASE_PATH", dbPath)
	t.Setenv("VERITY_BASE_URL", "")
	if err := os.WriteFile(dbPath, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "backup.db")
	if err := backupCmd([]string{dest}); err != nil {
		t.Fatalf("backup of an existing database path failed: %v", err)
	}
	if st, err := os.Stat(dest); err != nil || st.Size() == 0 {
		t.Fatalf("expected a non-empty snapshot, stat=%v err=%v", st, err)
	}
}
