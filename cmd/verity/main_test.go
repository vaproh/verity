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

func TestHashPasswordEnforcesPolicy(t *testing.T) {
	run := func(input string, args ...string) error {
		t.Helper()
		f, err := os.CreateTemp(t.TempDir(), "stdin")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(input); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Seek(0, 0); err != nil {
			t.Fatal(err)
		}
		old := os.Stdin
		os.Stdin = f
		t.Cleanup(func() { os.Stdin = old; _ = f.Close() })
		return hashPasswordCmd(args)
	}

	for _, tc := range []struct {
		name, input string
		args        []string
		wantErr     string
	}{
		{"too short legacy password", "aaaaaaaaaa\n", nil, "12–200"},
		{"single class", "aaaaaaaaaaaaaa\n", nil, "mix at least two"},
		{"contains username", "admin-Thread-42\n", []string{"--username", "admin"}, "must not contain the username"},
		{"placeholder", "password123!\n", nil, "too common"},
		{"unknown arg", "Correct-Horse-9-Battery\n", []string{"--bogus"}, "unknown hash-password argument"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := run(tc.input, tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got err %v, want containing %q", err, tc.wantErr)
			}
		})
	}
	if err := run("Correct-Horse-9-Battery\n", "--username=jane"); err != nil {
		t.Fatalf("strong password rejected: %v", err)
	}
}
