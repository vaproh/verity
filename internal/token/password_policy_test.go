package token

import (
	"errors"
	"strings"
	"testing"
)

func TestValidatePasswordPolicy(t *testing.T) {
	valid := []string{
		"correct-horse-battery-staple",
		"Tq9vK2mX8pLr4Zc7",
		"a-brand-new-password",
		"new-verity-pass-1",
		"Tr0ub4dor&3-extra",
	}
	for _, pw := range valid {
		if err := ValidatePassword(pw, "admin"); err != nil {
			t.Errorf("ValidatePassword(%q) = %v, want nil", pw, err)
		}
	}

	tooShort := []string{"short", "elevenchars", "aaaaaaaaaaa", ""}
	for _, pw := range tooShort {
		if err := ValidatePassword(pw, "admin"); !errors.Is(err, ErrPasswordLength) {
			t.Errorf("ValidatePassword(%q) = %v, want ErrPasswordLength", pw, err)
		}
	}
	tooLong := strings.Repeat("a1", 101) // 202 runes
	if err := ValidatePassword(tooLong, "admin"); !errors.Is(err, ErrPasswordLength) {
		t.Errorf("202-char password: = %v, want ErrPasswordLength", err)
	}
	if err := ValidatePassword(strings.Repeat("é", 200), "admin"); !errors.Is(err, ErrPasswordClasses) {
		t.Errorf("200-rune one-class password: = %v, want ErrPasswordClasses", err)
	}

	oneClass := []string{
		"aaaaaaaaaaaa",     // lower only
		"AAAAAAAAAAAA",     // upper only
		"123456789012",     // digit only
		"!!!!!!!!!!!!",     // symbol only
		"abcdefghijklmnop", // lower only, long
	}
	for _, pw := range oneClass {
		if err := ValidatePassword(pw, "admin"); !errors.Is(err, ErrPasswordClasses) {
			t.Errorf("ValidatePassword(%q) = %v, want ErrPasswordClasses", pw, err)
		}
	}

	// Two classes are enough, including letters + symbols.
	for _, pw := range []string{"lowercase-extra", "UPPERCASE-EXTRA", "123456789012-", "abcdefghijklmno1", "ABCDEFGHIJKLMNO1"} {
		if err := ValidatePassword(pw, "admin"); err != nil {
			t.Errorf("ValidatePassword(%q) = %v, want nil", pw, err)
		}
	}

	// Username containment is case-insensitive and only applies when the
	// username is at least three characters.
	if err := ValidatePassword("my-ADMIN-secret-1", "admin"); !errors.Is(err, ErrPasswordUsername) {
		t.Errorf("password containing username: = %v, want ErrPasswordUsername", err)
	}
	if err := ValidatePassword("my-admin-secret-1", "ad"); err != nil {
		t.Errorf("short username must not trigger containment: %v", err)
	}

	// Common / placeholder passwords.
	for _, pw := range []string{
		"password1234", "change-me-please", "CHANGE_THIS_TO_A_LONG_RANDOM_PASSWORD",
		"use-a-long-random-password", "replace-with-your-own-32-char-secret",
		"YourPassword123!", "my-placeholder-password", "qwerty123456", "admin1234567",
	} {
		if err := ValidatePassword(pw, "root"); !errors.Is(err, ErrPasswordCommon) {
			t.Errorf("ValidatePassword(%q) = %v, want ErrPasswordCommon", pw, err)
		}
		if !IsCommonPassword(pw) {
			t.Errorf("IsCommonPassword(%q) = false, want true", pw)
		}
	}
	if IsCommonPassword("correct-horse-battery-staple") {
		t.Error("strong passphrase flagged as common")
	}
}
