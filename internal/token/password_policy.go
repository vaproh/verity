package token

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MinPasswordLength and MaxPasswordLength bound administrator passwords.
	MinPasswordLength = 12
	MaxPasswordLength = 200
)

// Admin password policy errors. Callers can surface them as-is (prefixed with
// "new " or "admin " as appropriate).
var (
	ErrPasswordLength   = errors.New("password must be 12–200 characters")
	ErrPasswordClasses  = errors.New("password must mix at least two of: lower case, upper case, digits, symbols")
	ErrPasswordUsername = errors.New("password must not contain the username")
	ErrPasswordCommon   = errors.New("password is too common or a placeholder")
)

// placeholderPasswords and placeholderFragments mirror the production safety
// denylist. Fragments are matched against the lowercased password with all
// non-alphanumeric characters removed, so placeholders with punctuation or
// spacing are still rejected.
var placeholderPasswords = map[string]bool{
	"change_this": true, "changeme": true, "change-me": true, "changethis": true,
	"change-this": true, "password": true, "password123": true, "password1234": true,
	"admin": true, "admin123": true, "admin1234": true, "administrator": true,
	"verity": true, "verity123": true, "secret": true, "letmein": true,
	"qwerty": true, "qwerty123": true, "123456": true, "12345678": true,
	"123456789": true, "1234567890": true, "111111": true, "abc123": true,
	"your-password": true, "replace-me": true, "welcome": true, "welcome123": true,
	"iloveyou": true, "default": true, "root": true, "test": true, "pass": true,
}

var placeholderFragments = []string{
	"changeme", "changethis", "changeit", "usealong", "longrandom", "replacewith",
	"replaceme", "yourpassword", "yourown", "placeholder", "examplepassword",
	"adminpassword", "admin123", "veritypassword", "password123", "letmein", "qwerty",
}

// IsCommonPassword reports whether pw is a known placeholder or contains one
// of the placeholder phrases after punctuation is stripped.
func IsCommonPassword(pw string) bool {
	trimmed := strings.TrimSpace(pw)
	if placeholderPasswords[strings.ToLower(trimmed)] {
		return true
	}
	var b strings.Builder
	for _, r := range strings.ToLower(trimmed) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	normalized := b.String()
	for _, frag := range placeholderFragments {
		if strings.Contains(normalized, frag) {
			return true
		}
	}
	return false
}

// ValidatePassword enforces the shared administrator password policy:
// 12–200 characters (runes), at least two of four character classes
// (lowercase, uppercase, digits, symbols/other), must not contain the username
// (case-insensitive, when the username is at least 3 characters) and must not
// be a common/placeholder password. It returns a human-readable error for the
// first rule that fails, or nil when the password is acceptable.
func ValidatePassword(password, username string) error {
	n := utf8.RuneCountInString(password)
	if n < MinPasswordLength || n > MaxPasswordLength {
		return ErrPasswordLength
	}
	var lower, upper, digit, other bool
	for _, r := range password {
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		default:
			other = true
		}
	}
	classes := 0
	for _, ok := range []bool{lower, upper, digit, other} {
		if ok {
			classes++
		}
	}
	if classes < 2 {
		return ErrPasswordClasses
	}
	uname := strings.TrimSpace(username)
	if utf8.RuneCountInString(uname) >= 3 && strings.Contains(strings.ToLower(password), strings.ToLower(uname)) {
		return ErrPasswordUsername
	}
	if IsCommonPassword(password) {
		return ErrPasswordCommon
	}
	return nil
}
