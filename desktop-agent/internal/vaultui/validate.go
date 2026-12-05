package vaultui

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/passgen"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/sshagent"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/vaultcrypto"
)

const (
	maxIDLen        = 128
	maxAccountLen   = 256
	maxFieldNameLen = 128
	maxFieldLen     = 64 << 10
	maxFields       = 32
	minGenLength    = 8
	maxGenLength    = 128
)

type validationError struct{ msg string }

func (e *validationError) Error() string { return e.msg }

func invalid(format string, args ...any) error {
	return &validationError{msg: fmt.Sprintf(format, args...)}
}

func validID(id string) bool {
	if id == "" || len(id) > maxIDLen {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

func cleanLabel(s string, max int, what string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) > max {
		return "", invalid("%s is too long", what)
	}
	if !utf8.ValidString(s) {
		return "", invalid("%s is not valid text", what)
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return "", invalid("%s contains control characters", what)
		}
	}
	return s, nil
}

func normalizeResource(kind, resource string) (string, error) {
	if len(resource) > 2048 {
		return "", invalid("resource is too long")
	}
	out, err := vaultcrypto.NormalizeResource(kind, strings.TrimSpace(resource))
	if err != nil {
		return "", invalid("invalid resource: %v", err)
	}
	return out, nil
}

func validateFields(kind, resource string, fields map[string]string) (map[string]string, error) {
	if kind == vaultcrypto.KindLogin {
		for k := range fields {
			if k != "username" && k != "password" {
				return nil, invalid("login entries only have username and password fields")
			}
		}
		user, pass := fields["username"], fields["password"]
		if pass == "" {
			return nil, invalid("password is required")
		}
		if len(user) > maxFieldLen || len(pass) > maxFieldLen {
			return nil, invalid("field value is too long")
		}
		if !utf8.ValidString(user) || !utf8.ValidString(pass) {
			return nil, invalid("field values must be valid text")
		}
		return map[string]string{"username": user, "password": pass}, nil
	}
	if len(fields) == 0 {
		return nil, invalid("at least one field is required")
	}
	if len(fields) > maxFields {
		return nil, invalid("too many fields")
	}
	out := make(map[string]string, len(fields))
	for k, v := range fields {
		if k == "" || len(k) > maxFieldNameLen || !utf8.ValidString(k) || strings.TrimSpace(k) != k {
			return nil, invalid("invalid field name")
		}
		for _, r := range k {
			if unicode.IsControl(r) {
				return nil, invalid("invalid field name")
			}
		}
		if len(v) > maxFieldLen {
			return nil, invalid("field value is too long")
		}
		if !utf8.ValidString(v) {
			return nil, invalid("field values must be valid text")
		}
		out[k] = v
	}
	if kind == vaultcrypto.KindSSHKey {
		if _, err := sshagent.IdentityFromFields(resource, out); err != nil {
			return nil, invalid("the private_key field must hold a usable SSH private key")
		}
	}
	return out, nil
}

func generatePassword(length int, symbols bool) (string, error) {
	if length < minGenLength || length > maxGenLength {
		return "", invalid("length must be between %d and %d", minGenLength, maxGenLength)
	}
	p := passgen.Default()
	if !symbols {
		p.Required = []string{passgen.Lower, passgen.Upper, passgen.Digit}
		p.Allowed = passgen.Lower + passgen.Upper + passgen.Digit
	}
	p.Length = length
	pw, err := passgen.Generate(p)
	if err != nil {
		return "", errors.New("password generation failed")
	}
	return pw, nil
}
