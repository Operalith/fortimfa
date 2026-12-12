package security

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argonMemory      = 64 * 1024
	argonIterations  = 3
	argonParallelism = 2
	argonSaltLength  = 16
	argonKeyLength   = 32
	MaxPasswordBytes = 1024
)

// Keep peak Argon2 memory bounded across portal, RADIUS, and admin requests.
var passwordSlots = make(chan struct{}, 4)

func HashPassword(password string) (string, error) {
	return HashPasswordContext(context.Background(), password)
}

func HashPasswordContext(ctx context.Context, password string) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}
	salt := make([]byte, argonSaltLength)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}
	hash := passwordKey(ctx, password, salt, argonIterations, argonMemory, argonParallelism, argonKeyLength)
	if hash == nil {
		return "", ctx.Err()
	}
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonIterations, argonParallelism,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(hash)), nil
}

func VerifyPassword(encoded, password string) bool {
	return VerifyPasswordContext(context.Background(), encoded, password)
}

func VerifyPasswordContext(ctx context.Context, encoded, password string) bool {
	if len(password) > MaxPasswordBytes {
		return false
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false
	}
	params := strings.Split(parts[3], ",")
	if len(params) != 3 {
		return false
	}
	memory, err1 := parseParameter(params[0], "m=")
	iterations, err2 := parseParameter(params[1], "t=")
	parallelism, err3 := parseParameter(params[2], "p=")
	salt, err4 := base64.RawStdEncoding.DecodeString(parts[4])
	expected, err5 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil || len(expected) < 16 || len(expected) > 64 {
		return false
	}
	if memory < 8*1024 || memory > 256*1024 || iterations < 1 || iterations > 10 || parallelism < 1 || parallelism > 8 {
		return false
	}
	actual := passwordKey(ctx, password, salt, iterations, memory, uint8(parallelism), uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

func passwordKey(ctx context.Context, password string, salt []byte, iterations, memory uint32, parallelism uint8, length uint32) []byte {
	select {
	case passwordSlots <- struct{}{}:
		defer func() { <-passwordSlots }()
	case <-ctx.Done():
		return nil
	}
	if ctx.Err() != nil {
		return nil
	}
	return argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, length)
}

func ValidatePassword(password string) error {
	if len(password) < 12 {
		return errors.New("password must contain at least 12 characters")
	}
	if len(password) > MaxPasswordBytes {
		return errors.New("password is too long")
	}
	return nil
}

func parseParameter(value, prefix string) (uint32, error) {
	if !strings.HasPrefix(value, prefix) {
		return 0, errors.New("invalid password parameters")
	}
	n, err := strconv.ParseUint(strings.TrimPrefix(value, prefix), 10, 32)
	return uint32(n), err
}
