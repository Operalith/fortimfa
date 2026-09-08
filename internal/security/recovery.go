package security

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
)

func GenerateRecoveryCodes(count int) ([]string, [][]byte, error) {
	codes := make([]string, 0, count)
	hashes := make([][]byte, 0, count)
	for range count {
		raw := make([]byte, 10)
		if _, err := io.ReadFull(rand.Reader, raw); err != nil {
			return nil, nil, fmt.Errorf("generate recovery code: %w", err)
		}
		plain := strings.ToUpper(hex.EncodeToString(raw))
		formatted := strings.Join([]string{plain[0:5], plain[5:10], plain[10:15], plain[15:20]}, "-")
		codes = append(codes, formatted)
		hashes = append(hashes, RecoveryCodeHash(formatted))
	}
	return codes, hashes, nil
}

func RecoveryCodeHash(code string) []byte {
	normalized := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(code), "-", ""))
	hash := sha256.Sum256([]byte(normalized))
	return hash[:]
}
