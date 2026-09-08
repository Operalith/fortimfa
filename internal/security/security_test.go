package security

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

func testTOTP(t *testing.T) (*TOTP, *Cipher) {
	t.Helper()
	key := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	cipher, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	return NewTOTP(cipher, "FortiMFA Test", 1), cipher
}

func TestPasswordHashAndVerify(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword(hash, "correct horse battery staple") {
		t.Fatal("valid password rejected")
	}
	if VerifyPassword(hash, "incorrect password") {
		t.Fatal("invalid password accepted")
	}
}

func TestTOTPValidInvalidExpiredAndSkew(t *testing.T) {
	manager, cipher := testTOTP(t)
	secret := "JBSWY3DPEHPK3PXP"
	encrypted, err := cipher.Encrypt([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	code, err := totp.GenerateCodeCustom(secret, now, totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		t.Fatal(err)
	}
	step, ok := manager.Verify(encrypted, code, now)
	if !ok || step != now.Unix()/30 {
		t.Fatalf("valid code rejected: ok=%v step=%d", ok, step)
	}
	if _, ok := manager.Verify(encrypted, "000000", now); ok && code != "000000" {
		t.Fatal("invalid code accepted")
	}
	if _, ok := manager.Verify(encrypted, "12x456", now); ok {
		t.Fatal("malformed code accepted")
	}
	if _, ok := manager.Verify(encrypted, code, now.Add(31*time.Second)); !ok {
		t.Fatal("one-window skew rejected")
	}
	if _, ok := manager.Verify(encrypted, code, now.Add(61*time.Second)); ok {
		t.Fatal("expired code accepted")
	}
}

func TestTOTPEnrollmentURIUsesStoredSecretWithoutReencoding(t *testing.T) {
	manager, cipher := testTOTP(t)
	enrollment, err := manager.Begin("vpn-user")
	if err != nil {
		t.Fatal(err)
	}
	stored, err := cipher.Decrypt(enrollment.SecretCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := manager.URI("vpn-user", enrollment.SecretCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Query().Get("secret") != string(stored) {
		t.Fatal("URI secret was re-encoded")
	}
	if _, err := QRCode(uri, 128); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryCodesAreHighEntropyAndNormalized(t *testing.T) {
	codes, hashes, err := GenerateRecoveryCodes(8)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 8 || len(hashes) != 8 {
		t.Fatal("wrong recovery code count")
	}
	seen := map[string]bool{}
	for i, code := range codes {
		if len(code) != 23 || seen[code] {
			t.Fatalf("bad recovery code %q", code)
		}
		seen[code] = true
		if string(hashes[i]) != string(RecoveryCodeHash(strings.ToLower(strings.ReplaceAll(code, "-", "")))) {
			t.Fatal("normalization changed hash")
		}
	}
}
