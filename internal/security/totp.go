package security

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"image/png"
	"net/url"
	"regexp"
	"strconv"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

var sixDigits = regexp.MustCompile(`^[0-9]{6}$`)

type Enrollment struct {
	SecretCiphertext string
	URI              string
}

type TOTP struct {
	cipher *Cipher
	issuer string
	skew   uint
}

func NewTOTP(cipher *Cipher, issuer string, skew uint) *TOTP {
	return &TOTP{cipher: cipher, issuer: issuer, skew: skew}
}

func (t *TOTP) WithPolicy(issuer string, skew uint) *TOTP {
	return NewTOTP(t.cipher, issuer, skew)
}

func (t *TOTP) Begin(accountName string) (Enrollment, error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      t.issuer,
		AccountName: accountName,
		Period:      30,
		SecretSize:  20,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1,
	})
	if err != nil {
		return Enrollment{}, fmt.Errorf("generate TOTP: %w", err)
	}
	encrypted, err := t.cipher.Encrypt([]byte(key.Secret()))
	if err != nil {
		return Enrollment{}, err
	}
	return Enrollment{SecretCiphertext: encrypted, URI: key.URL()}, nil
}

func (t *TOTP) URI(accountName, encryptedSecret string) (string, error) {
	secret, err := t.cipher.Decrypt(encryptedSecret)
	if err != nil {
		return "", err
	}
	query := url.Values{}
	query.Set("secret", string(secret))
	query.Set("issuer", t.issuer)
	query.Set("period", strconv.Itoa(30))
	query.Set("digits", strconv.Itoa(6))
	query.Set("algorithm", "SHA1")
	uri := &url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + t.issuer + ":" + accountName, RawQuery: query.Encode()}
	return uri.String(), nil
}

func QRCode(uri string, size int) ([]byte, error) {
	key, err := otp.NewKeyFromURL(uri)
	if err != nil {
		return nil, fmt.Errorf("parse TOTP URI: %w", err)
	}
	image, err := key.Image(size, size)
	if err != nil {
		return nil, fmt.Errorf("render TOTP QR code: %w", err)
	}
	var output bytes.Buffer
	if err := png.Encode(&output, image); err != nil {
		return nil, fmt.Errorf("encode TOTP QR code: %w", err)
	}
	return output.Bytes(), nil
}

// Verify returns the matched 30-second counter. The caller must persist it
// atomically and reject a value that is not greater than the last used step.
func (t *TOTP) Verify(encryptedSecret, passcode string, at time.Time) (int64, bool) {
	if !sixDigits.MatchString(passcode) {
		return 0, false
	}
	secret, err := t.cipher.Decrypt(encryptedSecret)
	if err != nil {
		return 0, false
	}
	opts := totp.ValidateOpts{Period: 30, Skew: 0, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}
	offsets := []int64{0}
	for i := int64(1); i <= int64(t.skew); i++ {
		offsets = append(offsets, -i, i)
	}
	for _, offset := range offsets {
		candidateTime := at.Add(time.Duration(offset*30) * time.Second)
		candidate, err := totp.GenerateCodeCustom(string(secret), candidateTime, opts)
		if err == nil && subtle.ConstantTimeCompare([]byte(candidate), []byte(passcode)) == 1 {
			return candidateTime.Unix() / 30, true
		}
	}
	return 0, false
}
