package auth_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"os"
	"testing"
	"time"

	authservice "github.com/Operalith/fortimfa/internal/auth"
	"github.com/Operalith/fortimfa/internal/config"
	"github.com/Operalith/fortimfa/internal/observability"
	"github.com/Operalith/fortimfa/internal/platform/database"
	"github.com/Operalith/fortimfa/internal/security"
	"github.com/Operalith/fortimfa/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
)

func TestAuthenticationSuccessFailuresReplayRecoveryAndState(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	redisAddr := os.Getenv("TEST_REDIS_ADDR")
	if dsn == "" || redisAddr == "" {
		t.Skip("integration services not configured")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := database.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	redisClient := redis.NewClient(&redis.Options{Addr: redisAddr, Password: os.Getenv("TEST_REDIS_PASSWORD")})
	defer redisClient.Close()
	if err := redisClient.Ping(ctx).Err(); err != nil {
		t.Fatal(err)
	}
	repository := store.New(pool)
	username := fmt.Sprintf("auth-test-%d", time.Now().UnixNano())
	password := "authentication integration password"
	passwordHash, _ := security.HashPassword(password)
	user, err := repository.CreateLocalUser(ctx, username, "Auth Test", passwordHash)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, `DELETE FROM users WHERE id=$1`, user.ID)
	key := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	cipher, _ := security.NewCipher(key)
	manager := security.NewTOTP(cipher, "Test", 1)
	secret := "JBSWY3DPEHPK3PXP"
	encrypted, _ := cipher.Encrypt([]byte(secret))
	if err := repository.BeginEnrollment(ctx, user.ID, encrypted, "Test"); err != nil {
		t.Fatal(err)
	}
	recoveryPlain := "AAAAA-BBBBB-CCCCC-DDDDD"
	if err := repository.ActivateEnrollment(ctx, user.ID, encrypted, 0, [][]byte{security.RecoveryCodeHash(recoveryPlain)}); err != nil {
		t.Fatal(err)
	}
	cfg := config.AuthConfig{MaxFailedAttempts: 20, LockoutDuration: time.Minute, RateLimitPerMinute: 100}
	service := authservice.New(repository, redisClient, cipher, manager, cfg, slog.New(slog.NewTextHandler(os.Stderr, nil)), &observability.Metrics{})
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	meta := authservice.Metadata{Source: "api", SourceIP: "127.0.0.1"}
	directoryOnly := authservice.Metadata{Source: "radius", SourceIP: "127.0.0.1", RequireDirectory: true}
	if result := service.Authenticate(ctx, username, password, code, directoryOnly); result.OK || result.Reason != "directory_required" {
		t.Fatal("local user accepted by LDAP-only RADIUS")
	}
	if state := service.BeginRADIUSChallenge(ctx, username, password, directoryOnly); state != "" {
		t.Fatal("local user received a challenge from LDAP-only RADIUS")
	}
	if result := service.Authenticate(ctx, username, password, code, meta); !result.OK {
		t.Fatalf("valid auth rejected: %s", result.Reason)
	}
	if result := service.Authenticate(ctx, username, password, code, meta); result.OK || result.Reason != "otp_replay" {
		t.Fatalf("replay result: %+v", result)
	}
	if result := service.Authenticate(ctx, username, "wrong primary", code, meta); result.OK {
		t.Fatal("wrong primary accepted")
	}
	if result := service.Authenticate(ctx, username, password, "000000", meta); result.OK {
		t.Fatal("wrong OTP accepted")
	}
	if result := service.Authenticate(ctx, username, password, recoveryPlain, meta); !result.OK || result.SecondFactor != "recovery_code" {
		t.Fatalf("recovery rejected: %+v", result)
	}
	if result := service.Authenticate(ctx, username, password, recoveryPlain, meta); result.OK {
		t.Fatal("recovery replay accepted")
	}
	if err := repository.SetUserStatus(ctx, user.ID, "disabled"); err != nil {
		t.Fatal(err)
	}
	if result := service.Authenticate(ctx, username, password, code, meta); result.OK || result.Reason != "account_unavailable" {
		t.Fatal("disabled user accepted")
	}
	if err := repository.SetUserStatus(ctx, user.ID, "locked"); err != nil {
		t.Fatal(err)
	}
	if result := service.Authenticate(ctx, username, password, code, meta); result.OK || result.Reason != "account_locked" {
		t.Fatal("locked user accepted")
	}
}
