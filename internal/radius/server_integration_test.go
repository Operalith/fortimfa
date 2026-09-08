package radiusserver_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net"
	"os"
	"testing"
	"time"

	"github.com/Operalith/fortimfa/internal/auth"
	"github.com/Operalith/fortimfa/internal/config"
	"github.com/Operalith/fortimfa/internal/observability"
	"github.com/Operalith/fortimfa/internal/platform/database"
	radiusserver "github.com/Operalith/fortimfa/internal/radius"
	"github.com/Operalith/fortimfa/internal/security"
	"github.com/Operalith/fortimfa/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
)

func TestRADIUSAccessAcceptRejectAndReplay(t *testing.T) {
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
	repository := store.New(pool)
	username := fmt.Sprintf("radius-test-%d", time.Now().UnixNano())
	password := "radius integration password"
	passwordHash, _ := security.HashPassword(password)
	user, err := repository.CreateLocalUser(ctx, username, "Radius Test", passwordHash)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, `DELETE FROM users WHERE id=$1`, user.ID)
	key := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	cipher, _ := security.NewCipher(key)
	manager := security.NewTOTP(cipher, "Test", 1)
	secret := "JBSWY3DPEHPK3PXP"
	encrypted, _ := cipher.Encrypt([]byte(secret))
	_ = repository.BeginEnrollment(ctx, user.ID, encrypted, "Test")
	_ = repository.ActivateEnrollment(ctx, user.ID, 0, [][]byte{security.RecoveryCodeHash("AAAAA-BBBBB-CCCCC-DDDDD")})
	shared := "RADIUS integration shared secret"
	encryptedShared, _ := cipher.Encrypt([]byte(shared))
	client, err := repository.CreateRadiusClient(ctx, "radius-test-"+username, "127.0.0.1", "test", encryptedShared)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, `DELETE FROM radius_clients WHERE id=$1`, client.ID)
	metrics := &observability.Metrics{}
	service := auth.New(repository, redisClient, cipher, manager, config.AuthConfig{MaxFailedAttempts: 20, LockoutDuration: time.Minute, RateLimitPerMinute: 100}, slog.New(slog.NewTextHandler(os.Stderr, nil)), metrics)
	server := radiusserver.New(":0", ",", repository, cipher, service, slog.New(slog.NewTextHandler(os.Stderr, nil)), metrics)
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(conn) }()
	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
		<-done
	}()
	exchange := func(combined string) radius.Code {
		packet := radius.New(radius.CodeAccessRequest, []byte(shared))
		_ = rfc2865.UserName_SetString(packet, username)
		_ = rfc2865.UserPassword_SetString(packet, combined)
		requestCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		response, err := radius.Exchange(requestCtx, packet, conn.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		return response.Code
	}
	code, _ := totp.GenerateCode(secret, time.Now())
	if got := exchange(password + "," + code); got != radius.CodeAccessAccept {
		t.Fatalf("valid request: %s", got)
	}
	if got := exchange(password + "," + code); got != radius.CodeAccessReject {
		t.Fatalf("replay request: %s", got)
	}
	if got := exchange("wrong," + code); got != radius.CodeAccessReject {
		t.Fatalf("wrong primary request: %s", got)
	}
}
