package http_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Operalith/fortimfa/internal/auth"
	"github.com/Operalith/fortimfa/internal/config"
	"github.com/Operalith/fortimfa/internal/observability"
	"github.com/Operalith/fortimfa/internal/platform/database"
	"github.com/Operalith/fortimfa/internal/security"
	"github.com/Operalith/fortimfa/internal/store"
	httptransport "github.com/Operalith/fortimfa/internal/transport/http"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func TestAdminLoginAuthorizationCSRFAndMFAReset(t *testing.T) {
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
	suffix := time.Now().UnixNano()
	adminName := fmt.Sprintf("admin-test-%d", suffix)
	adminPassword := "administrator integration password"
	adminHash, _ := security.HashPassword(adminPassword)
	admin, err := repository.CreateAdmin(ctx, adminName, adminHash, "Admin Test")
	if err != nil {
		t.Fatal(err)
	}
	username := fmt.Sprintf("http-user-%d", suffix)
	userHash, _ := security.HashPassword("user integration password")
	user, err := repository.CreateLocalUser(ctx, username, "HTTP Test", userHash)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = pool.Exec(ctx, `DELETE FROM web_sessions WHERE actor_id IN ($1,$2)`, admin.ID, user.ID)
		_, _ = pool.Exec(ctx, `DELETE FROM admin_users WHERE id=$1`, admin.ID)
		_, _ = pool.Exec(ctx, `DELETE FROM users WHERE id=$1`, user.ID)
	}()
	key := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	hmacKey := base64.StdEncoding.EncodeToString([]byte("abcdefghijklmnopqrstuvwxyz123456"))
	cipher, _ := security.NewCipher(key)
	manager := security.NewTOTP(cipher, "Test", 1)
	encrypted, _ := cipher.Encrypt([]byte("JBSWY3DPEHPK3PXP"))
	_ = repository.BeginEnrollment(ctx, user.ID, encrypted, "Test")
	_ = repository.ActivateEnrollment(ctx, user.ID, 0, [][]byte{security.RecoveryCodeHash("AAAAA-BBBBB-CCCCC-DDDDD")})
	authCfg := config.AuthConfig{TOTPIssuer: "Test", TOTPSkew: 1, MaxFailedAttempts: 20, LockoutDuration: time.Minute, RateLimitPerMinute: 100}
	metrics := &observability.Metrics{}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	authService := auth.New(repository, redisClient, cipher, manager, authCfg, logger, metrics)
	server, err := httptransport.NewServer(httptransport.Config{Name: "test", Env: "test", Host: "127.0.0.1", Port: 8080, Logger: logger, DB: pool, Redis: redisClient, Store: repository, Auth: authService, Cipher: cipher, TOTP: manager, Security: config.SecurityConfig{SessionHMACKey: hmacKey, SessionTTL: time.Hour}, AuthConfig: authCfg, Radius: config.RadiusConfig{Address: ":1812", PasswordDelimiter: ","}, Metrics: metrics})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "http://example.test/admin/users", nil)
	request.RemoteAddr = "127.0.0.1:1234"
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != 303 {
		t.Fatalf("unauthorized status=%d", response.Code)
	}
	form := url.Values{"username": {adminName}, "password": {adminPassword}}
	request = httptest.NewRequest("POST", "http://example.test/admin/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.RemoteAddr = "127.0.0.1:1234"
	response = httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != 303 {
		t.Fatalf("login status=%d body=%s", response.Code, response.Body.String())
	}
	cookies := response.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("missing session cookie")
	}
	cookie := cookies[0]
	request = httptest.NewRequest("GET", "http://example.test/admin/users", nil)
	request.AddCookie(cookie)
	request.RemoteAddr = "127.0.0.1:1234"
	response = httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), username) {
		t.Fatalf("authorized users status=%d", response.Code)
	}
	csrfMatch := regexp.MustCompile(`name="_csrf" value="([^"]+)`).FindStringSubmatch(response.Body.String())
	if len(csrfMatch) != 2 {
		t.Fatal("missing CSRF token")
	}
	reset := url.Values{"id": {user.ID}, "action": {"reset_mfa"}}
	request = httptest.NewRequest("POST", "http://example.test/admin/users/action", strings.NewReader(reset.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	request.RemoteAddr = "127.0.0.1:1234"
	response = httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != 403 {
		t.Fatalf("missing CSRF accepted: %d", response.Code)
	}
	reset.Set("_csrf", csrfMatch[1])
	request = httptest.NewRequest("POST", "http://example.test/admin/users/action", strings.NewReader(reset.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	request.RemoteAddr = "127.0.0.1:1234"
	response = httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != 303 {
		t.Fatalf("MFA reset status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := repository.MFA(ctx, user.ID); err != store.ErrNotFound {
		t.Fatalf("MFA remained after reset: %v", err)
	}

	sourceName := fmt.Sprintf("directory-test-%d", suffix)
	const encryptedPassword = "sentinel-encrypted-password"
	sourceID, err := repository.CreateLDAPSource(ctx, store.DirectorySource{
		Name: sourceName, Host: "directory.example.test", Port: 389, TLSMode: "starttls",
		BaseDN: "DC=example,DC=test", BindDN: "bind@example.test", BindPasswordCiphertext: encryptedPassword,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = pool.Exec(ctx, "DELETE FROM directory_sources WHERE id=$1", sourceID) }()
	request = httptest.NewRequest("GET", "http://example.test/admin/directory?id="+sourceID, nil)
	request.AddCookie(cookie)
	response = httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), "Verify connection and save") ||
		!strings.Contains(response.Body.String(), "DC=example,DC=test") || strings.Contains(response.Body.String(), encryptedPassword) {
		t.Fatalf("LDAP settings rendered incorrectly, status=%d", response.Code)
	}
	request = httptest.NewRequest("GET", "http://example.test/admin/users", nil)
	request.AddCookie(cookie)
	response = httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), sourceName) ||
		!strings.Contains(response.Body.String(), "/admin/users/register-ad") {
		t.Fatalf("AD registration form missing, status=%d", response.Code)
	}
	form = url.Values{"_csrf": {csrfMatch[1]}, "source_id": {sourceID}, "identity": {"invalid user"}}
	request = httptest.NewRequest("POST", "http://example.test/admin/users/register-ad", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response = httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != 400 {
		t.Fatalf("invalid AD identity submission status=%d", response.Code)
	}
}
