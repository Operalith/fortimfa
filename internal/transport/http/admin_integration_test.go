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
	"strconv"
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
	first, second := sourceName+"-first", sourceName+"-second"
	port, ca, binds := testADServer(t, []string{first, second, sourceName + "-disabled"})
	encryptedPassword, err := cipher.Encrypt([]byte(testADPassword))
	if err != nil {
		t.Fatal(err)
	}
	sourceID, err := repository.CreateLDAPSource(ctx, store.DirectorySource{
		Name: sourceName, Host: "127.0.0.1", Port: port, TLSMode: "ldaps",
		BaseDN: testADBase, BindDN: testADBind, BindPasswordCiphertext: encryptedPassword, CACertificatePEM: ca,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = pool.Exec(ctx, "DELETE FROM users WHERE source_id=$1", sourceID)
		_, _ = pool.Exec(ctx, "DELETE FROM directory_sources WHERE id=$1", sourceID)
	}()
	source, err := repository.DirectorySourceByID(ctx, sourceID)
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest("GET", "http://example.test/admin/directory?id="+sourceID, nil)
	request.AddCookie(cookie)
	response = httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != 200 || !strings.Contains(body, "<dialog") || !strings.Contains(body, "Verify connection and save") ||
		!strings.Contains(body, "Test connection") || !strings.Contains(body, "Edit "+sourceName) ||
		!strings.Contains(body, testADBase) || strings.Contains(body, encryptedPassword) {
		t.Fatalf("LDAP settings rendered incorrectly, status=%d", response.Code)
	}
	post := func(path string, form url.Values) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest("POST", "http://example.test"+path, strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(cookie)
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		return response
	}
	test := url.Values{"id": {sourceID}, "action": {"test"}, "host": {"unused.example.test"}}
	if response = post("/admin/directory", test); response.Code != 403 {
		t.Fatalf("connection test without CSRF status=%d", response.Code)
	}
	test.Set("_csrf", csrfMatch[1])
	response = post("/admin/directory", test)
	if response.Code != 200 || !strings.Contains(response.Body.String(), "Connection verified for "+sourceName) || strings.Contains(response.Body.String(), "<dialog") || binds.Load() != 1 {
		t.Fatalf("connection test status=%d, successful binds=%d", response.Code, binds.Load())
	}
	afterTest, err := repository.DirectorySourceByID(ctx, sourceID)
	if err != nil || afterTest != source {
		t.Fatalf("connection test changed the source: %v", err)
	}

	get := func(path, accept string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest("GET", "http://example.test"+path, nil)
		request.Header.Set("Accept", accept)
		request.AddCookie(cookie)
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		return response
	}
	response = get("/admin/directory?add=1", "")
	if response.Code != 200 || !strings.Contains(response.Body.String(), "<dialog") || !strings.Contains(response.Body.String(), "Add AD source") {
		t.Fatalf("add source modal is missing, status=%d", response.Code)
	}
	response = get("/admin/users/ad", "")
	if response.Code != 200 || !strings.Contains(response.Body.String(), sourceName) ||
		!strings.Contains(response.Body.String(), "Register selected users") {
		t.Fatalf("AD picker missing, status=%d", response.Code)
	}
	browsePath := "/admin/users/ad?source_id=" + sourceID
	response = get(browsePath, "application/json")
	body = response.Body.String()
	if response.Code != 200 || !strings.Contains(body, first) || !strings.Contains(body, second) ||
		strings.Contains(body, sourceName+"-disabled") || response.Header().Get("Cache-Control") != "private, no-store" || binds.Load() != 2 {
		t.Fatalf("paged AD catalog status=%d, successful binds=%d", response.Code, binds.Load())
	}
	if _, err := repository.UserByUsername(ctx, first); err != store.ErrNotFound {
		t.Fatalf("browsing AD registered a user: %v", err)
	}
	response = get(browsePath+"&q="+url.QueryEscape(first), "application/json")
	if response.Code != 200 || !strings.Contains(response.Body.String(), first) ||
		strings.Contains(response.Body.String(), second) || binds.Load() != 3 {
		t.Fatalf("AD search status=%d, successful binds=%d", response.Code, binds.Load())
	}
	form = url.Values{"_csrf": {csrfMatch[1]}, "source_id": {sourceID}, "identity": {first + "\n" + second}}
	request = httptest.NewRequest("POST", "http://example.test/admin/users/register-ad", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	request.AddCookie(cookie)
	response = httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != 200 || strings.Count(response.Body.String(), `"status":"Registered"`) != 2 || binds.Load() != 4 {
		t.Fatalf("selected-user registration status=%d, successful binds=%d", response.Code, binds.Load())
	}
	for _, name := range []string{first, second} {
		user, err := repository.UserByUsername(ctx, name)
		if err != nil || user.SourceID == nil || *user.SourceID != sourceID || user.PasswordHash != nil || user.MFAStatus != "not_enrolled" {
			t.Fatalf("invalid enrollment record for %s: %v", name, err)
		}
	}
	response = get(browsePath, "application/json")
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"taken":["`+first+`","`+second+`"]`) &&
		!strings.Contains(response.Body.String(), `"taken":["`+second+`","`+first+`"]`) {
		t.Fatalf("AD catalog did not identify usernames already in use, status=%d", response.Code)
	}

	response = get("/admin/users", "")
	if response.Code != 200 || strings.Contains(response.Body.String(), "VPN users") {
		t.Fatalf("registered users page retained the VPN-specific heading, status=%d", response.Code)
	}
	response = get("/portal/login", "")
	body = response.Body.String()
	if response.Code != 200 || !strings.Contains(body, `type="password" name="password"`) ||
		!strings.Contains(body, `aria-controls="portal-password"`) || !strings.Contains(body, "Show password") {
		t.Fatalf("portal password visibility control missing, status=%d", response.Code)
	}

	response = get("/admin/radius?add=1", "")
	if response.Code != 200 || !strings.Contains(response.Body.String(), "<dialog") ||
		!strings.Contains(response.Body.String(), "Add RADIUS client") {
		t.Fatalf("RADIUS add dialog missing, status=%d", response.Code)
	}
	const clientIP = "198.51.100.230"
	const updatedIP = "198.51.100.231"
	const radiusSecret = "synthetic-radius-secret-for-tests"
	clientName := fmt.Sprintf("radius-test-%d", suffix)
	defer func() {
		_, _ = pool.Exec(ctx, "DELETE FROM radius_clients WHERE ip_address IN ($1::inet,$2::inet)", clientIP, updatedIP)
	}()
	radiusForm := url.Values{
		"name": {clientName}, "ip_address": {clientIP}, "description": {"Synthetic client"}, "shared_secret": {radiusSecret},
	}
	if response = post("/admin/radius", radiusForm); response.Code != 403 {
		t.Fatalf("RADIUS create without CSRF status=%d", response.Code)
	}
	radiusForm.Set("_csrf", csrfMatch[1])
	if response = post("/admin/radius", radiusForm); response.Code != 303 {
		t.Fatalf("RADIUS create status=%d", response.Code)
	}
	client, err := repository.RadiusClientByIP(ctx, clientIP)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := repository.RadiusClientByID(ctx, client.ID)
	if err != nil {
		t.Fatal(err)
	}
	response = get("/admin/radius?id="+client.ID, "")
	body = response.Body.String()
	if response.Code != 200 || !strings.Contains(body, "Edit RADIUS client") || !strings.Contains(body, "<dialog") ||
		strings.Contains(body, radiusSecret) || strings.Contains(body, client.SharedSecretCiphertext) {
		t.Fatalf("RADIUS edit dialog incorrect or exposed credential material, status=%d", response.Code)
	}
	radiusForm.Set("id", client.ID)
	radiusForm.Set("version", strconv.FormatInt(meta.UpdatedAt.UnixMicro(), 10))
	radiusForm.Set("name", clientName+"-edited")
	radiusForm.Set("ip_address", updatedIP)
	radiusForm.Set("description", "Updated client")
	radiusForm.Set("shared_secret", "")
	if response = post("/admin/radius", radiusForm); response.Code != 303 {
		t.Fatalf("RADIUS update status=%d", response.Code)
	}
	updated, err := repository.RadiusClientByIP(ctx, updatedIP)
	if err != nil || updated.ID != client.ID || updated.Name != clientName+"-edited" ||
		updated.Description != "Updated client" || updated.SharedSecretCiphertext != client.SharedSecretCiphertext {
		t.Fatalf("RADIUS metadata update did not preserve the client and secret: %v", err)
	}
	if response = post("/admin/radius", radiusForm); response.Code != 409 || !strings.Contains(response.Body.String(), "<dialog") {
		t.Fatalf("stale RADIUS edit accepted, status=%d", response.Code)
	}
	meta, err = repository.RadiusClientByID(ctx, client.ID)
	if err != nil {
		t.Fatal(err)
	}
	const rotatedSecret = "synthetic-rotated-radius-secret"
	radiusForm.Set("version", strconv.FormatInt(meta.UpdatedAt.UnixMicro(), 10))
	radiusForm.Set("shared_secret", rotatedSecret)
	if response = post("/admin/radius", radiusForm); response.Code != 303 {
		t.Fatalf("RADIUS secret rotation status=%d", response.Code)
	}
	updated, err = repository.RadiusClientByIP(ctx, updatedIP)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := cipher.Decrypt(updated.SharedSecretCiphertext)
	if err != nil || string(plain) != rotatedSecret {
		t.Fatal("rotated shared secret did not persist encrypted")
	}
}
