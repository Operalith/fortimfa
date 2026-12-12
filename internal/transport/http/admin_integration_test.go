package http_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"html"
	"log/slog"
	nethttp "net/http"
	"net/http/httptest"
	"net/netip"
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
	"github.com/jackc/pgx/v5"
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
	basePool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer basePool.Close()
	if err := database.Migrate(ctx, basePool); err != nil {
		t.Fatal(err)
	}
	suffix := time.Now().UnixNano()
	schema := pgx.Identifier{fmt.Sprintf("http_test_%d", suffix)}.Sanitize()
	if _, err := basePool.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = basePool.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE") }()
	poolConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	poolConfig.MaxConns = 10
	poolConfig.ConnConfig.RuntimeParams["search_path"] = schema + ",public"
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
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
	_ = repository.ActivateEnrollment(ctx, user.ID, encrypted, 0, [][]byte{security.RecoveryCodeHash("AAAAA-BBBBB-CCCCC-DDDDD")})
	authCfg := config.AuthConfig{TOTPIssuer: "Test", TOTPSkew: 1, MaxFailedAttempts: 20, LockoutDuration: time.Minute, RateLimitPerMinute: 100}
	metrics := &observability.Metrics{}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	authService := auth.New(repository, redisClient, cipher, manager, authCfg, logger, metrics)
	server, err := httptransport.NewServer(httptransport.Config{Name: "test", Env: "test", Host: "127.0.0.1", Port: 8080, TrustedProxies: []netip.Addr{netip.MustParseAddr("192.0.2.10")}, Logger: logger, DB: pool, Redis: redisClient, Store: repository, Auth: authService, Cipher: cipher, TOTP: manager, Security: config.SecurityConfig{SessionHMACKey: hmacKey, SessionTTL: time.Hour}, AuthConfig: authCfg, Radius: config.RadiusConfig{Address: ":1812", PasswordDelimiter: ","}, Metrics: metrics})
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
	autoMember, outside, conflict := sourceName+"-auto", sourceName+"-outside", sourceName+"-conflict"
	loadUsers := make([]string, 50)
	for i := range loadUsers {
		loadUsers[i] = fmt.Sprintf("load-%d-%02d", suffix, i)
	}
	port, ca, binds := testADServer(t, append([]string{first, second, sourceName + "-disabled", autoMember, outside, conflict}, loadUsers...))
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
	t.Run("AD secondary controller", func(t *testing.T) {
		fallback := source
		fallback.Host = "127.0.0.2"
		fallback.SecondaryHost = source.Host
		userList, _, err := authService.ListADUsers(ctx, fallback, first)
		if err != nil || len(userList) != 1 || userList[0].Username != first {
			t.Fatalf("AD search did not fail over: found %d, error %v", len(userList), err)
		}
		groups, err := authService.ADGroupSIDs(ctx, fallback, first)
		if err != nil || !groups[testADITSID] {
			t.Fatalf("AD group lookup did not fail over: %v", err)
		}
		if err := authService.VerifyADSource(ctx, fallback); err == nil {
			t.Fatal("configuration verification accepted an unreachable primary")
		}
	})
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
		!strings.Contains(body, `aria-controls="portal-password" aria-label="Show password"`) ||
		!strings.Contains(body, `class="password-eye-slash"`) {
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

	loginAs := func(username, password string) (*nethttp.Cookie, int) {
		t.Helper()
		response := post("/admin/login", url.Values{"username": {username}, "password": {password}})
		for _, cookie := range response.Result().Cookies() {
			if cookie.Name == "fortimfa_admin" {
				return cookie, response.Code
			}
		}
		return nil, response.Code
	}
	asAdmin := func(cookie *nethttp.Cookie, method, path string, form url.Values) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, "http://example.test"+path, strings.NewReader(form.Encode()))
		request.AddCookie(cookie)
		if method == "POST" {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		return response
	}

	t.Run("AD group mapping", func(t *testing.T) {
		path := "/admin/directory/groups"
		browse := path + "?source_id=" + sourceID
		response := get(browse, "")
		body := response.Body.String()
		if response.Code != 200 || !strings.Contains(body, "Select Pilot-IT") || !strings.Contains(body, "Select Pilot-Staff") ||
			strings.Contains(body, "Sample-Group-52") || strings.Contains(body, "<dialog") || !strings.Contains(body, ">Next</a>") {
			t.Fatalf("AD group list status=%d", response.Code)
		}
		response = get(browse+"&page=2", "")
		if response.Code != 200 || !strings.Contains(response.Body.String(), "Select Sample-Group-52") {
			t.Fatalf("second page of AD groups status=%d", response.Code)
		}
		response = get(browse+"&q=Sample-Group-52", "")
		if response.Code != 200 || !strings.Contains(response.Body.String(), "Select Sample-Group-52") ||
			strings.Contains(response.Body.String(), "Select Pilot-IT") {
			t.Fatalf("filtered AD group list status=%d", response.Code)
		}
		response = get(browse+"&ad_group="+base64.RawURLEncoding.EncodeToString([]byte(testADITSID)), "")
		if response.Code != 200 || !strings.Contains(response.Body.String(), "<dialog") ||
			!strings.Contains(response.Body.String(), `name="radius_group" value="Pilot-IT"`) {
			t.Fatalf("selected AD group dialog status=%d", response.Code)
		}
		conflictAccount, err := repository.CreateLocalUser(ctx, conflict, "Local conflict", userHash)
		if err != nil {
			t.Fatal(err)
		}
		sid := func(raw string) string { return base64.RawURLEncoding.EncodeToString([]byte(raw)) }
		blockedSID := string([]byte{1, 1, 0, 0, 0, 0, 0, 5, 52, 0x44, 0, 0})
		failed := url.Values{
			"_csrf": {csrfMatch[1]}, "source_id": {sourceID}, "action": {"add"},
			"ad_group": {sid(blockedSID)}, "radius_group": {"Failed-group"},
		}
		if response := post(path, failed); response.Code != 400 {
			t.Fatalf("LDAP collection failure status=%d", response.Code)
		}
		if mappings, err := repository.ADGroupMappings(ctx, sourceID); err != nil || len(mappings) != 0 {
			t.Fatalf("failed LDAP collection published a mapping: %v", err)
		}

		for _, test := range []struct {
			name, groupSID, registered, existing, conflicts string
		}{
			{"Forti-IT", testADITSID, "1", "1", "0"},
			{"Forti-Staff", testADStaffSID, "0", "2", "1"},
		} {
			form := url.Values{
				"_csrf": {csrfMatch[1]}, "source_id": {sourceID}, "action": {"add"},
				"ad_group": {sid(test.groupSID)}, "radius_group": {test.name},
			}
			response := post(path, form)
			location, err := url.Parse(response.Header().Get("Location"))
			if err != nil || response.Code != 303 || location.Query().Get("registered") != test.registered ||
				location.Query().Get("existing") != test.existing || location.Query().Get("conflicts") != test.conflicts {
				t.Fatalf("map AD group status=%d, location=%s", response.Code, location)
			}
		}
		user, err := repository.UserByUsername(ctx, autoMember)
		if err != nil || user.SourceID == nil || *user.SourceID != sourceID || user.MFAStatus != "not_enrolled" {
			t.Fatalf("eligible primary-group member was not registered: %v", err)
		}
		for _, excluded := range []string{outside, sourceName + "-disabled"} {
			if _, err := repository.UserByUsername(ctx, excluded); err != store.ErrNotFound {
				t.Fatalf("ineligible group member was registered: %v", err)
			}
		}
		collision, err := repository.UserByUsername(ctx, conflict)
		if err != nil || collision.ID != conflictAccount.ID || collision.SourceID != nil || collision.PasswordHash == nil || *collision.PasswordHash != userHash {
			t.Fatalf("registration changed a conflicting local user: %v", err)
		}
		usersPage := get("/admin/users", "")
		if usersPage.Code != 200 || !strings.Contains(usersPage.Body.String(), "Mapped AD groups") ||
			!strings.Contains(usersPage.Body.String(), "Forti-IT") || !strings.Contains(usersPage.Body.String(), autoMember) {
			t.Fatalf("Users missing mappings or new member, status=%d", usersPage.Code)
		}
		response = get(path+"?source_id="+sourceID, "")
		if response.Code != 200 || !strings.Contains(response.Body.String(), "Forti-IT") ||
			!strings.Contains(response.Body.String(), "Forti-Staff") {
			t.Fatalf("saved mappings status=%d", response.Code)
		}
		for _, name := range loadUsers {
			if _, err := repository.RegisterLDAPUser(ctx, source, name); err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() {
			if _, err := pool.Exec(ctx, "DELETE FROM users WHERE username=ANY($1)", loadUsers); err != nil {
				t.Error(err)
			}
		})
		testMappedRADIUS(t, repository, cipher, authService, logger, metrics, first, second, loadUsers)
		t.Run("50 simultaneous portal sign-ins", func(t *testing.T) {
			elapsed := make([]time.Duration, len(loadUsers))
			t.Run("concurrent", func(t *testing.T) {
				for i, username := range loadUsers {
					t.Run(strconv.Itoa(i), func(t *testing.T) {
						t.Parallel()
						started := time.Now()
						form := url.Values{"username": {username}, "password": {testADUserPassword}}
						if response := post("/portal/login", form); response.Code != 303 || response.Header().Get("Location") != "/portal/" {
							t.Fatalf("portal sign-in status=%d", response.Code)
						}
						elapsed[i] = time.Since(started)
					})
				}
			})
			reportLatency(t, "portal", elapsed)
		})
		mappings, err := repository.ADGroupMappings(ctx, sourceID)
		if err != nil || len(mappings) != 2 {
			t.Fatalf("unexpected mapping count: %d (%v)", len(mappings), err)
		}
		form := url.Values{
			"_csrf": {csrfMatch[1]}, "source_id": {sourceID}, "mapping_id": {mappings[0].ID}, "action": {"register"},
		}
		response = post(path, form)
		location, err := url.Parse(response.Header().Get("Location"))
		if err != nil || response.Code != 303 || location.Query().Get("registered") != "0" || location.Query().Get("existing") != "2" {
			t.Fatalf("repeat member registration status=%d, location=%s", response.Code, location)
		}
		if current, err := repository.UserByUsername(ctx, first); err != nil || current.MFAStatus != "active" {
			t.Fatalf("repeat registration did not preserve existing MFA: %v", err)
		}
		form.Set("previous_name", mappings[0].RADIUSGroup)
		form.Set("action", "update")
		form.Set("radius_group", "Edited-group")
		if response := post(path, form); response.Code != 303 {
			t.Fatalf("edit AD mapping status=%d", response.Code)
		}
		if response := post(path, form); response.Code != 409 {
			t.Fatalf("stale AD mapping edit status=%d", response.Code)
		}
		form.Set("action", "delete")
		if response := post(path, form); response.Code != 409 {
			t.Fatalf("unmap accepted a stale mapping: %d", response.Code)
		}
		form.Set("previous_name", "Edited-group")
		if response := post(path, form); response.Code != 303 || !strings.Contains(response.Header().Get("Location"), "unmapped=1") {
			t.Fatalf("delete AD mapping status=%d", response.Code)
		}
		if mappings, err := repository.ADGroupMappings(ctx, sourceID); err != nil || len(mappings) != 1 {
			t.Fatalf("unmap did not leave the other mapping in place: %v", err)
		}
		if current, err := repository.UserByUsername(ctx, first); err != nil || current.MFAStatus != "active" {
			t.Fatalf("unmap changed user enrollment: %v", err)
		}
	})

	t.Run("roles", func(t *testing.T) {
		if response := get("/admin/accounts?add=1", ""); response.Code != 200 || !strings.Contains(response.Body.String(), "Initial password") {
			t.Fatalf("admin account form status=%d", response.Code)
		}
		for _, role := range []string{"viewer", "helpdesk", "auditor"} {
			username := fmt.Sprintf("%s-%d", role, suffix)
			const initialPassword = "synthetic initial admin password"
			form := url.Values{"_csrf": {csrfMatch[1]}, "username": {username}, "role": {role}, "password": {initialPassword}}
			if response := post("/admin/accounts", form); response.Code != 303 {
				t.Fatalf("creating %s status=%d", role, response.Code)
			}
			newCookie, status := loginAs(username, initialPassword)
			if status != 303 || newCookie == nil {
				t.Fatalf("new %s sign-in status=%d", role, status)
			}
			usersStatus, auditStatus := 200, 403
			if role == "auditor" {
				usersStatus, auditStatus = 403, 200
			}
			for path, want := range map[string]int{
				"/admin/users": usersStatus, "/admin/audit": auditStatus, "/admin/account": 200,
				"/admin/accounts": 403, "/admin/authentication": 403, "/admin/radius": 403,
			} {
				if response := asAdmin(newCookie, "GET", path, nil); response.Code != want {
					t.Fatalf("%s GET %s status=%d, want %d", role, path, response.Code, want)
				}
			}
			if role == "helpdesk" {
				action := url.Values{"_csrf": {security.CSRFToken([]byte("abcdefghijklmnopqrstuvwxyz123456"), newCookie.Value)}, "id": {user.ID}, "action": {"unlock"}}
				if response := asAdmin(newCookie, "POST", "/admin/users/action", action); response.Code != 303 {
					t.Fatalf("helpdesk unlock status=%d", response.Code)
				}
				for _, prohibited := range []string{"disable", "delete"} {
					action.Set("action", prohibited)
					if response := asAdmin(newCookie, "POST", "/admin/users/action", action); response.Code != 403 {
						t.Fatalf("helpdesk %s status=%d", prohibited, response.Code)
					}
				}
			}
		}
	})

	t.Run("delete records and revoke sessions", func(t *testing.T) {
		deleteForm := func(id string) url.Values {
			return url.Values{"_csrf": {csrfMatch[1]}, "action": {"delete"}, "id": {id}}
		}
		sourceForm := deleteForm(sourceID)
		sourceForm.Set("version", strconv.FormatInt(source.UpdatedAt.UnixMicro(), 10))
		if response := post("/admin/directory", sourceForm); response.Code != 409 || !strings.Contains(response.Body.String(), "still has registered users") {
			t.Fatalf("deleting LDAP source with users status=%d", response.Code)
		}
		linked, err := repository.UserByUsername(ctx, first)
		if err != nil || linked.SourceID == nil || *linked.SourceID != sourceID {
			t.Fatalf("blocked deletion changed the account source: %v", err)
		}
		if err := repository.RecordAuthEvent(ctx, linked.ID, linked.Username, "radius", "active_directory", "totp", "success", "synthetic_delete_test", "", client.ID, "", 0); err != nil {
			t.Fatal(err)
		}
		token := []byte("synthetic user session")
		if err := repository.CreateUserSession(ctx, token, linked.ID, "", "", time.Hour); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{first, second, autoMember} {
			current, err := repository.UserByUsername(ctx, name)
			if err != nil {
				t.Fatal(err)
			}
			if response := post("/admin/users/action", deleteForm(current.ID)); response.Code != 303 {
				t.Fatalf("user deletion status=%d", response.Code)
			}
		}
		if _, err := repository.SessionByToken(ctx, token, "user"); err != store.ErrNotFound {
			t.Fatalf("deleted user's session remained: %v", err)
		}
		if _, err := repository.MFA(ctx, linked.ID); err != store.ErrNotFound {
			t.Fatalf("deleted user's MFA remained: %v", err)
		}
		if err := repository.CreateUserSession(ctx, token, linked.ID, "", "", time.Hour); err != store.ErrNotFound {
			t.Fatalf("deleted user could create a session: %v", err)
		}
		if response := post("/admin/users/action", deleteForm(linked.ID)); response.Code != 404 {
			t.Fatalf("repeat user deletion status=%d", response.Code)
		}
		if response := post("/admin/directory", sourceForm); response.Code != 303 {
			t.Fatalf("empty source deletion status=%d", response.Code)
		}
		if mappings, err := repository.ADGroupMappings(ctx, sourceID); err != nil || len(mappings) != 0 {
			t.Fatalf("source's mappings remained after deletion: %v", err)
		}

		clientForm := deleteForm(client.ID)
		clientForm.Set("version", strconv.FormatInt(meta.UpdatedAt.UnixMicro(), 10))
		if response := post("/admin/radius", clientForm); response.Code != 409 {
			t.Fatalf("RADIUS deletion accepted a stale version: %d", response.Code)
		}
		currentClient, err := repository.RadiusClientByID(ctx, client.ID)
		if err != nil {
			t.Fatal(err)
		}
		clientForm.Set("version", strconv.FormatInt(currentClient.UpdatedAt.UnixMicro(), 10))
		if response := post("/admin/radius", clientForm); response.Code != 303 {
			t.Fatalf("RADIUS client deletion status=%d", response.Code)
		}
		if _, err := repository.RadiusClientByIP(ctx, updatedIP); err != store.ErrNotFound {
			t.Fatalf("deleted RADIUS client remained usable: %v", err)
		}
		var eventRetained bool
		err = pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM authentication_events WHERE username=$1
			AND reason='synthetic_delete_test' AND user_id IS NULL AND radius_client_id IS NULL)`, first).Scan(&eventRetained)
		if err != nil || !eventRetained {
			t.Fatalf("user/client deletion lost authentication history: %v", err)
		}

		if response := post("/admin/accounts", deleteForm(admin.ID)); response.Code != 409 {
			t.Fatalf("self-deletion status=%d", response.Code)
		}
		viewer, err := repository.AdminByUsername(ctx, fmt.Sprintf("viewer-%d", suffix))
		if err != nil {
			t.Fatal(err)
		}
		viewerCookie, status := loginAs(viewer.Username, "synthetic initial admin password")
		if status != 303 || viewerCookie == nil {
			t.Fatalf("viewer login before deletion status=%d", status)
		}
		viewerForm := deleteForm(viewer.ID)
		viewerForm.Del("_csrf")
		if response := post("/admin/accounts", viewerForm); response.Code != 403 {
			t.Fatalf("admin deletion without CSRF status=%d", response.Code)
		}
		if response := post("/admin/accounts", deleteForm(viewer.ID)); response.Code != 303 {
			t.Fatalf("admin deletion status=%d", response.Code)
		}
		if _, err := repository.SessionByToken(ctx, security.TokenHash(viewerCookie.Value), "admin"); err != store.ErrNotFound {
			t.Fatalf("deleted admin's session remained: %v", err)
		}
		var deletionKinds int
		err = pool.QueryRow(ctx, `SELECT count(DISTINCT action) FROM audit_logs WHERE actor_id=$1 AND result='success'
			AND action IN ('user.delete','directory.delete','radius_client.delete','admin.delete','directory.group_mapping.delete')`, admin.ID).Scan(&deletionKinds)
		if err != nil || deletionKinds != 5 {
			t.Fatalf("missing deletion audit records, kinds=%d: %v", deletionKinds, err)
		}
	})

	t.Run("authentication policy", func(t *testing.T) {
		if response := get("/admin/authentication", ""); response.Code != 200 ||
			!strings.Contains(response.Body.String(), "Edit policy") || strings.Contains(response.Body.String(), "<dialog") {
			t.Fatalf("authentication policy summary status=%d", response.Code)
		}
		if response := get("/admin/authentication?edit=1", ""); response.Code != 200 ||
			!strings.Contains(response.Body.String(), `data-dialog-close="/admin/authentication"`) ||
			!strings.Contains(response.Body.String(), "Save authentication policy") {
			t.Fatalf("authentication policy edit dialog status=%d", response.Code)
		}
		form := url.Values{
			"_csrf": {csrfMatch[1]}, "version": {"0"}, "issuer": {"Policy Test"}, "skew": {"0"},
			"max_failed_attempts": {"1"}, "lockout_duration": {"45s"}, "rate_limit": {"7"},
		}
		form.Set("skew", "3")
		if response := post("/admin/authentication", form); response.Code != 400 ||
			!strings.Contains(response.Body.String(), "<dialog") || !strings.Contains(response.Body.String(), "Accept zero to two") {
			t.Fatalf("invalid policy edit reopened dialog status=%d", response.Code)
		}
		form.Set("skew", "0")
		if response := post("/admin/authentication", form); response.Code != 303 {
			t.Fatalf("authentication policy save status=%d", response.Code)
		}
		if response := get("/admin/authentication?saved=1", ""); response.Code != 200 ||
			!strings.Contains(response.Body.String(), "Policy Test") || strings.Contains(response.Body.String(), "<dialog") {
			t.Fatalf("saved policy summary status=%d", response.Code)
		}
		if response := post("/admin/authentication", form); response.Code != 409 || !strings.Contains(response.Body.String(), "<dialog") {
			t.Fatalf("stale policy update status=%d", response.Code)
		}
		policy, err := repository.AuthenticationPolicy(ctx, authCfg)
		if err != nil || policy.Version != 1 || policy.TOTPSkew != 0 || policy.TOTPIssuer != "Policy Test" ||
			policy.LockoutDuration != 45*time.Second || policy.RateLimitPerMinute != 7 {
			t.Fatalf("stored policy did not match submitted values: %v", err)
		}
		result := authService.AuthenticatePrimary(ctx, user.Username, "synthetic wrong password", auth.Metadata{
			Source: "portal", SourceIP: "192.0.2.90",
		})
		updatedUser, err := repository.UserByID(ctx, user.ID)
		if result.OK || err != nil || updatedUser.Status != "locked" || updatedUser.LockedUntil == nil ||
			time.Until(*updatedUser.LockedUntil) > 45*time.Second || time.Until(*updatedUser.LockedUntil) < 40*time.Second {
			t.Fatalf("saved policy did not lock after one failure: %v", err)
		}
	})

	t.Run("RADIUS policy editor", func(t *testing.T) {
		if response := get("/admin/radius?policy=edit", ""); response.Code != 200 ||
			!strings.Contains(response.Body.String(), "Save RADIUS policy") {
			t.Fatalf("RADIUS policy editor status=%d", response.Code)
		}
		policy, err := repository.RadiusPolicy(ctx, config.RadiusConfig{})
		if err != nil {
			t.Fatal(err)
		}
		form := url.Values{
			"_csrf": {csrfMatch[1]}, "action": {"policy"}, "version": {strconv.FormatInt(policy.Version, 10)},
			"mode": {"challenge"}, "require_directory": {"on"}, "pilot_username": {first},
		}
		if response := post("/admin/radius", form); response.Code != 400 {
			t.Fatalf("unsigned challenge policy status=%d", response.Code)
		}
		form.Set("require_message_authenticator", "on")
		if response := post("/admin/radius", form); response.Code != 303 {
			t.Fatalf("valid RADIUS policy update status=%d", response.Code)
		}
		if response := post("/admin/radius", form); response.Code != 409 {
			t.Fatalf("stale RADIUS policy update status=%d", response.Code)
		}
		saved, err := repository.RadiusPolicy(ctx, config.RadiusConfig{})
		if err != nil || saved.AcceptRequests || !saved.Challenge || !saved.RequireDirectory || saved.PilotUsername != first {
			t.Fatalf("RADIUS policy did not persist: %+v, %v", saved, err)
		}
	})

	t.Run("audit time zone and trusted proxy", func(t *testing.T) {
		save := func(zone, peer string) *httptest.ResponseRecorder {
			form := url.Values{"_csrf": {csrfMatch[1]}, "time_zone": {zone}}
			request := httptest.NewRequest("POST", "http://example.test/admin/audit", strings.NewReader(form.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.Header.Set("X-Forwarded-For", "2001:db8::17")
			request.RemoteAddr = peer
			request.AddCookie(cookie)
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, request)
			return response
		}
		if response := save("Local", "192.0.2.10:42000"); response.Code != 400 {
			t.Fatalf("invalid time zone status=%d", response.Code)
		}
		if response := save("UTC", "192.0.2.11:42000"); response.Code != 303 {
			t.Fatalf("direct time zone update status=%d", response.Code)
		}
		if response := save("Asia/Tehran", "192.0.2.10:42000"); response.Code != 303 {
			t.Fatalf("proxied time zone update status=%d", response.Code)
		}
		response := get("/admin/audit", "")
		body := html.UnescapeString(response.Body.String())
		if response.Code != 200 || !strings.Contains(body, "+03:30") || !strings.Contains(body, `value="Asia/Tehran"`) ||
			!strings.Contains(body, "<td>2001:db8::17</td>") || !strings.Contains(body, "<td>192.0.2.11</td>") ||
			strings.Contains(body, "<td>192.0.2.10</td>") {
			t.Fatalf("audit time zone or client attribution incorrect, status=%d", response.Code)
		}
	})

	t.Run("audit pagination", func(t *testing.T) {
		if _, err := pool.Exec(ctx, `INSERT INTO audit_logs(actor_type,action,result,created_at)
			SELECT 'system','paging-audit-' || lpad(i::text,2,'0'),'success',NOW()+(61-i)*interval '1 second'
			FROM generate_series(1,60) i`); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO authentication_events(username,source,result,reason,created_at)
			SELECT 'paging-user-' || lpad(i::text,2,'0'),'portal','success','test',NOW()+(61-i)*interval '1 second'
			FROM generate_series(1,60) i`); err != nil {
			t.Fatal(err)
		}
		response := get("/admin/audit", "")
		body := response.Body.String()
		if response.Code != 200 || !strings.Contains(body, "audit_page=1&amp;auth_page=2#authentication-events") ||
			!strings.Contains(body, "audit_page=2&amp;auth_page=1#administrative-events") || strings.Contains(body, "paging-user-51") {
			t.Fatalf("separate audit navigation missing, status=%d", response.Code)
		}
		response = get("/admin/audit?audit_page=2&auth_page=2", "")
		body = response.Body.String()
		if response.Code != 200 || !strings.Contains(body, "paging-audit-60") || !strings.Contains(body, "paging-user-60") ||
			strings.Contains(body, "paging-user-01") {
			t.Fatalf("audit page 2 does not contain older records, status=%d", response.Code)
		}
	})

	t.Run("change own password", func(t *testing.T) {
		otherSession, status := loginAs(adminName, adminPassword)
		if status != 303 || otherSession == nil {
			t.Fatalf("second admin sign-in status=%d", status)
		}
		const newPassword = "synthetic updated admin password"
		form := url.Values{
			"_csrf": {csrfMatch[1]}, "current_password": {"wrong password"}, "password": {newPassword}, "confirm_password": {newPassword},
		}
		if response := post("/admin/account", form); response.Code != 403 {
			t.Fatalf("wrong current password status=%d", response.Code)
		}
		form.Set("current_password", adminPassword)
		if response := post("/admin/account", form); response.Code != 303 || response.Header().Get("Location") != "/admin/login?password_changed=1" {
			t.Fatalf("password change status=%d", response.Code)
		}
		for _, old := range []*nethttp.Cookie{cookie, otherSession} {
			if response := asAdmin(old, "GET", "/admin/account", nil); response.Code != 303 || response.Header().Get("Location") != "/admin/login" {
				t.Fatalf("old session remained usable, status=%d", response.Code)
			}
		}
		if old, status := loginAs(adminName, adminPassword); old != nil || status != 401 {
			t.Fatalf("old password sign-in status=%d", status)
		}
		if current, status := loginAs(adminName, newPassword); current == nil || status != 303 {
			t.Fatalf("new password sign-in status=%d", status)
		}
	})
}
