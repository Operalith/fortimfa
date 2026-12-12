package radiusserver_test

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	"layeh.com/radius/rfc2869"
)

func TestRADIUSAccessAcceptRejectAndReplay(t *testing.T) {
	testRADIUS(t, false)
}

func TestRADIUSPasswordThenOTP(t *testing.T) {
	if os.Getenv("TEST_EAP_ADDR") != "" {
		t.Skip("challenge test uses direct RADIUS")
	}
	testRADIUS(t, true)
}

func testRADIUS(t *testing.T, challenge bool) {
	t.Helper()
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
	if err := repository.BeginEnrollment(ctx, user.ID, encrypted, "Test"); err != nil {
		t.Fatal(err)
	}
	if err := repository.ActivateEnrollment(ctx, user.ID, encrypted, 0, nil); err != nil {
		t.Fatal(err)
	}
	shared := "RADIUS integration shared secret"
	eapAddress := os.Getenv("TEST_EAP_ADDR")
	proxyIP, listenAddress := "127.0.0.1", "127.0.0.1:0"
	if eapAddress != "" {
		proxyIP, listenAddress = os.Getenv("TEST_EAP_PROXY_IP"), ":1812"
		shared = os.Getenv("TEST_EAP_UPSTREAM_SECRET")
		if net.ParseIP(proxyIP) == nil || len(shared) < 16 {
			t.Fatal("EAP proxy IP and upstream secret are required")
		}
	}
	encryptedShared, _ := cipher.Encrypt([]byte(shared))
	client, err := repository.CreateRadiusClient(ctx, "radius-test-"+username, proxyIP, "test", encryptedShared)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, `DELETE FROM radius_clients WHERE id=$1`, client.ID)
	metrics := &observability.Metrics{}
	service := auth.New(repository, redisClient, cipher, manager, config.AuthConfig{MaxFailedAttempts: 20, LockoutDuration: time.Minute, RateLimitPerMinute: 100}, slog.New(slog.NewTextHandler(os.Stderr, nil)), metrics)
	server := radiusserver.New(config.RadiusConfig{
		Address: listenAddress, PasswordDelimiter: ",", RequireMessageAuthenticator: eapAddress != "" || challenge, PilotUsername: username, Challenge: challenge,
	}, repository, cipher, service, slog.New(slog.NewTextHandler(os.Stderr, nil)), metrics)
	conn, err := net.ListenPacket("udp", listenAddress)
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
	if eapAddress != "" {
		testEAPPAP(t, repository, user.ID, eapAddress, username, password, secret)
		return
	}
	exchange := func(userName, combined, state string, sign bool) *radius.Packet {
		packet := radius.New(radius.CodeAccessRequest, []byte(shared))
		_ = rfc2865.UserName_SetString(packet, userName)
		_ = rfc2865.UserPassword_SetString(packet, combined)
		_ = rfc2865.CallingStationID_SetString(packet, "2001:db8::17")
		if state != "" {
			_ = rfc2865.State_SetString(packet, state)
		}
		if sign {
			_ = rfc2869.MessageAuthenticator_Set(packet, make([]byte, md5.Size))
			data, err := packet.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			mac := hmac.New(md5.New, packet.Secret)
			mac.Write(data)
			_ = rfc2869.MessageAuthenticator_Set(packet, mac.Sum(nil))
		}
		requestCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		response, err := radius.Exchange(requestCtx, packet, conn.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	code, _ := totp.GenerateCode(secret, time.Now())
	if challenge {
		if got := exchange(username, "wrong", "", true).Code; got != radius.CodeAccessReject {
			t.Fatalf("wrong password: %s", got)
		}
		if got := exchange(username+"-other", password, "", true).Code; got != radius.CodeAccessReject {
			t.Fatalf("non-pilot request: %s", got)
		}
		begin := func() string {
			t.Helper()
			reply := exchange(username, password, "", true)
			state := rfc2865.State_GetString(reply)
			if reply.Code != radius.CodeAccessChallenge || len(state) != 43 || rfc2865.ReplyMessage_GetString(reply) == "" {
				t.Fatalf("expected challenge with state and prompt, got %s", reply.Code)
			}
			return state
		}
		badState := begin()
		if got := exchange(username, "invalid-code", badState, true).Code; got != radius.CodeAccessReject {
			t.Fatalf("wrong OTP: %s", got)
		}
		if got := exchange(username, code, badState, true).Code; got != radius.CodeAccessReject {
			t.Fatalf("state reused after invalid OTP: %s", got)
		}
		state := begin()
		if got := exchange(username, code, strings.Repeat("x", 43), true).Code; got != radius.CodeAccessReject {
			t.Fatalf("unknown state: %s", got)
		}
		code, _ = totp.GenerateCode(secret, time.Now())
		if got := exchange(username, code, state, true).Code; got != radius.CodeAccessAccept {
			t.Fatalf("valid second factor: %s", got)
		}
		if got := exchange(username, code, state, true).Code; got != radius.CodeAccessReject {
			t.Fatalf("state replay: %s", got)
		}
		if got := exchange(username, code, begin(), true).Code; got != radius.CodeAccessReject {
			t.Fatalf("OTP replay with fresh challenge: %s", got)
		}
		return
	}
	if got := exchange(username+"-other", password+","+code, "", true).Code; got != radius.CodeAccessReject || metrics.AuthAttempts.Load() != 0 {
		t.Fatalf("non-pilot request reached authentication or was accepted: %s", got)
	}
	if got := exchange(username, password+","+code, "", true).Code; got != radius.CodeAccessAccept {
		t.Fatalf("valid request: %s", got)
	}
	if got := exchange(username, password+","+code, "", true).Code; got != radius.CodeAccessReject {
		t.Fatalf("replay request: %s", got)
	}
	if got := exchange(username, "wrong,"+code, "", false).Code; got != radius.CodeAccessReject {
		t.Fatalf("wrong primary request: %s", got)
	}
	events, err := repository.ListAuthEvents(ctx, user.ID, 10, 0)
	if err != nil || len(events) != 3 || events[0].RadiusUserIP != "" ||
		events[2].RadiusUserIP != "2001:db8::17" || events[2].SourceIP != proxyIP {
		t.Fatalf("incorrect signed RADIUS Calling-Station-Id attribution: %v", err)
	}
}

func testEAPPAP(t *testing.T, repository *store.Store, userID, address, username, password, totpSecret string) {
	t.Helper()
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	nasSecret, ca, serverName := os.Getenv("TEST_EAP_NAS_SECRET"), os.Getenv("TEST_EAP_CA_FILE"), os.Getenv("TEST_EAP_SERVER_NAME")
	if nasSecret == "" || ca == "" || serverName == "" {
		t.Fatal("EAP NAS secret, CA file and server name are required")
	}
	file := filepath.Join(t.TempDir(), "ttls.conf")
	code, err := totp.GenerateCode(totpSecret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, factor, certName, want, reason string }{
		{"wrong server name", code, "wrong.example.test", "FAILURE", ""},
		{"wrong factor", "invalid-test-factor", serverName, "FAILURE", "invalid_second_factor"},
		{"fresh TOTP", code, serverName, "SUCCESS", "authenticated"},
		{"TOTP replay", code, serverName, "FAILURE", "otp_replay"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := fmt.Sprintf("network={\n key_mgmt=WPA-EAP\n eap=TTLS\n identity=%q\n password=%q\n ca_cert=%q\n domain_match=%q\n phase2=\"auth=PAP\"\n}\n", username, password+","+tc.factor, ca, tc.certName)
			if err := os.WriteFile(file, []byte(conf), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, "eapol_test", "-c", file, "-a", host, "-p", port, "-s", nasSecret, "-t", "8").CombinedOutput()
			if ctx.Err() != nil || (err != nil) != (tc.want == "FAILURE") || !strings.HasSuffix(strings.TrimSpace(string(out)), "\n"+tc.want) {
				for _, line := range strings.Split(string(out), "\n") {
					if strings.HasPrefix(line, "EAP: EAP entering state ") || strings.HasPrefix(line, "RADIUS: Received RADIUS message") || line == "Authentication timed out" {
						t.Log(line)
					}
				}
				t.Fatalf("eapol_test did not produce expected %s", tc.want)
			}
			events, err := repository.ListAuthEvents(ctx, userID, 1, 0)
			if err != nil || (tc.reason == "" && len(events) != 0) || (tc.reason != "" && (len(events) != 1 || events[0].Reason != tc.reason)) {
				t.Fatalf("unexpected audit result for %q: %v", tc.name, err)
			}
		})
	}
}
