package http_test

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Operalith/fortimfa/internal/auth"
	"github.com/Operalith/fortimfa/internal/config"
	"github.com/Operalith/fortimfa/internal/observability"
	radiusserver "github.com/Operalith/fortimfa/internal/radius"
	"github.com/Operalith/fortimfa/internal/security"
	"github.com/Operalith/fortimfa/internal/store"
	"github.com/pquerna/otp/totp"
	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2869"
)

func testMappedRADIUS(t *testing.T, repository *store.Store, cipher *security.Cipher, service *auth.Service,
	logger *slog.Logger, metrics *observability.Metrics, itUser, staffUser string, loadUsers []string) {
	t.Helper()
	ctx := context.Background()
	const secret = "JBSWY3DPEHPK3PXP"
	ciphertext, err := cipher.Encrypt([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	for _, username := range append([]string{itUser, staffUser}, loadUsers...) {
		user, err := repository.UserByUsername(ctx, username)
		if err != nil {
			t.Fatal(err)
		}
		if err := repository.BeginEnrollment(ctx, user.ID, ciphertext, "Test"); err != nil {
			t.Fatal(err)
		}
		if err := repository.ActivateEnrollment(ctx, user.ID, ciphertext, 0, nil); err != nil {
			t.Fatal(err)
		}
	}
	const shared = "synthetic-radius-group-secret"
	encrypted, err := cipher.Encrypt([]byte(shared))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.CreateRadiusClient(ctx, "mapped-test-client", "127.0.0.1", "", encrypted); err != nil {
		t.Fatal(err)
	}
	server := radiusserver.New(config.RadiusConfig{Challenge: true, RequireMessageAuthenticator: true, RequireDirectory: true},
		repository, cipher, service, logger, metrics)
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
	makePacket := func(t *testing.T, username, credential, state string) *radius.Packet {
		t.Helper()
		packet := radius.New(radius.CodeAccessRequest, []byte(shared))
		_ = rfc2865.UserName_SetString(packet, username)
		_ = rfc2865.UserPassword_SetString(packet, credential)
		if state != "" {
			_ = rfc2865.State_SetString(packet, state)
		}
		_ = rfc2869.MessageAuthenticator_Set(packet, make([]byte, md5.Size))
		wire, err := packet.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		mac := hmac.New(md5.New, packet.Secret)
		mac.Write(wire)
		_ = rfc2869.MessageAuthenticator_Set(packet, mac.Sum(nil))
		return packet
	}
	exchange := func(t *testing.T, username, credential, state string) *radius.Packet {
		t.Helper()
		requestCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		reply, err := radius.Exchange(requestCtx, makePacket(t, username, credential, state), conn.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}

	bad := exchange(t, itUser, testADUserPassword, "")
	bad = exchange(t, itUser, "invalid-code", rfc2865.State_GetString(bad))
	if bad.Code != radius.CodeAccessReject || len(readFortinetGroups(t, bad)) != 0 {
		t.Fatal("invalid MFA must not grant RADIUS group access")
	}
	for username, want := range map[string][]string{
		itUser: {"Forti-IT", "Forti-Staff"}, staffUser: {"Forti-Staff"},
	} {
		reply := exchange(t, username, testADUserPassword, "")
		state := rfc2865.State_GetString(reply)
		if reply.Code != radius.CodeAccessChallenge || state == "" || len(readFortinetGroups(t, reply)) != 0 {
			t.Fatalf("unexpected pre-MFA RADIUS response: %s", reply.Code)
		}
		code, err := totp.GenerateCode(secret, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		reply = exchange(t, username, code, state)
		got := readFortinetGroups(t, reply)
		slices.Sort(got)
		if reply.Code != radius.CodeAccessAccept || !slices.Equal(got, want) {
			t.Fatalf("mapped RADIUS response %s with groups %v, want %v", reply.Code, got, want)
		}
	}
	t.Run("50 simultaneous RADIUS challenge flows", func(t *testing.T) {
		elapsed := make([]time.Duration, len(loadUsers))
		t.Run("concurrent", func(t *testing.T) {
			for i, username := range loadUsers {
				t.Run(strconv.Itoa(i), func(t *testing.T) {
					t.Parallel()
					started := time.Now()
					challenge := exchange(t, username, testADUserPassword, "")
					state := rfc2865.State_GetString(challenge)
					if challenge.Code != radius.CodeAccessChallenge || state == "" {
						t.Fatalf("expected challenge, got %s", challenge.Code)
					}
					code, err := totp.GenerateCode(secret, time.Now())
					if err != nil {
						t.Fatal(err)
					}
					reply := exchange(t, username, code, state)
					if reply.Code != radius.CodeAccessAccept || !slices.Equal(readFortinetGroups(t, reply), []string{"Forti-Staff"}) {
						t.Fatalf("expected access with the mapped group, got %s", reply.Code)
					}
					elapsed[i] = time.Since(started)
				})
			}
		})
		reportLatency(t, "RADIUS", elapsed)
	})
	t.Run("live RADIUS policy", func(t *testing.T) {
		policy := store.RadiusPolicy{Challenge: true, RequireMessageAuthenticator: true, RequireDirectory: true}
		if err := repository.SaveRadiusPolicy(ctx, policy); err != nil {
			t.Fatal(err)
		}
		requestCtx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		defer cancel()
		if reply, err := radius.Exchange(requestCtx, makePacket(t, staffUser, testADUserPassword, ""), conn.LocalAddr().String()); err == nil {
			t.Fatalf("disabled RADIUS answered with %s", reply.Code)
		}
		policy.Version = 1
		policy.AcceptRequests = true
		if err := repository.SaveRadiusPolicy(ctx, policy); err != nil {
			t.Fatal(err)
		}
		if reply := exchange(t, staffUser, testADUserPassword, ""); reply.Code != radius.CodeAccessChallenge {
			t.Fatalf("enabled RADIUS returned %s instead of a challenge", reply.Code)
		}
	})
}

func reportLatency(t *testing.T, flow string, elapsed []time.Duration) {
	t.Helper()
	slices.Sort(elapsed)
	p95 := elapsed[(95*len(elapsed)+99)/100-1]
	t.Logf("%s, %d simultaneous users, p95 %s, max %s", flow, len(elapsed), p95.Round(time.Millisecond), elapsed[len(elapsed)-1].Round(time.Millisecond))
}

func readFortinetGroups(t *testing.T, packet *radius.Packet) []string {
	t.Helper()
	var groups []string
	for _, avp := range packet.Attributes {
		if avp.Type != rfc2865.VendorSpecific_Type {
			continue
		}
		vendor, value, err := radius.VendorSpecific(avp.Attribute)
		if err != nil || vendor != 12356 || len(value) < 3 || value[0] != 1 || int(value[1]) != len(value) {
			t.Fatal("invalid Fortinet group VSA")
		}
		groups = append(groups, string(value[2:]))
	}
	return groups
}
