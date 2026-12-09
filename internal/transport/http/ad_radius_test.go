package http_test

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"log/slog"
	"net"
	"slices"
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
	logger *slog.Logger, metrics *observability.Metrics, itUser, staffUser string) {
	t.Helper()
	ctx := context.Background()
	const secret = "JBSWY3DPEHPK3PXP"
	ciphertext, err := cipher.Encrypt([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	for _, username := range []string{itUser, staffUser} {
		user, err := repository.UserByUsername(ctx, username)
		if err != nil {
			t.Fatal(err)
		}
		if err := repository.BeginEnrollment(ctx, user.ID, ciphertext, "Test"); err != nil {
			t.Fatal(err)
		}
		if err := repository.ActivateEnrollment(ctx, user.ID, 0, nil); err != nil {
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
	exchange := func(username, credential, state string) *radius.Packet {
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
		requestCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		reply, err := radius.Exchange(requestCtx, packet, conn.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}

	bad := exchange(itUser, testADUserPassword, "")
	bad = exchange(itUser, "invalid-code", rfc2865.State_GetString(bad))
	if bad.Code != radius.CodeAccessReject || len(readFortinetGroups(t, bad)) != 0 {
		t.Fatal("invalid MFA must not grant RADIUS group access")
	}
	for username, want := range map[string][]string{
		itUser: {"Forti-IT", "Forti-Staff"}, staffUser: {"Forti-Staff"},
	} {
		reply := exchange(username, testADUserPassword, "")
		state := rfc2865.State_GetString(reply)
		if reply.Code != radius.CodeAccessChallenge || state == "" || len(readFortinetGroups(t, reply)) != 0 {
			t.Fatalf("unexpected pre-MFA RADIUS response: %s", reply.Code)
		}
		code, err := totp.GenerateCode(secret, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		reply = exchange(username, code, state)
		got := readFortinetGroups(t, reply)
		slices.Sort(got)
		if reply.Code != radius.CodeAccessAccept || !slices.Equal(got, want) {
			t.Fatalf("mapped RADIUS response %s with groups %v, want %v", reply.Code, got, want)
		}
	}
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
