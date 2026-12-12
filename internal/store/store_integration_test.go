package store_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Operalith/fortimfa/internal/platform/database"
	"github.com/Operalith/fortimfa/internal/security"
	"github.com/Operalith/fortimfa/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

func integrationStore(t *testing.T) (*store.Store, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := database.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return store.New(pool), pool
}

func TestRecoveryCodesRegenerationAndTOTPReplayAreAtomic(t *testing.T) {
	repository, pool := integrationStore(t)
	ctx := context.Background()
	username := fmt.Sprintf("store-test-%d", time.Now().UnixNano())
	hash, err := security.HashPassword("store integration password")
	if err != nil {
		t.Fatal(err)
	}
	user, err := repository.CreateLocalUser(ctx, username, "Store Test", hash)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM users WHERE id=$1`, user.ID) })
	if err := repository.BeginEnrollment(ctx, user.ID, "encrypted-secret", "Test"); err != nil {
		t.Fatal(err)
	}
	if err := repository.ActivateEnrollment(ctx, user.ID, "stale-secret", 99, nil); !errors.Is(err, store.ErrEnrollmentChanged) {
		t.Fatalf("confirmation accepted a different secret: %v", err)
	}
	oldHash := security.RecoveryCodeHash("AAAAA-BBBBB-CCCCC-DDDDD")
	if err := repository.ActivateEnrollment(ctx, user.ID, "encrypted-secret", 99, [][]byte{oldHash}); err != nil {
		t.Fatal(err)
	}
	if err := repository.BeginEnrollment(ctx, user.ID, "replacement-secret", "Test"); !errors.Is(err, store.ErrMFAAlreadyActive) {
		t.Fatalf("active MFA could be replaced from enrollment: %v", err)
	}
	if ok, err := repository.ConsumeRecoveryCode(ctx, user.ID, oldHash); err != nil || !ok {
		t.Fatalf("first recovery use: ok=%v err=%v", ok, err)
	}
	if ok, err := repository.ConsumeRecoveryCode(ctx, user.ID, oldHash); err != nil || ok {
		t.Fatalf("recovery replay: ok=%v err=%v", ok, err)
	}
	newHash := security.RecoveryCodeHash("EEEEE-FFFFF-11111-22222")
	if ok, err := repository.ReplaceRecoveryCodes(ctx, user.ID, "encrypted-secret", 100, [][]byte{newHash}); err != nil || !ok {
		t.Fatal(err)
	}
	if ok, _ := repository.ConsumeRecoveryCode(ctx, user.ID, oldHash); ok {
		t.Fatal("regeneration did not invalidate old code")
	}
	if ok, _ := repository.ConsumeRecoveryCode(ctx, user.ID, newHash); !ok {
		t.Fatal("new recovery code rejected")
	}
	if ok, _ := repository.ConsumeTOTPStep(ctx, user.ID, "encrypted-secret", 101); !ok {
		t.Fatal("first TOTP step rejected")
	}
	if ok, _ := repository.ConsumeTOTPStep(ctx, user.ID, "encrypted-secret", 101); ok {
		t.Fatal("TOTP replay accepted")
	}
	if ok, _ := repository.ConsumeTOTPStep(ctx, user.ID, "encrypted-secret", 102); !ok {
		t.Fatal("new TOTP step rejected")
	}
}

func TestRegisterMultipleDirectoryUsers(t *testing.T) {
	repository, pool := integrationStore(t)
	ctx := context.Background()
	name := fmt.Sprintf("ad-test-%d", time.Now().UnixNano())
	sourceID, err := repository.CreateLDAPSource(ctx, store.DirectorySource{
		Name: name, Host: "directory.example.test", Port: 389, TLSMode: "starttls",
		BaseDN: "DC=example,DC=test", BindDN: "bind@example.test", BindPasswordCiphertext: "test-ciphertext",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, "DELETE FROM users WHERE source_id=$1", sourceID)
		_, _ = pool.Exec(ctx, "DELETE FROM directory_sources WHERE id=$1", sourceID)
	})
	source, err := repository.DirectorySourceByID(ctx, sourceID)
	if err != nil {
		t.Fatal(err)
	}
	for _, username := range []string{name + "-first", name + "-second"} {
		if _, err := repository.RegisterLDAPUser(ctx, source, username); err != nil {
			t.Fatal(err)
		}
		user, err := repository.UserByUsername(ctx, username)
		if err != nil || user.SourceType != "active_directory" || user.PasswordHash != nil || user.MFAStatus != "not_enrolled" {
			t.Fatalf("invalid AD enrollment record for %s: %v", username, err)
		}
	}
	if _, err := repository.CreateLocalUser(ctx, strings.ToUpper(name+"-first"), "", "test-hash"); !errors.Is(err, store.ErrUsernameTaken) {
		t.Fatalf("local account duplicated an AD login: %v", err)
	}

	current := source
	current.Name += "-updated"
	if err := repository.UpdateLDAPSource(ctx, current); err != nil {
		t.Fatal(err)
	}
	if err := repository.UpdateLDAPSource(ctx, source); !errors.Is(err, store.ErrDirectoryChanged) {
		t.Fatalf("a stale source edit was accepted: %v", err)
	}
	if _, err := repository.RegisterLDAPUser(ctx, source, name+"-stale"); !errors.Is(err, store.ErrDirectoryChanged) {
		t.Fatalf("registration against stale settings was accepted: %v", err)
	}
}
