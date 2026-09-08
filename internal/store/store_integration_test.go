package store_test

import (
	"context"
	"fmt"
	"os"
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
	oldHash := security.RecoveryCodeHash("AAAAA-BBBBB-CCCCC-DDDDD")
	if err := repository.ActivateEnrollment(ctx, user.ID, 99, [][]byte{oldHash}); err != nil {
		t.Fatal(err)
	}
	if ok, err := repository.ConsumeRecoveryCode(ctx, user.ID, oldHash); err != nil || !ok {
		t.Fatalf("first recovery use: ok=%v err=%v", ok, err)
	}
	if ok, err := repository.ConsumeRecoveryCode(ctx, user.ID, oldHash); err != nil || ok {
		t.Fatalf("recovery replay: ok=%v err=%v", ok, err)
	}
	newHash := security.RecoveryCodeHash("EEEEE-FFFFF-11111-22222")
	if err := repository.ReplaceRecoveryCodes(ctx, user.ID, [][]byte{newHash}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := repository.ConsumeRecoveryCode(ctx, user.ID, oldHash); ok {
		t.Fatal("regeneration did not invalidate old code")
	}
	if ok, _ := repository.ConsumeRecoveryCode(ctx, user.ID, newHash); !ok {
		t.Fatal("new recovery code rejected")
	}
	if ok, _ := repository.ConsumeTOTPStep(ctx, user.ID, 100); !ok {
		t.Fatal("first TOTP step rejected")
	}
	if ok, _ := repository.ConsumeTOTPStep(ctx, user.ID, 100); ok {
		t.Fatal("TOTP replay accepted")
	}
	if ok, _ := repository.ConsumeTOTPStep(ctx, user.ID, 101); !ok {
		t.Fatal("new TOTP step rejected")
	}
}
