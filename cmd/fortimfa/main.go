package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Operalith/fortimfa/internal/app"
	"github.com/Operalith/fortimfa/internal/config"
	"github.com/Operalith/fortimfa/internal/platform/database"
	"github.com/Operalith/fortimfa/internal/security"
	"github.com/Operalith/fortimfa/internal/store"
)

func main() {
	command := "serve"
	if len(os.Args) > 1 {
		command = os.Args[1]
	}
	switch command {
	case "serve":
		serve()
	case "migrate":
		migrateOnly()
	case "admin":
		adminCommand(os.Args[2:])
	case "radius-client":
		radiusClientCommand(os.Args[2:])
	case "directory":
		directoryCommand(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, "usage: fortimfa [serve|migrate|admin create|radius-client create|directory create|directory add-user]")
		os.Exit(2)
	}
}

func radiusClientCommand(args []string) {
	if len(args) == 0 || args[0] != "create" {
		fmt.Fprintln(os.Stderr, "usage: fortimfa radius-client create --name NAME --ip IP [--description TEXT] --secret-stdin")
		os.Exit(2)
	}
	flags := flag.NewFlagSet("radius-client create", flag.ExitOnError)
	name := flags.String("name", "", "RADIUS client name")
	ip := flags.String("ip", "", "exact RADIUS client source IP")
	description := flags.String("description", "", "operator description")
	secretStdin := flags.Bool("secret-stdin", false, "read shared secret from standard input")
	_ = flags.Parse(args[1:])
	if strings.TrimSpace(*name) == "" || net.ParseIP(strings.TrimSpace(*ip)) == nil || !*secretStdin {
		flags.Usage()
		os.Exit(2)
	}
	secret := readSecret(8192)
	if len(secret) < 16 {
		log.Fatal("RADIUS shared secret must be at least 16 characters")
	}
	cfg, err := config.Load()
	if err != nil {
		log.Fatal(err)
	}
	cipher, err := security.NewCipher(cfg.Security.EncryptionKey)
	if err != nil {
		log.Fatal(err)
	}
	encrypted, err := cipher.Encrypt([]byte(secret))
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := database.NewPostgresPool(ctx, cfg.Postgres)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	if err := database.Migrate(ctx, db); err != nil {
		log.Fatal(err)
	}
	client, err := store.New(db).CreateRadiusClient(ctx, strings.TrimSpace(*name), strings.TrimSpace(*ip), strings.TrimSpace(*description), encrypted)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("created RADIUS client %s for %s\n", client.Name, client.IPAddress)
}

func readSecret(max int64) string {
	value, err := io.ReadAll(io.LimitReader(os.Stdin, max+3))
	secret := strings.TrimSuffix(strings.TrimSuffix(string(value), "\n"), "\r")
	if err != nil || len(secret) == 0 || int64(len(secret)) > max || strings.ContainsAny(secret, "\x00\r\n") {
		log.Fatal("expected one nonempty secret on standard input")
	}
	return secret
}

func serve() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	application, err := app.New()
	if err != nil {
		log.Fatalf("failed to initialize application: %v", err)
	}
	if err := application.Run(ctx); err != nil {
		log.Fatalf("application stopped with error: %v", err)
	}
}

func migrateOnly() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := database.NewPostgresPool(ctx, cfg.Postgres)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	if err := database.Migrate(ctx, db); err != nil {
		log.Fatal(err)
	}
	fmt.Println("database migrations are current")
}

func adminCommand(args []string) {
	if len(args) == 0 || args[0] != "create" {
		fmt.Fprintln(os.Stderr, "usage: fortimfa admin create --username NAME [--full-name NAME] --password-stdin")
		os.Exit(2)
	}
	flags := flag.NewFlagSet("admin create", flag.ExitOnError)
	username := flags.String("username", "", "administrator username")
	fullName := flags.String("full-name", "", "display name")
	passwordStdin := flags.Bool("password-stdin", false, "read password from standard input")
	_ = flags.Parse(args[1:])
	if strings.TrimSpace(*username) == "" || !*passwordStdin {
		flags.Usage()
		os.Exit(2)
	}
	reader := bufio.NewReader(io.LimitReader(os.Stdin, 2049))
	password, err := reader.ReadString('\n')
	if err != nil && len(password) == 0 {
		log.Fatal("read password: ", err)
	}
	password = strings.TrimRight(password, "\r\n")
	hash, err := security.HashPassword(password)
	if err != nil {
		log.Fatal(err)
	}
	cfg, err := config.Load()
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := database.NewPostgresPool(ctx, cfg.Postgres)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	if err := database.Migrate(ctx, db); err != nil {
		log.Fatal(err)
	}
	admin, err := store.New(db).CreateAdmin(ctx, *username, hash, *fullName)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("created administrator %s\n", admin.Username)
}
