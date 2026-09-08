package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"log"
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
	default:
		fmt.Fprintln(os.Stderr, "usage: fortimfa [serve|migrate|admin create]")
		os.Exit(2)
	}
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
