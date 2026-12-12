package main

import (
	"context"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"github.com/Operalith/fortimfa/internal/auth"
	"github.com/Operalith/fortimfa/internal/config"
	"github.com/Operalith/fortimfa/internal/platform/database"
	"github.com/Operalith/fortimfa/internal/security"
	"github.com/Operalith/fortimfa/internal/store"
	"github.com/go-ldap/ldap/v3"
)

func directoryCommand(args []string) {
	if len(args) == 0 {
		log.Fatal("usage: fortimfa directory [create|add-user]")
	}
	flags := flag.NewFlagSet("directory "+args[0], flag.ExitOnError)
	name := flags.String("name", "", "directory source name")
	var source store.DirectorySource
	var username string
	var caFile string
	var secretStdin bool
	var allowPlaintext bool
	var startTLS bool
	var cipher *security.Cipher
	switch args[0] {
	case "create":
		flags.StringVar(&source.Host, "host", "", "LDAP server host (certificate name for LDAPS)")
		flags.StringVar(&source.SecondaryHost, "secondary-host", "", "optional secondary controller in the same domain")
		flags.IntVar(&source.Port, "port", 0, "LDAP port (636 for LDAPS; 389 otherwise)")
		flags.StringVar(&source.BaseDN, "base-dn", "", "AD user search base")
		flags.StringVar(&source.BindDN, "bind-dn", "", "read-only bind account DN or UPN")
		flags.StringVar(&caFile, "ca-file", "", "verified issuing CA or self-signed server certificate (PEM)")
		flags.BoolVar(&secretStdin, "secret-stdin", false, "read bind password from standard input")
		flags.BoolVar(&allowPlaintext, "allow-plaintext", false, "use unencrypted LDAP for an isolated pilot")
		flags.BoolVar(&startTLS, "starttls", false, "require a verified TLS upgrade on the LDAP port")
	case "add-user":
		flags.StringVar(&username, "username", "", "one approved AD sAMAccountName")
	default:
		log.Fatal("usage: fortimfa directory [create|add-user]")
	}
	_ = flags.Parse(args[1:])
	source.Name = strings.TrimSpace(*name)
	username = strings.TrimSpace(username)
	if flags.NArg() != 0 || source.Name == "" || len(source.Name) > 100 {
		log.Fatal("a directory source name of at most 100 bytes is required")
	}
	cfg, err := config.Load()
	if err != nil {
		log.Fatal(err)
	}
	if args[0] == "create" {
		source.TLSMode = "ldaps"
		defaultPort := 636
		if startTLS {
			source.TLSMode = "starttls"
			defaultPort = 389
		}
		if allowPlaintext {
			if cfg.App.Env == "production" || caFile != "" || startTLS || source.SecondaryHost != "" {
				log.Fatal("plaintext LDAP is unavailable in production, with a secondary controller, with --ca-file, or with --starttls")
			}
			source.TLSMode = "plain"
			defaultPort = 389
		}
		if source.Port == 0 {
			source.Port = defaultPort
		}
		if source.Host == "" || strings.ContainsAny(source.Host, "/:@?# \t\r\n") || source.Port < 1 || source.Port > 65535 || source.BindDN == "" || !secretStdin {
			log.Fatal("LDAP host, valid port, base DN, bind account and --secret-stdin are required")
		}
		if len(source.SecondaryHost) > 255 || strings.ContainsAny(source.SecondaryHost, "/:@?# \t\r\n") ||
			strings.EqualFold(strings.TrimSuffix(source.Host, "."), strings.TrimSuffix(source.SecondaryHost, ".")) {
			log.Fatal("secondary controller must be a different LDAP hostname")
		}
		if dn, err := ldap.ParseDN(source.BaseDN); err != nil || len(dn.RDNs) == 0 {
			log.Fatal("invalid LDAP base DN")
		}
		if caFile != "" {
			source.CACertificatePEM = readCA(caFile)
		}
		cipher, err = security.NewCipher(cfg.Security.EncryptionKey)
		if err != nil {
			log.Fatal(err)
		}
		source.BindPasswordCiphertext, err = cipher.Encrypt([]byte(readSecret(8192)))
		if err != nil {
			log.Fatal(err)
		}
	} else if username == "" || len(username) > 150 || strings.ContainsAny(username, "@\\/\x00\r\n") {
		log.Fatal("a single AD sAMAccountName is required")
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
	repository := store.New(db)
	if args[0] == "create" {
		if source.SecondaryHost != "" {
			source.Type, source.IsActive, source.ConnectTimeoutSeconds = "active_directory", true, 5
			service := auth.New(repository, nil, cipher, nil, cfg.Auth, nil, nil)
			if err := service.VerifyADSource(ctx, source); err != nil {
				log.Fatal("verify both AD controllers: ", err)
			}
		}
		_, err = repository.CreateLDAPSource(ctx, source)
	} else {
		err = repository.AddLDAPUser(ctx, source.Name, username)
	}
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("directory %s completed\n", args[0])
}

func readCA(path string) string {
	file, err := os.Open(path)
	if err != nil {
		log.Fatal("open LDAPS CA file: ", err)
	}
	defer file.Close()
	const limit = 1 << 20
	pem, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(pem) > limit || strings.Contains(string(pem), "PRIVATE KEY") || !x509.NewCertPool().AppendCertsFromPEM(pem) {
		log.Fatal("expected a PEM certificate file without private keys")
	}
	return string(pem)
}
