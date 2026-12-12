package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config contains all application configuration.
//
// This object should remain the single source of truth for runtime settings.
// Keeping configuration centralized makes startup predictable and avoids
// scattered environment reads throughout the codebase.
type Config struct {
	App      AppConfig
	HTTP     HTTPConfig
	Security SecurityConfig
	Auth     AuthConfig
	Radius   RadiusConfig
	Log      LogConfig
	Postgres PostgresConfig
	Redis    RedisConfig
}

// AppConfig contains general application settings.
type AppConfig struct {
	Name string
	Env  string
}

// HTTPConfig contains HTTP server settings.
type HTTPConfig struct {
	Host           string
	Port           int
	PublicURL      string
	TrustedProxies []netip.Addr
}

type SecurityConfig struct {
	EncryptionKey  string
	SessionHMACKey string
	CookieSecure   bool
	SessionTTL     time.Duration
}

type AuthConfig struct {
	TOTPIssuer         string
	TOTPSkew           uint
	MaxFailedAttempts  int
	LockoutDuration    time.Duration
	RateLimitPerMinute int
}

type RadiusConfig struct {
	Enabled                     bool
	Address                     string
	PasswordDelimiter           string
	RequireMessageAuthenticator bool
	Challenge                   bool
	RequireDirectory            bool
	PilotUsername               string
}

// LogConfig contains logger settings.
type LogConfig struct {
	Level string
}

// PostgresConfig contains PostgreSQL connection settings.
type PostgresConfig struct {
	Host            string
	Port            int
	User            string
	Password        string
	Database        string
	SSLMode         string
	MaxOpenConns    int32
	MinOpenConns    int32
	MaxConnLifetime time.Duration
	MaxConnIdleTime time.Duration
}

// RedisConfig contains Redis connection settings.
type RedisConfig struct {
	Host         string
	Port         int
	Password     string
	DB           int
	DialTimeout  time.Duration
	ReadTimeout  time.Duration
	WriteTimeout time.Duration
}

// Load reads environment variables and validates the result.
func Load() (Config, error) {
	var trustedProxies []netip.Addr
	if raw := strings.TrimSpace(os.Getenv("HTTP_TRUSTED_PROXIES")); raw != "" {
		for _, value := range strings.Split(raw, ",") {
			ip, err := netip.ParseAddr(strings.TrimSpace(value))
			if err != nil || ip.Zone() != "" || ip.Unmap().IsUnspecified() {
				return Config{}, fmt.Errorf("HTTP_TRUSTED_PROXIES requires comma-separated IP addresses")
			}
			trustedProxies = append(trustedProxies, ip.Unmap())
		}
	}
	cfg := Config{
		App: AppConfig{
			Name: getEnv("APP_NAME", "fortimfa"),
			Env:  getEnv("APP_ENV", "development"),
		},
		HTTP: HTTPConfig{
			Host:           getEnv("HTTP_HOST", "0.0.0.0"),
			Port:           getEnvAsInt("HTTP_PORT", 8080),
			PublicURL:      strings.TrimRight(getEnv("PUBLIC_URL", "http://localhost:8080"), "/"),
			TrustedProxies: trustedProxies,
		},
		Security: SecurityConfig{
			EncryptionKey:  getEnv("ENCRYPTION_KEY", ""),
			SessionHMACKey: getEnv("SESSION_HMAC_KEY", ""),
			CookieSecure:   getEnvAsBool("COOKIE_SECURE", false),
			SessionTTL:     getEnvAsDuration("SESSION_TTL", 8*time.Hour),
		},
		Auth: AuthConfig{
			TOTPIssuer:         getEnv("TOTP_ISSUER", "FortiMFA"),
			TOTPSkew:           uint(getEnvAsInt("TOTP_SKEW", 1)),
			MaxFailedAttempts:  getEnvAsInt("MAX_FAILED_ATTEMPTS", 5),
			LockoutDuration:    getEnvAsDuration("LOCKOUT_DURATION", 5*time.Minute),
			RateLimitPerMinute: getEnvAsInt("RATE_LIMIT_PER_MINUTE", 20),
		},
		Radius: RadiusConfig{
			Enabled:                     getEnvAsBool("RADIUS_ENABLED", true),
			Address:                     getEnv("RADIUS_ADDR", ":1812"),
			PasswordDelimiter:           getEnv("RADIUS_PASSWORD_DELIMITER", ","),
			RequireMessageAuthenticator: getEnvAsBool("RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR", false),
			Challenge:                   getEnvAsBool("RADIUS_CHALLENGE", false),
			RequireDirectory:            getEnvAsBool("RADIUS_REQUIRE_DIRECTORY", false),
			PilotUsername:               strings.TrimSpace(os.Getenv("RADIUS_PILOT_USERNAME")),
		},
		Log: LogConfig{
			Level: strings.ToLower(getEnv("LOG_LEVEL", "info")),
		},
		Postgres: PostgresConfig{
			Host:            getEnv("POSTGRES_HOST", "127.0.0.1"),
			Port:            getEnvAsInt("POSTGRES_PORT", 5432),
			User:            getEnv("POSTGRES_USER", "postgres"),
			Password:        getEnv("POSTGRES_PASSWORD", "postgres"),
			Database:        getEnv("POSTGRES_DB", "fortimfa"),
			SSLMode:         getEnv("POSTGRES_SSLMODE", "disable"),
			MaxOpenConns:    int32(getEnvAsInt("POSTGRES_MAX_OPEN_CONNS", 10)),
			MinOpenConns:    int32(getEnvAsInt("POSTGRES_MIN_OPEN_CONNS", 2)),
			MaxConnLifetime: getEnvAsDuration("POSTGRES_MAX_CONN_LIFETIME", 30*time.Minute),
			MaxConnIdleTime: getEnvAsDuration("POSTGRES_MAX_CONN_IDLE_TIME", 15*time.Minute),
		},
		Redis: RedisConfig{
			Host:         getEnv("REDIS_HOST", "127.0.0.1"),
			Port:         getEnvAsInt("REDIS_PORT", 6379),
			Password:     getEnv("REDIS_PASSWORD", ""),
			DB:           getEnvAsInt("REDIS_DB", 0),
			DialTimeout:  getEnvAsDuration("REDIS_DIAL_TIMEOUT", 5*time.Second),
			ReadTimeout:  getEnvAsDuration("REDIS_READ_TIMEOUT", 3*time.Second),
			WriteTimeout: getEnvAsDuration("REDIS_WRITE_TIMEOUT", 3*time.Second),
		},
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

// Validate checks whether the configuration is usable and safe enough to start.
func (c Config) Validate() error {
	if strings.TrimSpace(c.App.Name) == "" {
		return fmt.Errorf("app name must not be empty")
	}

	switch c.App.Env {
	case "development", "test", "staging", "production":
	default:
		return fmt.Errorf("invalid APP_ENV: %q", c.App.Env)
	}

	if strings.TrimSpace(c.HTTP.Host) == "" {
		return fmt.Errorf("http host must not be empty")
	}

	if c.HTTP.Port < 1 || c.HTTP.Port > 65535 {
		return fmt.Errorf("http port must be between 1 and 65535")
	}
	if c.HTTP.PublicURL == "" {
		return fmt.Errorf("PUBLIC_URL must not be empty")
	}
	if c.App.Env == "production" {
		publicURL, err := url.Parse(c.HTTP.PublicURL)
		if err != nil || publicURL.Scheme != "https" || publicURL.Hostname() == "" || publicURL.User != nil || !c.Security.CookieSecure {
			return fmt.Errorf("production requires an HTTPS PUBLIC_URL and COOKIE_SECURE=true")
		}
	}
	if c.Security.EncryptionKey == "" {
		return fmt.Errorf("ENCRYPTION_KEY is required (base64-encoded 32 bytes)")
	}
	if c.Security.SessionHMACKey == "" {
		return fmt.Errorf("SESSION_HMAC_KEY is required (base64-encoded at least 32 bytes)")
	}
	if c.Security.SessionTTL < 5*time.Minute {
		return fmt.Errorf("SESSION_TTL must be at least 5m")
	}
	if strings.TrimSpace(c.Auth.TOTPIssuer) == "" {
		return fmt.Errorf("TOTP_ISSUER must not be empty")
	}
	if c.Auth.TOTPSkew > 2 {
		return fmt.Errorf("TOTP_SKEW must be between 0 and 2")
	}
	if c.Auth.MaxFailedAttempts < 1 || c.Auth.MaxFailedAttempts > 20 {
		return fmt.Errorf("MAX_FAILED_ATTEMPTS must be between 1 and 20")
	}
	if c.Auth.LockoutDuration < time.Second || c.Auth.LockoutDuration > 24*time.Hour {
		return fmt.Errorf("LOCKOUT_DURATION must be between 1s and 24h")
	}
	if c.Auth.RateLimitPerMinute < 1 || c.Auth.RateLimitPerMinute > 1000 {
		return fmt.Errorf("RATE_LIMIT_PER_MINUTE must be between 1 and 1000")
	}
	if c.Radius.Enabled && strings.TrimSpace(c.Radius.Address) == "" {
		return fmt.Errorf("RADIUS_ADDR must not be empty when RADIUS is enabled")
	}
	if len(c.Radius.PasswordDelimiter) != 1 {
		return fmt.Errorf("RADIUS_PASSWORD_DELIMITER must be exactly one character")
	}
	if c.Radius.Challenge && !c.Radius.RequireMessageAuthenticator {
		return fmt.Errorf("RADIUS_CHALLENGE requires RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR")
	}

	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("invalid LOG_LEVEL: %q", c.Log.Level)
	}

	if strings.TrimSpace(c.Postgres.Host) == "" {
		return fmt.Errorf("postgres host must not be empty")
	}

	if c.Postgres.Port < 1 || c.Postgres.Port > 65535 {
		return fmt.Errorf("postgres port must be between 1 and 65535")
	}

	if strings.TrimSpace(c.Postgres.User) == "" {
		return fmt.Errorf("postgres user must not be empty")
	}

	if strings.TrimSpace(c.Postgres.Database) == "" {
		return fmt.Errorf("postgres database must not be empty")
	}

	switch c.Postgres.SSLMode {
	case "disable", "require", "verify-ca", "verify-full":
	default:
		return fmt.Errorf("invalid POSTGRES_SSLMODE: %q", c.Postgres.SSLMode)
	}

	if c.Postgres.MaxOpenConns < 1 {
		return fmt.Errorf("postgres max open conns must be at least 1")
	}

	if c.Postgres.MinOpenConns < 0 {
		return fmt.Errorf("postgres min open conns must not be negative")
	}

	if c.Postgres.MinOpenConns > c.Postgres.MaxOpenConns {
		return fmt.Errorf("postgres min open conns must not exceed max open conns")
	}

	if strings.TrimSpace(c.Redis.Host) == "" {
		return fmt.Errorf("redis host must not be empty")
	}

	if c.Redis.Port < 1 || c.Redis.Port > 65535 {
		return fmt.Errorf("redis port must be between 1 and 65535")
	}

	if c.Redis.DB < 0 {
		return fmt.Errorf("redis db must not be negative")
	}

	return nil
}

func getEnv(key, fallback string) string {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}

	return value
}

func getEnvAsInt(key string, fallback int) int {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}

	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}

	return parsed
}

func getEnvAsDuration(key string, fallback time.Duration) time.Duration {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}

	parsed, err := time.ParseDuration(value)
	if err != nil {
		return fallback
	}

	return parsed
}

func getEnvAsBool(key string, fallback bool) bool {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return fallback
	}
	return parsed
}
