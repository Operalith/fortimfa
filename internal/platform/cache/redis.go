package cache

import (
	"context"
	"fmt"
	"net"
	"strconv"

	"github.com/Operalith/fortimfa/internal/config"
	"github.com/redis/go-redis/v9"
)

// NewRedisClient creates and verifies a Redis client.
//
// Redis will later be used for OTP TTL state, retry counters, and rate limiting.
// Verifying connectivity during startup helps catch configuration mistakes early
// instead of failing only after authentication traffic arrives.
func NewRedisClient(ctx context.Context, cfg config.RedisConfig) (*redis.Client, error) {
	client := redis.NewClient(&redis.Options{
		Addr:                  net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
		Password:              cfg.Password,
		DB:                    cfg.DB,
		DialTimeout:           cfg.DialTimeout,
		ReadTimeout:           cfg.ReadTimeout,
		WriteTimeout:          cfg.WriteTimeout,
		ContextTimeoutEnabled: true,
	})

	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("ping redis: %w", err)
	}

	return client, nil
}
