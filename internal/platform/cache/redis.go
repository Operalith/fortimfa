package cache

import (
	"context"
	"fmt"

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
		Addr:         fmt.Sprintf("%s:%d", cfg.Host, cfg.Port),
		Password:     cfg.Password,
		DB:           cfg.DB,
		DialTimeout:  cfg.DialTimeout,
		ReadTimeout:  cfg.ReadTimeout,
		WriteTimeout: cfg.WriteTimeout,
	})

	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("ping redis: %w", err)
	}

	return client, nil
}
