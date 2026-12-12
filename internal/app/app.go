package app

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/Operalith/fortimfa/internal/auth"
	"github.com/Operalith/fortimfa/internal/config"
	"github.com/Operalith/fortimfa/internal/observability"
	"github.com/Operalith/fortimfa/internal/platform/cache"
	"github.com/Operalith/fortimfa/internal/platform/database"
	"github.com/Operalith/fortimfa/internal/platform/logger"
	radiusserver "github.com/Operalith/fortimfa/internal/radius"
	"github.com/Operalith/fortimfa/internal/security"
	"github.com/Operalith/fortimfa/internal/store"
	httplayer "github.com/Operalith/fortimfa/internal/transport/http"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

// App is the application composition root.
type App struct {
	cfg          config.Config
	logger       *slog.Logger
	db           *pgxpool.Pool
	redis        *redis.Client
	httpServer   *httplayer.Server
	radiusServer *radiusserver.Server
}

// New creates the application and verifies critical startup dependencies.
func New() (*App, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}

	log := logger.New(cfg.Log.Level)

	// A bounded startup context prevents dependency initialization from hanging
	// indefinitely during boot if a network service is unreachable.
	startupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	dbPool, err := database.NewPostgresPool(startupCtx, cfg.Postgres)
	if err != nil {
		return nil, fmt.Errorf("initialize postgres: %w", err)
	}
	if err := database.Migrate(startupCtx, dbPool); err != nil {
		dbPool.Close()
		return nil, fmt.Errorf("migrate database: %w", err)
	}

	redisClient, err := cache.NewRedisClient(startupCtx, cfg.Redis)
	if err != nil {
		dbPool.Close()
		return nil, fmt.Errorf("initialize redis: %w", err)
	}

	cipher, err := security.NewCipher(cfg.Security.EncryptionKey)
	if err != nil {
		_ = redisClient.Close()
		dbPool.Close()
		return nil, fmt.Errorf("initialize encryption: %w", err)
	}
	repository := store.New(dbPool)
	metrics := &observability.Metrics{}
	totpManager := security.NewTOTP(cipher, cfg.Auth.TOTPIssuer, cfg.Auth.TOTPSkew)
	authService := auth.New(repository, redisClient, cipher, totpManager, cfg.Auth, log, metrics)

	httpServer, err := httplayer.NewServer(httplayer.Config{
		Name:           cfg.App.Name,
		Env:            cfg.App.Env,
		Host:           cfg.HTTP.Host,
		Port:           cfg.HTTP.Port,
		PublicURL:      cfg.HTTP.PublicURL,
		TrustedProxies: cfg.HTTP.TrustedProxies,
		Logger:         log,
		DB:             dbPool,
		Redis:          redisClient,
		Store:          repository,
		Auth:           authService,
		Cipher:         cipher,
		TOTP:           totpManager,
		Security:       cfg.Security,
		AuthConfig:     cfg.Auth,
		Radius:         cfg.Radius,
		Metrics:        metrics,
	})
	if err != nil {
		_ = redisClient.Close()
		dbPool.Close()
		return nil, fmt.Errorf("initialize HTTP server: %w", err)
	}
	var radiusServer *radiusserver.Server
	if cfg.Radius.Enabled {
		radiusServer = radiusserver.New(cfg.Radius, repository, cipher, authService, log, metrics)
	}

	return &App{
		cfg:          cfg,
		logger:       log,
		db:           dbPool,
		redis:        redisClient,
		httpServer:   httpServer,
		radiusServer: radiusServer,
	}, nil
}

// Run starts the application and blocks until shutdown is complete.
func (a *App) Run(ctx context.Context) error {
	if a.httpServer == nil {
		return fmt.Errorf("http server is not initialized")
	}

	a.logger.Info("starting application",
		slog.String("service", a.cfg.App.Name),
		slog.String("environment", a.cfg.App.Env),
		slog.String("http_addr", fmt.Sprintf("%s:%d", a.cfg.HTTP.Host, a.cfg.HTTP.Port)),
	)

	serverErrCh := make(chan error, 2)

	go func() {
		serverErrCh <- a.httpServer.Start()
	}()
	if a.radiusServer != nil {
		a.logger.Info("RADIUS server starting", slog.String("addr", a.cfg.Radius.Address))
		go func() { serverErrCh <- a.radiusServer.ListenAndServe() }()
	}

	select {
	case <-ctx.Done():
		a.logger.Info("shutdown signal received")

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		if err := a.shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown application: %w", err)
		}

		a.logger.Info("application shutdown completed")
		return nil

	case err := <-serverErrCh:
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if shutdownErr := a.shutdown(shutdownCtx); shutdownErr != nil {
			return fmt.Errorf("server stopped (%v), shutdown also failed: %w", err, shutdownErr)
		}
		if err != nil {
			return fmt.Errorf("application server stopped: %w", err)
		}

		return nil
	}
}

func (a *App) shutdown(ctx context.Context) error {
	if a.httpServer != nil {
		if err := a.httpServer.Shutdown(ctx); err != nil {
			return fmt.Errorf("shutdown http server: %w", err)
		}
	}
	if a.radiusServer != nil {
		if err := a.radiusServer.Shutdown(ctx); err != nil {
			return fmt.Errorf("shutdown RADIUS server: %w", err)
		}
	}

	if a.redis != nil {
		if err := a.redis.Close(); err != nil {
			return fmt.Errorf("close redis: %w", err)
		}
	}

	if a.db != nil {
		a.db.Close()
	}

	return nil
}
