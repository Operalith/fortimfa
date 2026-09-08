package logger

import (
	"log/slog"
	"os"
	"strings"
)

// New creates a structured logger.
//
// We use slog from the standard library to keep dependencies low while still
// getting structured logs. Security and infrastructure services benefit from
// structured logging because operators often need to filter events by fields
// such as component, username, client IP, or event type.
func New(level string) *slog.Logger {
	var logLevel slog.Level

	switch strings.ToLower(level) {
	case "debug":
		logLevel = slog.LevelDebug
	case "warn":
		logLevel = slog.LevelWarn
	case "error":
		logLevel = slog.LevelError
	default:
		logLevel = slog.LevelInfo
	}

	handler := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: logLevel,
	})

	return slog.New(handler)
}
