package cache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"

	"github.com/redis/go-redis/v9"
)

var loginAttempts = redis.NewScript(`
local function increment(key)
    local attempts = redis.call('INCR', key)
    if attempts == 1 then redis.call('EXPIRE', key, 60) end
    return attempts
end
if increment(KEYS[1]) > tonumber(ARGV[1]) then return 0 end
if increment(KEYS[2]) > tonumber(ARGV[2]) then return 0 end
return 1
`)

// AllowLogin limits both the source and each account from that source in one Redis operation.
func AllowLogin(ctx context.Context, client *redis.Client, scope, source, username string, sourceLimit, accountLimit int) (bool, error) {
	sourceHash := sha256.Sum256([]byte(scope + "\x00" + source))
	userHash := sha256.Sum256([]byte(username))
	sourceKey := "fortimfa:login:" + hex.EncodeToString(sourceHash[:])
	allowed, err := loginAttempts.Run(ctx, client, []string{sourceKey, sourceKey + ":" + hex.EncodeToString(userHash[:])}, sourceLimit, accountLimit).Int()
	return allowed == 1, err
}
