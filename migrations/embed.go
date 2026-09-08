package migrations

import "embed"

// Files contains the forward-only schema migrations shipped with the binary.
//
//go:embed *.up.sql
var Files embed.FS
