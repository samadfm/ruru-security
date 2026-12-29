// SPDX-License-Identifier: AGPL-3.0-only

// Package migrations embeds all PostgreSQL schema migration SQL files so
// `ruru-server migrate` runs self-contained on any installed host.
package migrations

import "embed"

// FS holds all ordered *.sql schema migrations (0001_init.sql onward).
//
//go:embed *.sql
var FS embed.FS
