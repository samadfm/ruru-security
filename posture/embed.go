// SPDX-License-Identifier: Apache-2.0
// Package postureassets embeds the Apache 2.0 licensed posture check YAML
// catalogue and the health rules so posture/checks/*.yaml and
// posture/rules/*.yaml are the single source of truth.
package postureassets

import "embed"

// ChecksFS holds all embedded posture check YAML files under checks/*.yaml.
//
//go:embed checks/*.yaml
var ChecksFS embed.FS

// RulesFS holds all embedded health rule YAML files under rules/*.yaml (B-051).
//
//go:embed rules/*.yaml
var RulesFS embed.FS
