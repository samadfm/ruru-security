// SPDX-License-Identifier: AGPL-3.0-only

// Package modules implements the Ruru agent security module interface, internal
// event bus, dependency-aware lifecycle manager, and builtin security modules
// per docs/ONBOARDING_AND_MODULES.md section 5 and ADR-025/ADR-026.
//
// Core invariant: a module that is turned off uses zero goroutines, zero
// timers, zero subscriptions, and zero cached state.
package modules
