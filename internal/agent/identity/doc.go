// SPDX-License-Identifier: AGPL-3.0-only

// Package identity manages the Ruru agent's long-lived ECDSA P-256 device
// identity key used for mutual TLS authentication.
//
// On Windows, private keys are NEVER stored in files: the agent tries the
// Windows CNG TPM 2.0 Key Storage Provider ("Microsoft Platform Crypto Provider")
// first and falls back to the Windows CNG Software Key Storage Provider
// ("Microsoft Software Key Storage Provider") on VMs without a vTPM. In both
// cases the key is marked strictly non-exportable (Export Policy = 0) and
// implements crypto.Signer directly for Go's crypto/tls stack.
//
// On Linux/macOS, the package uses an 0600 key file inside an 0700 directory
// (refusing group/world-readable files) when no hardware TPM provider is wired.
package identity
