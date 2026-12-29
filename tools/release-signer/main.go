// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: release-signer <keygen|sign> [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "keygen":
		runKeygen(os.Args[2:])
	case "sign":
		runSign(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "Unknown subcommand %q (expected keygen or sign)\n", os.Args[1])
		os.Exit(2)
	}
}

func readPassphrase() ([]byte, error) {
	if env := os.Getenv("RURU_SIGNER_PASSPHRASE"); env != "" {
		return []byte(env), nil
	}
	fmt.Fprint(os.Stderr, "Enter passphrase (min 12 chars): ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return nil, err
	}
	return []byte(strings.TrimRight(line, "\r\n")), nil
}

func runKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	keyID := fs.String("key-id", "", "Key identifier (e.g. ruru-prelaunch-2026-current)")
	outPath := fs.String("out", "", "Output encrypted private key file path (keep on offline USB, never commit)")
	pubOut := fs.String("pub-out", "", "Optional public pinned_keys.json path to add/update this public key")
	isNext := fs.Bool("is-next", false, "Mark this key as the pinned next/rotation key in --pub-out")
	_ = fs.Parse(args)

	if *keyID == "" || *outPath == "" {
		fmt.Fprintln(os.Stderr, "keygen requires --key-id and --out")
		os.Exit(2)
	}
	pass, err := readPassphrase()
	if err != nil {
		fmt.Fprintf(os.Stderr, "read passphrase: %v\n", err)
		os.Exit(1)
	}
	defer func() {
		for i := range pass {
			pass[i] = 0
		}
	}()

	kf, _, err := GenerateEncryptedKey(*keyID, pass)
	if err != nil {
		fmt.Fprintf(os.Stderr, "keygen failed: %v\n", err)
		os.Exit(1)
	}
	raw, err := json.MarshalIndent(kf, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "encode key file: %v\n", err)
		os.Exit(1)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(*outPath, raw, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write key file: %v\n", err)
		os.Exit(1)
	}
	if strings.TrimSpace(*pubOut) != "" {
		if err := upsertPinnedPublicKey(strings.TrimSpace(*pubOut), kf.KeyID, kf.PublicKeyHex, *isNext); err != nil {
			fmt.Fprintf(os.Stderr, "update pinned_keys.json: %v\n", err)
			os.Exit(1)
		}
	}
	fmt.Printf("Key generated.\n  key_id:         %s\n  public_key_hex: %s\n  file:           %s\n", kf.KeyID, kf.PublicKeyHex, *outPath)
}

func upsertPinnedPublicKey(path, keyID, pubHex string, isNext bool) error {
	type entry struct {
		KeyID        string `json:"key_id"`
		PublicKeyHex string `json:"public_key_hex"`
		IsNext       bool   `json:"is_next"`
	}
	type doc struct {
		Keys []entry `json:"keys"`
	}
	var d doc
	// #nosec G304 -- user-specified pinned_keys.json path in standalone CLI.
	if existing, err := os.ReadFile(path); err == nil && len(existing) > 0 {
		if err := json.Unmarshal(existing, &d); err != nil {
			return err
		}
	}
	updated := false
	for i := range d.Keys {
		if d.Keys[i].KeyID == keyID {
			d.Keys[i].PublicKeyHex = pubHex
			d.Keys[i].IsNext = isNext
			updated = true
			break
		}
	}
	if !updated {
		d.Keys = append(d.Keys, entry{KeyID: keyID, PublicKeyHex: pubHex, IsNext: isNext})
	}
	out, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	// #nosec G306 -- this is the public key list that is committed to the repository, not a secret.
	return os.WriteFile(path, out, 0o644)
}

func runSign(args []string) {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyPath := fs.String("key", "", "Path to encrypted Ed25519 key file")
	releaseDir := fs.String("release-dir", "", "Directory containing <os>-<arch>/ release binaries")
	counter := fs.Uint64("counter", 0, "Strictly increasing release_counter (>= 1)")
	version := fs.String("version", "", "Release version string (semver)")
	retireKeyID := fs.String("retire-key-id", "", "Optional old key_id to permanently retire")
	outPath := fs.String("out", "", "Output signed release bundle zip path")
	_ = fs.Parse(args)

	if *keyPath == "" || *releaseDir == "" || *counter == 0 || *version == "" || *outPath == "" {
		fmt.Fprintln(os.Stderr, "sign requires --key, --release-dir, --counter, --version, and --out")
		os.Exit(2)
	}
	// #nosec G304 -- user-specified offline key file path in standalone CLI.
	keyRaw, err := os.ReadFile(*keyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read key file: %v\n", err)
		os.Exit(1)
	}
	var kf EncryptedKeyFile
	if err := json.Unmarshal(keyRaw, &kf); err != nil {
		fmt.Fprintf(os.Stderr, "parse key file: %v\n", err)
		os.Exit(1)
	}
	pass, err := readPassphrase()
	if err != nil {
		fmt.Fprintf(os.Stderr, "read passphrase: %v\n", err)
		os.Exit(1)
	}
	defer func() {
		for i := range pass {
			pass[i] = 0
		}
	}()

	signer, err := UnlockFileSigner(&kf, pass)
	if err != nil {
		fmt.Fprintf(os.Stderr, "unlock key: %v\n", err)
		os.Exit(1)
	}
	defer signer.Close()

	zipBytes, _, _, err := BuildSignedBundle(signer, *releaseDir, *counter, *version, *retireKeyID, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(os.Stderr, "build signed bundle: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*outPath, zipBytes, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write bundle zip: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Signed release bundle written to %s (%d bytes)\n", *outPath, len(zipBytes))
}
