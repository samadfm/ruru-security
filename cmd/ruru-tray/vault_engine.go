//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6238 TOTP requires HMAC-SHA1 for authenticator compatibility.
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/passwordvault"
)

const (
	vaultFilterAll        = "all"
	vaultFilterFavourites = "favourites"
	vaultFilterFolder     = "folder"
	vaultFilterTrash      = "trash"

	trayClipboardClearDelay = 30 * time.Second
	defaultAutoLockMinutes  = 15
	maxTrayImportBytes      = 5 * 1024 * 1024
)

// trayVaultItemPayload is the plaintext item stored encrypted inside
// trayEncryptedVaultItem using XChaCha20-Poly1305.
type trayVaultItemPayload struct {
	Name       string `json:"name"`
	Folder     string `json:"folder,omitempty"`
	Favourite  bool   `json:"favourite,omitempty"`
	Username   string `json:"username,omitempty"`
	Password   string `json:"password,omitempty"` // #nosec G117 -- password vault item payload field.
	URL        string `json:"url,omitempty"`
	TOTPSecret string `json:"totp_secret,omitempty"`
	Notes      string `json:"notes,omitempty"`
	// Card fields
	CardholderName string `json:"cardholder_name,omitempty"`
	CardNumber     string `json:"card_number,omitempty"`
	CardExpiry     string `json:"card_expiry,omitempty"`
	CardCVV        string `json:"card_cvv,omitempty"`
	// Identity fields
	FullName string `json:"full_name,omitempty"`
	Email    string `json:"email,omitempty"`
	Phone    string `json:"phone,omitempty"`
	Address  string `json:"address,omitempty"`
}

// trayEncryptedVaultItem is persisted on disk for offline read and sync.
// Only ciphertext, nonce, and wrapped item key are written to disk.
type trayEncryptedVaultItem struct {
	ID            string `json:"id"`
	Type          string `json:"type"` // password, note, card, identity
	CiphertextB64 string `json:"ciphertext_b64"`
	NonceB64      string `json:"nonce_b64"`
	WrappedKeyB64 string `json:"wrapped_key_b64"`
	DeletedAt     string `json:"deleted_at,omitempty"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
}

// trayDecryptedVaultItem lives ONLY in memory while the vault is unlocked.
type trayDecryptedVaultItem struct {
	ID        string
	Type      string
	Payload   trayVaultItemPayload
	DeletedAt string
	CreatedAt string
	UpdatedAt string
}

// trayGeneratorConfig holds options for the tray password/passphrase generator.
type trayGeneratorConfig struct {
	Length     int
	Upper      bool
	Lower      bool
	Digits     bool
	Symbols    bool
	Passphrase bool
	WordCount  int
	Separator  string
}

func defaultTrayGeneratorConfig() trayGeneratorConfig {
	return trayGeneratorConfig{
		Length:    20,
		Upper:     true,
		Lower:     true,
		Digits:    true,
		Symbols:   true,
		WordCount: 5,
		Separator: "-",
	}
}

var trayPassphraseWords = []string{
	"acorn", "alder", "amber", "anchor", "apple", "apron", "arch", "arrow",
	"aspen", "atlas", "autumn", "badge", "baker", "basil", "beacon", "berry",
	"birch", "blossom", "boulder", "branch", "breeze", "bridge", "brook", "cabin",
	"cactus", "cairn", "candle", "canyon", "cedar", "chalk", "cherry", "cider",
	"cliff", "cloud", "clover", "cobble", "comet", "compass", "copper", "coral",
	"cottage", "crane", "creek", "crest", "crystal", "daisy", "delta", "dolphin",
	"drift", "dune", "eagle", "ember", "falcon", "feather", "fennel", "fern",
	"field", "finch", "flint", "forest", "fossil", "frost", "garden", "garnet",
	"geyser", "glacier", "glade", "granite", "harbor", "harvest", "hazel", "heron",
	"hollow", "honey", "horizon", "island", "jasper", "juniper", "kauri", "kestrel",
	"lagoon", "lantern", "laurel", "lemon", "lichen", "linden", "lotus", "maple",
	"marble", "marsh", "meadow", "mint", "mist", "moss", "nectar", "nutmeg",
	"oak", "oasis", "olive", "opal", "orchard", "osprey", "otter", "pebble",
	"pepper", "petrel", "pine", "planet", "plover", "poplar", "quartz", "rain",
}

func cryptoRandIndex(max int) (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0, err
	}
	return int(n.Int64()), nil
}

func generateTrayPassword(cfg trayGeneratorConfig) (string, error) {
	if cfg.Passphrase {
		wc := cfg.WordCount
		if wc < 3 || wc > 10 {
			wc = 5
		}
		sep := cfg.Separator
		if sep == "" {
			sep = "-"
		}
		words := make([]string, 0, wc)
		for i := 0; i < wc; i++ {
			idx, err := cryptoRandIndex(len(trayPassphraseWords))
			if err != nil {
				return "", err
			}
			words = append(words, trayPassphraseWords[idx])
		}
		return strings.Join(words, sep), nil
	}

	length := cfg.Length
	if length < 8 || length > 128 {
		return "", errors.New("password length must be between 8 and 128")
	}
	var alphabet strings.Builder
	if cfg.Lower {
		alphabet.WriteString("abcdefghijklmnopqrstuvwxyz")
	}
	if cfg.Upper {
		alphabet.WriteString("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	}
	if cfg.Digits {
		alphabet.WriteString("0123456789")
	}
	if cfg.Symbols {
		alphabet.WriteString("!@#$%^&*()-_=+[]{}|;:,.<>?/")
	}
	chars := alphabet.String()
	if len(chars) == 0 {
		return "", errors.New("enable at least one character set")
	}
	var out strings.Builder
	out.Grow(length)
	for i := 0; i < length; i++ {
		idx, err := cryptoRandIndex(len(chars))
		if err != nil {
			return "", err
		}
		out.WriteByte(chars[idx])
	}
	return out.String(), nil
}

func trayPasswordStrength(pw string) (int, string) {
	score := 0
	if len(pw) >= 8 {
		score++
	}
	if len(pw) >= 12 {
		score++
	}
	hasLower, hasUpper, hasDigit, hasSymbol := false, false, false, false
	for _, r := range pw {
		switch {
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= '0' && r <= '9':
			hasDigit = true
		default:
			hasSymbol = true
		}
	}
	if hasLower {
		score++
	}
	if hasUpper {
		score++
	}
	if hasDigit {
		score++
	}
	if hasSymbol {
		score++
	}
	if score > 4 {
		score = 4
	}
	labels := []string{"Very weak", "Weak", "Fair", "Strong", "Very strong"}
	return score, labels[score]
}

// computeTrayTOTP returns a 6-digit RFC 6238 code and remaining seconds.
func computeTrayTOTP(secret string, now time.Time) (string, int, error) {
	cleaned := strings.ToUpper(strings.TrimSpace(strings.TrimRight(secret, "=")))
	if cleaned == "" {
		return "", 0, errors.New("empty TOTP secret")
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(cleaned)
	if err != nil {
		return "", 0, errors.New("invalid base32 TOTP secret")
	}
	unixSec := now.Unix()
	if unixSec < 0 {
		unixSec = 0
	}
	// #nosec G115 -- unixSec is clamped to >= 0 above.
	counter := uint64(unixSec) / 30
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	codeNum := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	rem := 30 - int(unixSec%30)
	return fmt.Sprintf("%06d", codeNum%1_000_000), rem, nil
}

// encryptTrayVaultItem encrypts a trayVaultItemPayload with a random per-item key
// wrapped by the vault's VEK using XChaCha20-Poly1305.
func encryptTrayVaultItem(vek []byte, itemID, itemType string, payload trayVaultItemPayload, createdAt, updatedAt, deletedAt string) (trayEncryptedVaultItem, error) {
	itemKey, err := passwordvault.GenerateRandomBytes(passwordvault.XChaChaKeySize)
	if err != nil {
		return trayEncryptedVaultItem{}, err
	}
	defer zeroBytes(itemKey)

	nonce, err := passwordvault.GenerateRandomBytes(passwordvault.XChaChaNonceSize)
	if err != nil {
		return trayEncryptedVaultItem{}, err
	}
	// #nosec G117 -- payload is the password vault item that is encrypted on the next line; the field name is intentional.
	raw, err := json.Marshal(payload)
	if err != nil {
		return trayEncryptedVaultItem{}, err
	}
	defer zeroBytes(raw)

	ct, err := passwordvault.Encrypt(itemKey, nonce, raw)
	if err != nil {
		return trayEncryptedVaultItem{}, err
	}
	wrapped, err := passwordvault.WrapKey(vek, itemKey)
	if err != nil {
		return trayEncryptedVaultItem{}, err
	}

	return trayEncryptedVaultItem{
		ID:            itemID,
		Type:          itemType,
		CiphertextB64: base64.StdEncoding.EncodeToString(ct),
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		WrappedKeyB64: base64.StdEncoding.EncodeToString(wrapped),
		DeletedAt:     deletedAt,
		CreatedAt:     createdAt,
		UpdatedAt:     updatedAt,
	}, nil
}

// decryptTrayVaultItem decrypts a trayEncryptedVaultItem in memory using VEK.
func decryptTrayVaultItem(vek []byte, enc trayEncryptedVaultItem) (trayDecryptedVaultItem, error) {
	ct, err := base64.StdEncoding.DecodeString(enc.CiphertextB64)
	if err != nil {
		return trayDecryptedVaultItem{}, err
	}
	nonce, err := base64.StdEncoding.DecodeString(enc.NonceB64)
	if err != nil {
		return trayDecryptedVaultItem{}, err
	}
	wrapped, err := base64.StdEncoding.DecodeString(enc.WrappedKeyB64)
	if err != nil {
		return trayDecryptedVaultItem{}, err
	}
	itemKey, err := passwordvault.UnwrapKey(vek, wrapped)
	if err != nil {
		return trayDecryptedVaultItem{}, err
	}
	defer zeroBytes(itemKey)

	pt, err := passwordvault.Decrypt(itemKey, nonce, ct)
	if err != nil {
		return trayDecryptedVaultItem{}, err
	}
	defer zeroBytes(pt)

	var payload trayVaultItemPayload
	if err := json.Unmarshal(pt, &payload); err != nil {
		return trayDecryptedVaultItem{}, err
	}
	return trayDecryptedVaultItem{
		ID:        enc.ID,
		Type:      enc.Type,
		Payload:   payload,
		DeletedAt: enc.DeletedAt,
		CreatedAt: enc.CreatedAt,
		UpdatedAt: enc.UpdatedAt,
	}, nil
}

// vaultItemsFileName returns the encrypted offline item cache file name for a vault.
func vaultItemsFileName(vaultID string) (string, error) {
	clean := strings.TrimSpace(vaultID)
	if clean == "" || strings.ContainsAny(clean, `/\..`) {
		return "", errors.New("invalid vault ID")
	}
	return "vault_items_" + clean + ".enc.json", nil
}

func loadEncryptedVaultItems(dir, vaultID string) ([]trayEncryptedVaultItem, error) {
	fname, err := vaultItemsFileName(vaultID)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(filepath.Clean(dir))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(fname)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []trayEncryptedVaultItem
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func saveEncryptedVaultItems(dir, vaultID string, items []trayEncryptedVaultItem) error {
	fname, err := vaultItemsFileName(vaultID)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(filepath.Clean(dir))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	tmp := fname + ".tmp"
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return root.Rename(tmp, fname)
}

// filterTrayVaultItems applies section (all/favourites/folder/trash), folder name, and search query.
func filterTrayVaultItems(items []trayDecryptedVaultItem, section, folder, query string) []trayDecryptedVaultItem {
	q := strings.ToLower(strings.TrimSpace(query))
	var out []trayDecryptedVaultItem
	for _, it := range items {
		isTrashed := it.DeletedAt != ""
		switch section {
		case vaultFilterTrash:
			if !isTrashed {
				continue
			}
		case vaultFilterFavourites:
			if isTrashed || !it.Payload.Favourite {
				continue
			}
		case vaultFilterFolder:
			if isTrashed || !strings.EqualFold(strings.TrimSpace(it.Payload.Folder), strings.TrimSpace(folder)) {
				continue
			}
		default:
			if isTrashed {
				continue
			}
		}
		if q != "" {
			hay := strings.ToLower(it.Payload.Name + " " + it.Payload.Username + " " + it.Payload.URL + " " + it.Payload.Folder + " " + it.Payload.Notes)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, it)
	}
	return out
}

func collectTrayVaultFolders(items []trayDecryptedVaultItem) []string {
	seen := make(map[string]bool)
	var out []string
	for _, it := range items {
		if it.DeletedAt != "" {
			continue
		}
		f := strings.TrimSpace(it.Payload.Folder)
		if f != "" && !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out
}

// trayImportCandidate represents one parsed item ready for preview and duplicate detection.
type trayImportCandidate struct {
	Type        string
	Payload     trayVaultItemPayload
	IsDuplicate bool
	Reason      string
}

type trayImportPreview struct {
	Format         string
	Candidates     []trayImportCandidate
	NewCount       int
	DuplicateCount int
}

type trayEncryptedExportKDF struct {
	Algorithm   string `json:"algorithm"`
	Memory      uint64 `json:"memory"`
	Iterations  uint32 `json:"iterations"`
	Parallelism uint8  `json:"parallelism"`
	SaltLen     uint32 `json:"salt_len"`
	KeyLen      uint32 `json:"key_len"`
	SaltB64     string `json:"salt_b64"`
}

type trayEncryptedExportFile struct {
	Format        string                 `json:"format"`
	Version       int                    `json:"version"`
	Encrypted     bool                   `json:"encrypted"`
	ExportedAt    string                 `json:"exported_at"`
	KDF           trayEncryptedExportKDF `json:"kdf"`
	NonceB64      string                 `json:"nonce_b64"`
	CiphertextB64 string                 `json:"ciphertext_b64"`
}

type trayPlainExportItem struct {
	Type    string               `json:"type"`
	Payload trayVaultItemPayload `json:"payload"`
}

type trayPlainExportFile struct {
	Format     string                `json:"format"`
	Version    int                   `json:"version"`
	Encrypted  bool                  `json:"encrypted"`
	ExportedAt string                `json:"exported_at"`
	Items      []trayPlainExportItem `json:"items"`
}

func exportTrayEncryptedJSON(items []trayDecryptedVaultItem, exportPassword string, now time.Time) ([]byte, error) {
	if len(exportPassword) < minVaultMasterPasswordLen {
		return nil, fmt.Errorf("export password must be at least %d characters", minVaultMasterPasswordLen)
	}
	plain := buildTrayPlainExport(items, now)
	rawPlain, err := json.Marshal(plain)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(rawPlain)

	params := passwordvault.DefaultArgon2Params()
	salt, err := passwordvault.GenerateMasterKeySalt()
	if err != nil {
		return nil, err
	}
	exportKey, err := passwordvault.DeriveMasterKeyV2(exportPassword, salt, params)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(exportKey)

	nonce, err := passwordvault.GenerateRandomBytes(passwordvault.XChaChaNonceSize)
	if err != nil {
		return nil, err
	}
	ct, err := passwordvault.EncryptAAD(exportKey, nonce, rawPlain, []byte(passwordvault.ExportAADLabel))
	if err != nil {
		return nil, err
	}
	doc := trayEncryptedExportFile{
		Format:     "ruru-vault-export",
		Version:    1,
		Encrypted:  true,
		ExportedAt: now.UTC().Format(time.RFC3339),
		KDF: trayEncryptedExportKDF{
			Algorithm:   "argon2id",
			Memory:      uint64(params.Memory) * 1024,
			Iterations:  params.Time,
			Parallelism: params.Threads,
			SaltLen:     passwordvault.MasterKeySaltSize,
			KeyLen:      params.KeyLen,
			SaltB64:     base64.StdEncoding.EncodeToString(salt),
		},
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		CiphertextB64: base64.StdEncoding.EncodeToString(ct),
	}
	return json.MarshalIndent(doc, "", "  ")
}

func buildTrayPlainExport(items []trayDecryptedVaultItem, now time.Time) trayPlainExportFile {
	out := trayPlainExportFile{
		Format:     "ruru-vault-export",
		Version:    1,
		Encrypted:  false,
		ExportedAt: now.UTC().Format(time.RFC3339),
	}
	for _, it := range items {
		if it.DeletedAt != "" {
			continue
		}
		out.Items = append(out.Items, trayPlainExportItem{
			Type:    it.Type,
			Payload: it.Payload,
		})
	}
	return out
}

func hostFromURLString(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.Index(s, "@"); idx >= 0 {
		s = s[idx+1:]
	}
	if idx := strings.Index(s, ":"); idx >= 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

func detectTrayDuplicate(itemType string, payload trayVaultItemPayload, existing []trayDecryptedVaultItem) string {
	nameNorm := strings.ToLower(strings.TrimSpace(payload.Name))
	userNorm := strings.ToLower(strings.TrimSpace(payload.Username))
	hostNorm := hostFromURLString(payload.URL)
	for _, ex := range existing {
		if ex.DeletedAt != "" || ex.Type != itemType {
			continue
		}
		exName := strings.ToLower(strings.TrimSpace(ex.Payload.Name))
		if itemType == "password" {
			exUser := strings.ToLower(strings.TrimSpace(ex.Payload.Username))
			exHost := hostFromURLString(ex.Payload.URL)
			if hostNorm != "" && exHost != "" && hostNorm == exHost && userNorm == exUser {
				return "Matches existing login for this website and username"
			}
			if nameNorm != "" && exName == nameNorm && userNorm == exUser {
				return "Matches existing login name and username"
			}
		} else if nameNorm != "" && exName == nameNorm {
			return "Matches existing item with the same name"
		}
	}
	return ""
}

// parseTrayVaultImport parses Chrome CSV, Edge CSV, Firefox CSV, or Ruru JSON (plain or encrypted)
// and computes duplicate detection against existing items.
func parseTrayVaultImport(raw []byte, passphrase string, existing []trayDecryptedVaultItem) (trayImportPreview, error) {
	if len(raw) > maxTrayImportBytes {
		return trayImportPreview{}, errors.New("import file exceeds 5 MiB limit")
	}
	text := strings.TrimSpace(strings.TrimPrefix(string(raw), "\uFEFF"))
	if text == "" {
		return trayImportPreview{}, errors.New("import file is empty")
	}

	var format string
	var parsed []trayPlainExportItem

	if strings.HasPrefix(text, "{") {
		var probe map[string]any
		if err := json.Unmarshal([]byte(text), &probe); err != nil {
			return trayImportPreview{}, errors.New("file is not valid JSON")
		}
		if probe["format"] == "ruru-vault-export" && probe["encrypted"] == true {
			format = "ruru-encrypted-json"
			var encDoc trayEncryptedExportFile
			if err := json.Unmarshal([]byte(text), &encDoc); err != nil {
				return trayImportPreview{}, errors.New("invalid encrypted Ruru JSON export")
			}
			if encDoc.KDF.Algorithm != "argon2id" {
				return trayImportPreview{}, errors.New("unsupported encrypted export KDF; expected argon2id")
			}
			salt, err := base64.StdEncoding.DecodeString(encDoc.KDF.SaltB64)
			if err != nil {
				return trayImportPreview{}, errors.New("invalid salt in encrypted export")
			}
			nonce, err := base64.StdEncoding.DecodeString(encDoc.NonceB64)
			if err != nil {
				return trayImportPreview{}, errors.New("invalid nonce in encrypted export")
			}
			ct, err := base64.StdEncoding.DecodeString(encDoc.CiphertextB64)
			if err != nil {
				return trayImportPreview{}, errors.New("invalid ciphertext in encrypted export")
			}
			memKiB := encDoc.KDF.Memory
			if memKiB >= 1024*1024 {
				memKiB /= 1024
			}
			// #nosec G115 -- memKiB is validated by ValidateMinimum and bounded by realistic Argon2id memory.
			a2Params := passwordvault.Argon2Params{
				Time:    encDoc.KDF.Iterations,
				Memory:  uint32(memKiB),
				Threads: encDoc.KDF.Parallelism,
				KeyLen:  encDoc.KDF.KeyLen,
			}
			key, err := passwordvault.DeriveMasterKeyV2(passphrase, salt, a2Params)
			if err != nil {
				return trayImportPreview{}, err
			}
			defer zeroBytes(key)
			pt, err := passwordvault.DecryptAAD(key, nonce, ct, []byte(passwordvault.ExportAADLabel))
			if err != nil {
				return trayImportPreview{}, errors.New("could not decrypt export file; check the export password")
			}
			defer zeroBytes(pt)
			var plain trayPlainExportFile
			if err := json.Unmarshal(pt, &plain); err != nil {
				return trayImportPreview{}, errors.New("decrypted export is invalid")
			}
			parsed = plain.Items
		} else {
			format = "ruru-json"
			var plain trayPlainExportFile
			if err := json.Unmarshal([]byte(text), &plain); err == nil && len(plain.Items) > 0 && plain.Items[0].Payload.Name != "" {
				parsed = plain.Items
			} else {
				// Generic Ruru JSON export (items with name/username/password/url/notes).
				rawItems, _ := probe["items"].([]any)
				for _, entry := range rawItems {
					m, ok := entry.(map[string]any)
					if !ok {
						continue
					}
					itemType := "password"
					if t, ok := m["type"].(string); ok && (t == "note" || t == "card" || t == "identity" || t == "password") {
						itemType = t
					}
					name, _ := m["name"].(string)
					notes, _ := m["notes"].(string)
					folder, _ := m["folder"].(string)
					username, _ := m["username"].(string)
					password, _ := m["password"].(string)
					itemURL, _ := m["url"].(string)
					if login, ok := m["login"].(map[string]any); ok {
						if u, ok := login["username"].(string); ok {
							username = u
						}
						if p, ok := login["password"].(string); ok {
							password = p
						}
						if uris, ok := login["uris"].([]any); ok && len(uris) > 0 {
							if u0, ok := uris[0].(map[string]any); ok {
								if s, ok := u0["uri"].(string); ok {
									itemURL = s
								}
							}
						}
					}
					if strings.TrimSpace(name) == "" {
						name = hostFromURLString(itemURL)
					}
					if strings.TrimSpace(name) == "" {
						name = "Imported item"
					}
					parsed = append(parsed, trayPlainExportItem{
						Type: itemType,
						Payload: trayVaultItemPayload{
							Name:     strings.TrimSpace(name),
							Folder:   strings.TrimSpace(folder),
							Username: strings.TrimSpace(username),
							Password: password,
							URL:      strings.TrimSpace(itemURL),
							Notes:    strings.TrimSpace(notes),
						},
					})
				}
			}
		}
	} else {
		r := csv.NewReader(strings.NewReader(text))
		r.FieldsPerRecord = -1
		header, err := r.Read()
		if err != nil {
			return trayImportPreview{}, errors.New("could not read CSV header")
		}
		cols := make(map[string]int, len(header))
		for i, h := range header {
			cols[strings.ToLower(strings.TrimSpace(h))] = i
		}
		_, hasURL := cols["url"]
		_, hasUser := cols["username"]
		_, hasPass := cols["password"]
		if !hasURL && !hasUser && !hasPass {
			return trayImportPreview{}, errors.New("unrecognised CSV columns; export from Chrome, Edge or Firefox")
		}
		if _, isFF := cols["httprealm"]; isFF {
			format = "firefox-csv"
		} else {
			format = "chrome-csv"
		}
		rowIdx := 0
		for {
			rec, rerr := r.Read()
			if errors.Is(rerr, io.EOF) {
				break
			}
			if rerr != nil {
				continue
			}
			rowIdx++
			getCol := func(key string) string {
				if idx, ok := cols[key]; ok && idx < len(rec) {
					return strings.TrimSpace(rec[idx])
				}
				return ""
			}
			itemURL := getCol("url")
			username := getCol("username")
			password := getCol("password")
			name := getCol("name")
			note := getCol("note")
			if note == "" {
				note = getCol("notes")
			}
			if name == "" {
				name = hostFromURLString(itemURL)
			}
			if name == "" {
				name = fmt.Sprintf("Imported login %d", rowIdx)
			}
			parsed = append(parsed, trayPlainExportItem{
				Type: "password",
				Payload: trayVaultItemPayload{
					Name:     name,
					Username: username,
					Password: password,
					URL:      itemURL,
					Notes:    note,
				},
			})
		}
	}

	if len(parsed) == 0 {
		return trayImportPreview{}, errors.New("no vault items found in file")
	}

	out := trayImportPreview{Format: format}
	for _, p := range parsed {
		reason := detectTrayDuplicate(p.Type, p.Payload, existing)
		isDup := reason != ""
		if isDup {
			out.DuplicateCount++
		} else {
			out.NewCount++
		}
		out.Candidates = append(out.Candidates, trayImportCandidate{
			Type:        p.Type,
			Payload:     p.Payload,
			IsDuplicate: isDup,
			Reason:      reason,
		})
	}
	return out, nil
}
