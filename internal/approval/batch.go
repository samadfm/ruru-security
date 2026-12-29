// SPDX-License-Identifier: AGPL-3.0-only

package approval

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"time"
)

// Batch approvals (ADR-033 item 9, task T-081): admins approve many devices
// with 1 security key touch. The Server builds a Merkle tree (RFC 6962 style,
// with distinct leaf and node prefixes) over 1 leaf per device. Each leaf
// binds the device id to the exact command payload for that device. Admins
// sign the root, the batch size, the batch id and the expiry. Each device
// receives only its own payload, its index and a short proof, recomputes the
// root and checks the admins' approvals. A payload, device, index or proof
// that was not in the approved batch can not produce the approved root.

const (
	batchDomain    = "ruru-approval-batch-v1"
	leafPrefix     = 0x00
	nodePrefix     = 0x01
	MaxBatchSize   = 10000
	MaxProofDepth  = 14 // ceil(log2(MaxBatchSize))
	MaxBatchTTL    = 1 * time.Hour
	maxDeviceIDLen = 256
)

// ErrBatch means the device's command is not covered by the approved batch.
var ErrBatch = errors.New("approval: command not covered by an approved batch")

// BatchLeaf is 1 device's entry.
type BatchLeaf struct {
	DeviceID string
	Payload  []byte // the exact signed command payload for this device
}

func leafHash(deviceID string, payload []byte) []byte {
	h := sha256.New()
	h.Write([]byte{leafPrefix})
	var n [4]byte
	l := len(deviceID)
	if l > maxDeviceIDLen {
		l = maxDeviceIDLen + 1 // never valid; BuildBatch and VerifyBatch refuse longer ids
	}
	binary.BigEndian.PutUint32(n[:], uint32(l)) // #nosec G115 -- l is between 0 and 257
	h.Write(n[:])
	h.Write([]byte(deviceID))
	h.Write(payload)
	return h.Sum(nil)
}

func nodeHash(l, r []byte) []byte {
	h := sha256.New()
	h.Write([]byte{nodePrefix})
	h.Write(l)
	h.Write(r)
	return h.Sum(nil)
}

// split returns the largest power of 2 smaller than n (n >= 2).
func split(n int) int {
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}

func treeRoot(leaves [][]byte) []byte {
	if len(leaves) == 1 {
		return leaves[0]
	}
	k := split(len(leaves))
	return nodeHash(treeRoot(leaves[:k]), treeRoot(leaves[k:]))
}

func treeProof(i int, leaves [][]byte) [][]byte {
	if len(leaves) == 1 {
		return nil
	}
	k := split(len(leaves))
	if i < k {
		return append(treeProof(i, leaves[:k]), treeRoot(leaves[k:]))
	}
	return append(treeProof(i-k, leaves[k:]), treeRoot(leaves[:k]))
}

// rootFromProof recomputes the root from leaf hash, index and size.
func rootFromProof(leaf []byte, index, size int, proof [][]byte) ([]byte, bool) {
	if size < 1 || index < 0 || index >= size {
		return nil, false
	}
	if size == 1 {
		return leaf, len(proof) == 0
	}
	if len(proof) == 0 {
		return nil, false
	}
	k := split(size)
	last := proof[len(proof)-1]
	rest := proof[:len(proof)-1]
	if index < k {
		sub, ok := rootFromProof(leaf, index, k, rest)
		if !ok {
			return nil, false
		}
		return nodeHash(sub, last), true
	}
	sub, ok := rootFromProof(leaf, index-k, size-k, rest)
	if !ok {
		return nil, false
	}
	return nodeHash(last, sub), true
}

// Batch is what the Server builds and the admins approve.
type Batch struct {
	ID        string
	Root      []byte
	Size      int
	ExpiresAt time.Time
	Proofs    [][][]byte // index aligned with the sorted leaves
	DeviceIDs []string   // sorted, index aligned with Proofs
}

// BuildBatch sorts leaves by device id (1 leaf per device) and builds the tree.
func BuildBatch(id string, leaves []BatchLeaf, expires time.Time) (*Batch, error) {
	if id == "" || len(id) > 64 || len(leaves) == 0 || len(leaves) > MaxBatchSize {
		return nil, ErrBadInput
	}
	sorted := append([]BatchLeaf(nil), leaves...)
	sort.Slice(sorted, func(a, b int) bool { return sorted[a].DeviceID < sorted[b].DeviceID })
	hashes := make([][]byte, len(sorted))
	ids := make([]string, len(sorted))
	for i, l := range sorted {
		if l.DeviceID == "" || len(l.DeviceID) > maxDeviceIDLen || (i > 0 && l.DeviceID == sorted[i-1].DeviceID) {
			return nil, ErrBadInput // empty or duplicate device
		}
		hashes[i] = leafHash(l.DeviceID, l.Payload)
		ids[i] = l.DeviceID
	}
	b := &Batch{ID: id, Root: treeRoot(hashes), Size: len(hashes), ExpiresAt: expires.UTC().Truncate(time.Second), DeviceIDs: ids}
	b.Proofs = make([][][]byte, len(hashes))
	for i := range hashes {
		b.Proofs[i] = treeProof(i, hashes)
	}
	return b, nil
}

// BatchChallenge is what each admin's security key signs.
func BatchChallenge(id string, root []byte, size int, expires time.Time) []byte {
	var buf bytes.Buffer
	buf.WriteString(id)
	buf.WriteByte(0x0A)
	buf.Write(root)
	var n [16]byte
	if size < 0 {
		size = 0
	}
	unix := expires.UTC().Unix()
	if unix < 0 {
		unix = 0
	}
	binary.BigEndian.PutUint64(n[:8], uint64(size)) // #nosec G115 -- size is not negative
	binary.BigEndian.PutUint64(n[8:], uint64(unix)) // #nosec G115 -- unix is not negative
	buf.Write(n[:])
	return domainHash(batchDomain, buf.Bytes())
}

// BatchApproval is what 1 device receives with its command.
type BatchApproval struct {
	BatchID    string      `json:"batch_id"`
	Root       []byte      `json:"root"`
	Size       int         `json:"size"`
	ExpiresAt  time.Time   `json:"expires_at"`
	Index      int         `json:"index"`
	Proof      [][]byte    `json:"proof"`
	Assertions []Assertion `json:"assertions"`
}

// VerifyBatch checks, on the agent, that payload for deviceID is covered by a
// batch that at least need distinct admins approved, and returns those admins.
func VerifyBatch(m *Manifest, ba BatchApproval, deviceID string, payload []byte, rp RelyingParty, need int, now time.Time) ([]string, error) {
	if m == nil || need < 1 || need > MaxAssertions || len(ba.Assertions) > MaxAssertions ||
		ba.BatchID == "" || len(ba.BatchID) > 64 || deviceID == "" || len(deviceID) > maxDeviceIDLen || len(ba.Root) != sha256.Size ||
		ba.Size < 1 || ba.Size > MaxBatchSize || len(ba.Proof) > MaxProofDepth {
		return nil, ErrBadInput
	}
	if !now.Before(ba.ExpiresAt) || ba.ExpiresAt.Sub(now) > MaxBatchTTL {
		return nil, fmt.Errorf("%w: expired or validity too long", ErrBatch)
	}
	for _, p := range ba.Proof {
		if len(p) != sha256.Size {
			return nil, ErrBadInput
		}
	}
	root, ok := rootFromProof(leafHash(deviceID, payload), ba.Index, ba.Size, ba.Proof)
	if !ok || !bytes.Equal(root, ba.Root) {
		return nil, ErrBatch
	}
	challenge := BatchChallenge(ba.BatchID, ba.Root, ba.Size, ba.ExpiresAt)
	admins := map[string]struct{}{}
	for _, a := range ba.Assertions {
		key, ok := findKey(m, a.CredentialID)
		if !ok {
			continue
		}
		if _, err := Verify(a, key, challenge, rp); err == nil {
			admins[key.AdminID] = struct{}{}
		}
	}
	if len(admins) < need {
		return nil, fmt.Errorf("%w: have %d, need %d", ErrQuorum, len(admins), need)
	}
	out := make([]string, 0, len(admins))
	for id := range admins {
		out = append(out, id)
	}
	sort.Strings(out)
	return out, nil
}
