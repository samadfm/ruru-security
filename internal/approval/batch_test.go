// SPDX-License-Identifier: AGPL-3.0-only

package approval

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

var bnow = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

func batchSetup(t *testing.T, n int) (*Manifest, *Batch, []BatchLeaf, *authenticator, *authenticator) {
	t.Helper()
	alice, bob := newES256(t, "alice", "a1"), newEd(t, "bob", "b1")
	m := &Manifest{TenantID: tenant, Version: 1, Keys: []Key{alice.key, bob.key}}
	leaves := make([]BatchLeaf, n)
	for i := range leaves {
		leaves[i] = BatchLeaf{DeviceID: fmt.Sprintf("dev-%05d", i), Payload: []byte(fmt.Sprintf(`{"cmd":"isolate","seq":%d}`, i+1))}
	}
	b, err := BuildBatch("batch-1", leaves, bnow.Add(30*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	return m, b, leaves, alice, bob
}

func approvalFor(t *testing.T, b *Batch, i int, signers ...*authenticator) BatchApproval {
	ch := BatchChallenge(b.ID, b.Root, b.Size, b.ExpiresAt)
	var as []Assertion
	for _, s := range signers {
		as = append(as, s.assert(t, ch, defaults()))
	}
	return BatchApproval{BatchID: b.ID, Root: b.Root, Size: b.Size, ExpiresAt: b.ExpiresAt, Index: i, Proof: b.Proofs[i], Assertions: as}
}

func payloadOf(leaves []BatchLeaf, id string) []byte {
	for _, l := range leaves {
		if l.DeviceID == id {
			return l.Payload
		}
	}
	return nil
}

func TestBatchEveryDeviceVerifies(t *testing.T) {
	for _, n := range []int{1, 2, 3, 7, 50, 257} {
		m, b, leaves, alice, bob := batchSetup(t, n)
		ch := BatchChallenge(b.ID, b.Root, b.Size, b.ExpiresAt)
		as := []Assertion{alice.assert(t, ch, defaults()), bob.assert(t, ch, defaults())} // 1 touch each, whole batch
		for i, id := range b.DeviceIDs {
			ba := BatchApproval{BatchID: b.ID, Root: b.Root, Size: b.Size, ExpiresAt: b.ExpiresAt, Index: i, Proof: b.Proofs[i], Assertions: as}
			admins, err := VerifyBatch(m, ba, id, payloadOf(leaves, id), rp, 2, bnow)
			if err != nil || len(admins) != 2 {
				t.Fatalf("n=%d device %s: %v %v", n, id, admins, err)
			}
		}
	}
}

func TestBatchAttacks(t *testing.T) {
	m, b, leaves, alice, bob := batchSetup(t, 50)
	good := approvalFor(t, b, 7, alice, bob)
	id7 := b.DeviceIDs[7]
	p7 := payloadOf(leaves, id7)

	check := func(name string, ba BatchApproval, dev string, payload []byte, at time.Time, want error) {
		t.Helper()
		if _, err := VerifyBatch(m, ba, dev, payload, rp, 2, at); !errors.Is(err, want) {
			t.Errorf("%s: got %v want %v", name, err, want)
		}
	}
	check("valid", good, id7, p7, bnow, nil)
	check("proof of device 7 used by device 8", good, b.DeviceIDs[8], payloadOf(leaves, b.DeviceIDs[8]), bnow, ErrBatch)
	check("device outside batch", good, "dev-99999", p7, bnow, ErrBatch)
	check("payload swapped by server", good, id7, []byte(`{"cmd":"run_script","seq":8}`), bnow, ErrBatch)

	wrongIdx := good
	wrongIdx.Index = 8
	check("wrong index", wrongIdx, id7, p7, bnow, ErrBatch)

	bigger := good
	bigger.Size = 51
	check("size changed (caught by signature over size)", bigger, id7, p7, bnow, ErrQuorum)

	tampered := good
	tampered.Proof = append([][]byte(nil), good.Proof...)
	tampered.Proof[0] = make([]byte, 32)
	check("tampered proof", tampered, id7, p7, bnow, ErrBatch)

	// Server builds its own root for a malicious batch and reuses the admins' assertions.
	evil, _ := BuildBatch("batch-1", []BatchLeaf{{DeviceID: id7, Payload: []byte(`{"cmd":"run_script"}`)}}, b.ExpiresAt)
	forged := good
	forged.Root, forged.Size, forged.Index, forged.Proof = evil.Root, evil.Size, 0, evil.Proofs[0]
	check("forged root with old assertions", forged, id7, []byte(`{"cmd":"run_script"}`), bnow, ErrQuorum)

	longer := good
	longer.ExpiresAt = b.ExpiresAt.Add(10 * time.Minute) // still within the 1 hour cap
	check("expiry extended after approval", longer, id7, p7, bnow, ErrQuorum)

	check("expired", good, id7, p7, b.ExpiresAt.Add(time.Second), ErrBatch)
	check("only 1 admin", approvalFor(t, b, 7, alice), id7, p7, bnow, ErrQuorum)
	check("same admin twice", approvalFor(t, b, 7, alice, alice), id7, p7, bnow, ErrQuorum)

	tooLong, _ := BuildBatch("batch-2", leaves, bnow.Add(3*time.Hour))
	check("validity longer than 1 hour", approvalFor(t, tooLong, 0, alice, bob), tooLong.DeviceIDs[0], payloadOf(leaves, tooLong.DeviceIDs[0]), bnow, ErrBatch)

	other, _ := BuildBatch("batch-3", leaves, b.ExpiresAt)
	cross := approvalFor(t, other, 7, alice, bob)
	cross.BatchID = "batch-1"
	check("assertions from another batch id", cross, id7, p7, bnow, ErrQuorum)
}

func TestBuildBatchRejects(t *testing.T) {
	exp := bnow.Add(time.Minute)
	if _, err := BuildBatch("b", []BatchLeaf{{DeviceID: "d", Payload: nil}, {DeviceID: "d", Payload: []byte("x")}}, exp); err == nil {
		t.Error("duplicate device accepted")
	}
	if _, err := BuildBatch("b", []BatchLeaf{{DeviceID: ""}}, exp); err == nil {
		t.Error("empty device accepted")
	}
	if _, err := BuildBatch("", []BatchLeaf{{DeviceID: "d"}}, exp); err == nil {
		t.Error("empty id accepted")
	}
	if _, err := BuildBatch("b", nil, exp); err == nil {
		t.Error("empty batch accepted")
	}
}

func TestLeafAndNodeDomainsDiffer(t *testing.T) {
	// A leaf whose content equals 2 child hashes must not equal the node hash.
	l, r := leafHash("a", nil), leafHash("b", nil)
	if string(leafHash("", append(append([]byte{}, l...), r...))) == string(nodeHash(l, r)) {
		t.Fatal("leaf and node hashes collide")
	}
}

func FuzzVerifyBatchProof(f *testing.F) {
	f.Add(3, 10, []byte("x"))
	f.Fuzz(func(t *testing.T, index, size int, junk []byte) {
		leaf := leafHash("dev", []byte("payload"))
		var proof [][]byte
		for i := 0; i+32 <= len(junk) && len(proof) < MaxProofDepth; i += 32 {
			proof = append(proof, junk[i:i+32])
		}
		root, ok := rootFromProof(leaf, index, size, proof)
		if ok && len(root) != 32 {
			t.Fatal("bad root length")
		}
	})
}
