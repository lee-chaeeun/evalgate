package merkle

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"
)

func leaves(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		out[i] = LeafHash([]byte(fmt.Sprintf("leaf-%d", i)))
	}
	return out
}

// Known answer from RFC 6962 / CT test vectors: the empty tree root.
func TestEmptyRoot(t *testing.T) {
	want := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got := hex.EncodeToString(Root(nil)); got != want {
		t.Fatalf("empty root %s", got)
	}
}

// Leaf and node prefixes differ, so a leaf can never be mistaken for a node.
func TestDomainSeparation(t *testing.T) {
	a, b := LeafHash([]byte("a")), LeafHash([]byte("b"))
	if bytes.Equal(LeafHash(append(append([]byte{}, a...), b...)), NodeHash(a, b)) {
		t.Fatal("leaf and node hashes collide")
	}
}

// Every inclusion proof in every tree up to 64 leaves verifies, and fails for a
// wrong leaf, a wrong index or a wrong root.
func TestInclusionExhaustive(t *testing.T) {
	for n := 1; n <= 64; n++ {
		d := leaves(n)
		root := Root(d)
		for m := 0; m < n; m++ {
			p, err := InclusionProof(m, d)
			if err != nil {
				t.Fatal(err)
			}
			if !VerifyInclusion(m, n, d[m], p, root) {
				t.Fatalf("n=%d m=%d valid proof rejected", n, m)
			}
			if VerifyInclusion(m, n, LeafHash([]byte("forged")), p, root) {
				t.Fatalf("n=%d m=%d forged leaf accepted", n, m)
			}
			if n > 1 && VerifyInclusion((m+1)%n, n, d[m], p, root) {
				t.Fatalf("n=%d m=%d wrong index accepted", n, m)
			}
			if VerifyInclusion(m, n, d[m], p, LeafHash([]byte("other root"))) {
				t.Fatalf("n=%d m=%d wrong root accepted", n, m)
			}
		}
	}
}

// Every consistency proof between every pair of sizes up to 64 verifies, and a
// tree whose old part was rewritten fails.
func TestConsistencyExhaustive(t *testing.T) {
	for n := 1; n <= 64; n++ {
		d := leaves(n)
		rn := Root(d)
		for m := 1; m <= n; m++ {
			p, err := ConsistencyProof(m, d)
			if err != nil {
				t.Fatal(err)
			}
			rm := Root(d[:m])
			if !VerifyConsistency(m, n, rm, rn, p) {
				t.Fatalf("m=%d n=%d valid proof rejected", m, n)
			}
			// rewrite one leaf inside the old prefix: the new tree is a fork
			f := append([][]byte{}, d...)
			f[m-1] = LeafHash([]byte("rewritten"))
			pf, _ := ConsistencyProof(m, f)
			if VerifyConsistency(m, n, rm, Root(f), pf) {
				t.Fatalf("m=%d n=%d fork accepted", m, n)
			}
		}
	}
}

func TestConsistencyRejectsShrink(t *testing.T) {
	d := leaves(8)
	if VerifyConsistency(8, 7, Root(d), Root(d[:7]), nil) {
		t.Fatal("shrinking tree accepted")
	}
}
