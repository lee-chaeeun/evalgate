// Package merkle implements the Merkle tree of RFC 9162 (Certificate Transparency
// 2.0): leaf and node hashes with domain-separation prefixes, inclusion proofs and
// consistency proofs, with the generation and verification algorithms of §2.1.
package merkle

import (
	"bytes"
	"crypto/sha256"
	"errors"
)

// LeafHash is SHA-256(0x00 || data).
func LeafHash(data []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(data)
	return h.Sum(nil)
}

// NodeHash is SHA-256(0x01 || left || right).
func NodeHash(l, r []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(l)
	h.Write(r)
	return h.Sum(nil)
}

// largestPow2Below returns the largest power of two strictly smaller than n (n > 1).
func largestPow2Below(n int) int {
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}

// Root is MTH over leaf hashes. The empty tree hashes to SHA-256 of the empty string.
func Root(leaves [][]byte) []byte {
	switch len(leaves) {
	case 0:
		s := sha256.Sum256(nil)
		return s[:]
	case 1:
		return leaves[0]
	}
	k := largestPow2Below(len(leaves))
	return NodeHash(Root(leaves[:k]), Root(leaves[k:]))
}

// InclusionProof is PATH(m, D[n]) over leaf hashes.
func InclusionProof(m int, leaves [][]byte) ([][]byte, error) {
	if m < 0 || m >= len(leaves) {
		return nil, errors.New("leaf index out of range")
	}
	return path(m, leaves), nil
}

func path(m int, d [][]byte) [][]byte {
	if len(d) <= 1 {
		return nil
	}
	k := largestPow2Below(len(d))
	if m < k {
		return append(path(m, d[:k]), Root(d[k:]))
	}
	return append(path(m-k, d[k:]), Root(d[:k]))
}

// ConsistencyProof is PROOF(m, D[n]) for 0 < m <= n over leaf hashes.
func ConsistencyProof(m int, leaves [][]byte) ([][]byte, error) {
	if m <= 0 || m > len(leaves) {
		return nil, errors.New("old size out of range")
	}
	if m == len(leaves) {
		return nil, nil
	}
	return subproof(m, leaves, true), nil
}

func subproof(m int, d [][]byte, b bool) [][]byte {
	n := len(d)
	if m == n {
		if b {
			return nil
		}
		return [][]byte{Root(d)}
	}
	k := largestPow2Below(n)
	if m <= k {
		return append(subproof(m, d[:k], b), Root(d[k:]))
	}
	return append(subproof(m-k, d[k:], false), Root(d[:k]))
}

// VerifyInclusion checks an inclusion proof (RFC 9162 §2.1.3.2).
func VerifyInclusion(index, size int, leafHash []byte, proof [][]byte, root []byte) bool {
	if index < 0 || index >= size {
		return false
	}
	fn, sn := index, size-1
	r := leafHash
	for _, p := range proof {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			r = NodeHash(p, r)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = NodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && bytes.Equal(r, root)
}

// VerifyConsistency checks that the tree of size first with root firstRoot is a
// prefix of the tree of size second with root secondRoot (RFC 9162 §2.1.4.2).
func VerifyConsistency(first, second int, firstRoot, secondRoot []byte, proof [][]byte) bool {
	if first <= 0 || first > second {
		return false
	}
	if first == second {
		return len(proof) == 0 && bytes.Equal(firstRoot, secondRoot)
	}
	if len(proof) == 0 {
		return false
	}
	if first&(first-1) == 0 { // first is an exact power of two
		proof = append([][]byte{firstRoot}, proof...)
	}
	fn, sn := first-1, second-1
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	fr, sr := proof[0], proof[0]
	for _, c := range proof[1:] {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			fr = NodeHash(c, fr)
			sr = NodeHash(c, sr)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			sr = NodeHash(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && bytes.Equal(fr, firstRoot) && bytes.Equal(sr, secondRoot)
}
