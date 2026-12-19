// Package tlog is the tamper-evident log of gate decisions, waivers and incident
// response actions.
//
// Each leaf commits to a record with a salted hash, so a record can later be
// published redacted: the leaf, its inclusion proof and the commitment are public,
// the body is revealed only when chosen. Tree heads are signed by a TPM2_Quote on
// the logger host's TPM, with SHA-256 of the head as qualifying data, so a head is
// only valid if the logger host's PCR shows the approved logger build. A separate
// witness keeps every head it has accepted and demands a consistency proof before
// accepting a new one, which is what detects a rewritten history: the TPM will
// sign whatever head the logger host asks it to.
package tlog

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"evalgate/internal/merkle"
)

// Leaf is what is hashed into the tree. It holds no record body.
type Leaf struct {
	Seq        int    `json:"seq"`
	Type       string `json:"type"`
	RunID      string `json:"run_id,omitempty"`
	Time       string `json:"time"`
	Commitment string `json:"commitment"` // hex SHA-256(salt || body)
}

// Record is a leaf with its private opening.
type Record struct {
	Leaf Leaf   `json:"leaf"`
	Salt string `json:"salt"`
	Body string `json:"body"` // exact JSON text; stored as a string so re-encoding never changes the committed bytes
}

// Commit computes a salted commitment.
func Commit(salt []byte, body []byte) string {
	h := sha256.New()
	h.Write(salt)
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

// Log is an append-only list of records with its Merkle tree.
type Log struct {
	ID      string
	Records []Record
	hashes  [][]byte
	Now     func() time.Time
}

func New(id string) *Log { return &Log{ID: id, Now: func() time.Time { return time.Now().UTC() }} }

// LeafBytes is the canonical encoding that is hashed.
func LeafBytes(l Leaf) []byte { b, _ := json.Marshal(l); return b }

// Append adds a record and returns its sequence number.
func (lg *Log) Append(typ, runID string, body any) (int, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return 0, err
	}
	l := Leaf{Seq: len(lg.Records), Type: typ, RunID: runID, Time: lg.Now().Format(time.RFC3339Nano), Commitment: Commit(salt, b)}
	lg.Records = append(lg.Records, Record{Leaf: l, Salt: hex.EncodeToString(salt), Body: string(b)})
	lg.hashes = append(lg.hashes, merkle.LeafHash(LeafBytes(l)))
	return l.Seq, nil
}

// Rebuild recomputes leaf hashes from Records (used after loading or tampering).
func (lg *Log) Rebuild() {
	lg.hashes = lg.hashes[:0]
	for _, r := range lg.Records {
		lg.hashes = append(lg.hashes, merkle.LeafHash(LeafBytes(r.Leaf)))
	}
}

func (lg *Log) Size() int    { return len(lg.Records) }
func (lg *Log) Root() []byte { return merkle.Root(lg.hashes) }

func (lg *Log) InclusionProof(seq int) ([][]byte, error) {
	return merkle.InclusionProof(seq, lg.hashes)
}
func (lg *Log) ConsistencyProof(old int) ([][]byte, error) {
	return merkle.ConsistencyProof(old, lg.hashes)
}

// STH is a tree head.
type STH struct {
	LogID    string `json:"log_id"`
	TreeSize int    `json:"tree_size"`
	Root     string `json:"root"`
	Time     string `json:"time"`
}

// Bytes is the canonical encoding that the TPM quote covers.
func (s STH) Bytes() []byte { b, _ := json.Marshal(s); return b }

// QualifyingData is what goes into the quote's extraData.
func (s STH) QualifyingData() []byte { d := sha256.Sum256(s.Bytes()); return d[:] }

// SignedHead is a head with the logger TPM's quote over it.
type SignedHead struct {
	STH       STH    `json:"sth"`
	Quote     []byte `json:"quote"`
	Signature []byte `json:"signature"`
}

// HeadSigner produces the quote. The TPM implementation lives in cmd/evalgate.
type HeadSigner interface {
	QuoteHead(qualifyingData []byte) (quoted, sig []byte, err error)
}

// Sign produces a signed head for the current tree.
func (lg *Log) Sign(s HeadSigner) (*SignedHead, error) {
	h := STH{LogID: lg.ID, TreeSize: lg.Size(), Root: hex.EncodeToString(lg.Root()), Time: lg.Now().Format(time.RFC3339Nano)}
	q, sig, err := s.QuoteHead(h.QualifyingData())
	if err != nil {
		return nil, err
	}
	return &SignedHead{STH: h, Quote: q, Signature: sig}, nil
}

// Published is one leaf as released: always the leaf and its proof, and the body
// only when revealed.
type Published struct {
	Leaf     Leaf     `json:"leaf"`
	Proof    []string `json:"inclusion_proof"`
	Revealed bool     `json:"revealed"`
	Salt     string   `json:"salt,omitempty"`
	Body     string   `json:"body,omitempty"`
}

// Publish releases every leaf with an inclusion proof against the current tree;
// reveal decides which bodies are opened.
func (lg *Log) Publish(reveal func(Record) bool) ([]Published, error) {
	out := make([]Published, 0, lg.Size())
	for _, r := range lg.Records {
		p, err := lg.InclusionProof(r.Leaf.Seq)
		if err != nil {
			return nil, err
		}
		pub := Published{Leaf: r.Leaf, Proof: hexAll(p)}
		if reveal(r) {
			pub.Revealed, pub.Salt, pub.Body = true, r.Salt, r.Body
		}
		out = append(out, pub)
	}
	return out, nil
}

// VerifyPublished checks every published leaf against a witnessed head, and every
// revealed body against its commitment. It also checks that the release is
// complete: one leaf for every position in the tree, in order.
func VerifyPublished(pubs []Published, head STH) error {
	root, err := hex.DecodeString(head.Root)
	if err != nil {
		return err
	}
	if len(pubs) != head.TreeSize {
		return fmt.Errorf("release has %d leaves, head covers %d", len(pubs), head.TreeSize)
	}
	for i, p := range pubs {
		if p.Leaf.Seq != i {
			return fmt.Errorf("leaf %d out of order", i)
		}
		proof, err := unhexAll(p.Proof)
		if err != nil {
			return err
		}
		if !merkle.VerifyInclusion(i, head.TreeSize, merkle.LeafHash(LeafBytes(p.Leaf)), proof, root) {
			return fmt.Errorf("leaf %d: inclusion proof fails against head", i)
		}
		if p.Revealed {
			salt, err := hex.DecodeString(p.Salt)
			if err != nil || Commit(salt, []byte(p.Body)) != p.Leaf.Commitment {
				return fmt.Errorf("leaf %d: revealed body does not match its commitment", i)
			}
		}
	}
	return nil
}

// VerifyRecord checks one private record against its own commitment.
func VerifyRecord(r Record) error {
	salt, err := hex.DecodeString(r.Salt)
	if err != nil {
		return err
	}
	if Commit(salt, []byte(r.Body)) != r.Leaf.Commitment {
		return errors.New("body does not match commitment")
	}
	return nil
}

func hexAll(bs [][]byte) []string {
	out := make([]string, len(bs))
	for i, b := range bs {
		out[i] = hex.EncodeToString(b)
	}
	return out
}

func unhexAll(ss []string) ([][]byte, error) {
	out := make([][]byte, len(ss))
	for i, s := range ss {
		b, err := hex.DecodeString(s)
		if err != nil {
			return nil, err
		}
		out[i] = b
	}
	return out, nil
}

// HexAll and UnhexAll are exported for the command line.
func HexAll(bs [][]byte) []string            { return hexAll(bs) }
func UnhexAll(ss []string) ([][]byte, error) { return unhexAll(ss) }
