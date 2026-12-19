package tlog

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"testing"
)

// softSigner stands in for the logger TPM in unit tests: it "quotes" by signing
// the qualifying data with Ed25519.
type softSigner struct{ k ed25519.PrivateKey }

func (s softSigner) QuoteHead(qd []byte) ([]byte, []byte, error) {
	return qd, ed25519.Sign(s.k, qd), nil
}

type softVerifier struct{ pk ed25519.PublicKey }

func (v softVerifier) VerifyHead(h *SignedHead) error {
	qd := h.STH.QualifyingData()
	if string(h.Quote) != string(qd) || !ed25519.Verify(v.pk, qd, h.Signature) {
		return errors.New("bad head signature")
	}
	return nil
}

func setup(t *testing.T, n int) (*Log, softSigner, *Witness) {
	seed := sha256.Sum256([]byte("test"))
	k := ed25519.NewKeyFromSeed(seed[:])
	lg := New("t")
	for i := 0; i < n; i++ {
		lg.Append("gate_decision", "run", map[string]any{"i": i, "admit": i%2 == 0})
	}
	w := &Witness{Verifier: softVerifier{k.Public().(ed25519.PublicKey)}}
	h, err := lg.Sign(softSigner{k})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Observe(h, nil); err != nil {
		t.Fatal(err)
	}
	return lg, softSigner{k}, w
}

func TestHonestGrowthAccepted(t *testing.T) {
	lg, s, w := setup(t, 5)
	for i := 0; i < 7; i++ {
		lg.Append("x", "", i)
		h, _ := lg.Sign(s)
		p, _ := lg.ConsistencyProof(w.Latest().STH.TreeSize)
		if err := w.Observe(h, p); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
	}
}

func TestForkRejected(t *testing.T) {
	lg, s, w := setup(t, 6)
	f := New("t")
	f.Records = append([]Record{}, lg.Records...)
	f.Records[2].Leaf.Commitment = Commit([]byte("s"), []byte(`{"admit":false}`))
	f.Rebuild()
	f.Append("x", "", "cover")
	h, _ := f.Sign(s)
	p, _ := f.ConsistencyProof(w.Latest().STH.TreeSize)
	if err := w.Observe(h, p); err == nil {
		t.Fatal("fork accepted")
	}
}

func TestShrinkRejected(t *testing.T) {
	lg, s, w := setup(t, 6)
	lg.Records = lg.Records[:5]
	lg.Rebuild()
	h, _ := lg.Sign(s)
	if err := w.Observe(h, nil); err == nil {
		t.Fatal("shrunk log accepted")
	}
}

func TestRedactedPublication(t *testing.T) {
	lg, _, w := setup(t, 9)
	pubs, err := lg.Publish(func(r Record) bool { return r.Leaf.Seq%3 == 0 })
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPublished(pubs, w.Latest().STH); err != nil {
		t.Fatal(err)
	}
	pubs[3].Body = `{"i":3,"admit":false}`
	if VerifyPublished(pubs, w.Latest().STH) == nil {
		t.Fatal("edited revealed body accepted")
	}
	if VerifyPublished(pubs[:8], w.Latest().STH) == nil {
		t.Fatal("incomplete publication accepted")
	}
}
