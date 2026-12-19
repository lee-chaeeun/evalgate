package tlog

import (
	"crypto/ecdsa"
	"encoding/hex"
	"fmt"

	"evalgate/internal/merkle"
	"evalgate/internal/tpmsig"
)

// HeadVerifier checks the signature on a head. The TPM verifier checks the
// logger's quote; tests may substitute a software one.
type HeadVerifier interface {
	VerifyHead(h *SignedHead) error
}

// TPMHeadVerifier accepts a head only if the logger TPM's enrolled attestation key
// quoted it, with the head's hash as qualifying data and with the logger host's
// PCR equal to the approved logger measurement.
type TPMHeadVerifier struct {
	AK              *ecdsa.PublicKey
	AKQualifiedName string
	LoggerPCR       []byte // expected PCR value on the logger host
	lastClock       *tpmsig.ClockInfo
}

func (v *TPMHeadVerifier) VerifyHead(h *SignedHead) error {
	verdict := tpmsig.VerifyQuote(h.Quote, h.Signature, v.AK, v.AKQualifiedName, h.STH.QualifyingData(), v.LoggerPCR)
	if !verdict.OK() {
		return fmt.Errorf("head quote rejected: %s", verdict.Reason)
	}
	ci, err := tpmsig.AttestClock(h.Quote)
	if err != nil {
		return err
	}
	if v.lastClock != nil {
		if ci.ResetCount != v.lastClock.ResetCount || ci.Clock < v.lastClock.Clock {
			return fmt.Errorf("logger TPM clock went backwards or was reset (clock %d < %d or reset count changed)", ci.Clock, v.lastClock.Clock)
		}
	}
	v.lastClock = &ci
	return nil
}

// Witness is an independent party that remembers every head it accepted.
type Witness struct {
	Verifier HeadVerifier
	Heads    []SignedHead
	Log      []string // what the witness decided, in order
}

// Observe accepts a new head only if its signature verifies and, when the witness
// already holds a head, the consistency proof shows the old tree is a prefix of
// the new one.
func (w *Witness) Observe(h *SignedHead, consistency [][]byte) error {
	reject := func(err error) error {
		w.Log = append(w.Log, fmt.Sprintf("REJECT size=%d: %v", h.STH.TreeSize, err))
		return err
	}
	if err := w.Verifier.VerifyHead(h); err != nil {
		return reject(err)
	}
	if n := len(w.Heads); n > 0 {
		prev := w.Heads[n-1].STH
		if h.STH.LogID != prev.LogID {
			return reject(fmt.Errorf("head is for log %q, witness follows %q", h.STH.LogID, prev.LogID))
		}
		if h.STH.TreeSize < prev.TreeSize {
			return reject(fmt.Errorf("tree shrank from %d to %d", prev.TreeSize, h.STH.TreeSize))
		}
		oldRoot, _ := hex.DecodeString(prev.Root)
		newRoot, _ := hex.DecodeString(h.STH.Root)
		if !merkle.VerifyConsistency(prev.TreeSize, h.STH.TreeSize, oldRoot, newRoot, consistency) {
			return reject(fmt.Errorf("consistency proof from size %d fails: history was rewritten (fork)", prev.TreeSize))
		}
	}
	w.Heads = append(w.Heads, *h)
	w.Log = append(w.Log, fmt.Sprintf("ACCEPT size=%d root=%s", h.STH.TreeSize, h.STH.Root[:16]))
	return nil
}

// Latest is the most recent accepted head.
func (w *Witness) Latest() *SignedHead {
	if len(w.Heads) == 0 {
		return nil
	}
	return &w.Heads[len(w.Heads)-1]
}
