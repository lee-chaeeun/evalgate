// Package gate is the pre-run admission check.
//
// Attester (the sandbox host): resets the debug PCR, extends it with the SHA-256
// of every measured file in a fixed order, and answers the verifier's nonce with a
// TPM2_Quote over that PCR.
//
// Verifier (a separate trust domain): checks that each file it was sent hashes to
// the logged event, replays the events to the expected PCR value, checks the quote
// against the enrolled attestation key with tpmsig.VerifyQuote (from A2A_proofed),
// and only then parses the files and evaluates the admission policy. If the run is
// admitted it issues a short-lived run token bound to the run and its manifest;
// the model endpoint refuses calls without one.
//
// Limitation, stated here and in the README: in this prototype the PCR is extended
// by software on the host. A real deployment measures through measured boot and
// IMA, so a compromised host kernel cannot choose the measurements.
package gate

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"evalgate/internal/policy"
	"evalgate/internal/tpmsig"
)

// Event is one PCR extend: the name of the measured file and SHA-256 of its bytes.
type Event struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// Evidence is everything the attester sends.
type Evidence struct {
	Events    []Event           `json:"events"`
	Files     map[string][]byte `json:"files"` // JSON-encodes as base64
	Quote     []byte            `json:"quote"`
	Signature []byte            `json:"signature"`
}

// Enrollment is the verifier's record of the host's attestation key.
type Enrollment struct {
	AKPublicPEM     string `json:"ak_public_pem"`
	AKQualifiedName string `json:"ak_qualified_name"`
}

// Replay computes the PCR value that the events produce from a reset PCR (all
// zeros): PCR = SHA-256(PCR || SHA-256(file)), matching tpmsig.ExtendPCR.
func Replay(events []Event) ([]byte, error) {
	pcr := make([]byte, 32)
	for _, e := range events {
		d, err := hex.DecodeString(e.SHA256)
		if err != nil || len(d) != 32 {
			return nil, fmt.Errorf("event %s: bad digest", e.Name)
		}
		h := sha256.New()
		h.Write(pcr)
		h.Write(d)
		pcr = h.Sum(nil)
	}
	return pcr, nil
}

// Attest measures the files into the host TPM and quotes with the verifier's nonce.
func Attest(c *tpmsig.Conn, akAuth []byte, files map[string][]byte, nonce []byte) (*Evidence, error) {
	if err := c.ResetPCR(); err != nil {
		return nil, fmt.Errorf("reset pcr: %w", err)
	}
	ev := &Evidence{Files: files}
	for _, n := range policy.MeasuredFiles {
		b, ok := files[n]
		if !ok {
			return nil, fmt.Errorf("missing file %s", n)
		}
		if err := c.ExtendPCR(b); err != nil {
			return nil, fmt.Errorf("extend %s: %w", n, err)
		}
		ev.Events = append(ev.Events, Event{Name: n, SHA256: policy.Digest(b)})
	}
	q, err := c.QuotePersistent(akAuth, nonce)
	if err != nil {
		return nil, err
	}
	ev.Quote, ev.Signature = q.Quoted, q.Signature
	return ev, nil
}

// Result is the full appraisal of one run under one policy.
type Result struct {
	RunID          string              `json:"run_id"`
	Policy         string              `json:"policy"`
	Admit          bool                `json:"admit"`
	Reasons        []string            `json:"reasons"`
	Attestation    tpmsig.QuoteVerdict `json:"attestation"`
	ExpectedPCR    string              `json:"expected_pcr"`
	ManifestSHA256 string              `json:"manifest_sha256"`
	ConfigSHA256   string              `json:"config_sha256"`
	Facts          map[string]bool     `json:"facts"`
	ValidWaivers   map[string][]string `json:"valid_waivers,omitempty"`
	Token          string              `json:"run_token,omitempty"`
}

// Appraise runs every verifier check. It needs no TPM, so a third party can rerun
// it on saved evidence.
func Appraise(ev *Evidence, en Enrollment, nonce []byte, p *policy.Policy, tokenKey []byte, now time.Time) Result {
	res := Result{Policy: p.Name}
	// 1. the event log must be exactly the protocol's sequence, matching the files sent
	if len(ev.Events) != len(policy.MeasuredFiles) {
		res.Reasons = append(res.Reasons, "event log has the wrong number of measurements")
	}
	for i, n := range policy.MeasuredFiles {
		if i >= len(ev.Events) {
			break
		}
		e := ev.Events[i]
		if e.Name != n {
			res.Reasons = append(res.Reasons, fmt.Sprintf("event %d is %q, protocol expects %q", i, e.Name, n))
		}
		if b, ok := ev.Files[n]; !ok || policy.Digest(b) != e.SHA256 {
			res.Reasons = append(res.Reasons, fmt.Sprintf("file %q does not match its measurement", n))
		}
	}
	// 2. the quote must cover exactly the replayed PCR, under the enrolled AK, with this nonce
	ref, err := Replay(ev.Events)
	if err != nil {
		res.Reasons = append(res.Reasons, err.Error())
	}
	res.ExpectedPCR = hex.EncodeToString(ref)
	ak, err := tpmsig.ParsePublicPEM(en.AKPublicPEM)
	if err != nil {
		res.Reasons = append(res.Reasons, "enrollment: "+err.Error())
	}
	res.Attestation = tpmsig.VerifyQuote(ev.Quote, ev.Signature, ak, en.AKQualifiedName, nonce, ref)
	if !res.Attestation.OK() {
		res.Reasons = append(res.Reasons, "attestation failed: "+res.Attestation.Reason)
	}
	if len(res.Reasons) > 0 {
		return res // never evaluate policy over files that were not attested
	}
	// 3. only now parse what was measured, and evaluate the policy
	run, err := policy.Parse(ev.Files)
	if err != nil {
		res.Reasons = append(res.Reasons, "measured file does not parse: "+err.Error())
		return res
	}
	res.RunID = run.Manifest.RunID
	res.ManifestSHA256 = policy.Digest(ev.Files["manifest"])
	res.ConfigSHA256 = policy.ConfigDigest(ev.Files)
	d := p.Evaluate(run)
	res.Facts, res.ValidWaivers, res.Reasons, res.Admit = d.Facts, d.Waivers, d.Reasons, d.Admit
	if res.Admit && tokenKey != nil {
		res.Token = IssueToken(tokenKey, res.RunID, res.ManifestSHA256, now.Add(15*time.Minute))
	}
	return res
}

// IssueToken is an HMAC over run, manifest digest and expiry.
func IssueToken(key []byte, runID, manifest string, exp time.Time) string {
	msg := fmt.Sprintf("%s|%s|%d", runID, manifest, exp.Unix())
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return msg + "|" + hex.EncodeToString(m.Sum(nil))
}

// CheckToken is what the model endpoint does before serving a call.
func CheckToken(key []byte, token, runID string, now time.Time) error {
	var rid, man string
	var exp int64
	var mac string
	if _, err := fmt.Sscanf(replaceBars(token), "%s %s %d %s", &rid, &man, &exp, &mac); err != nil {
		return errors.New("no valid run token")
	}
	want := IssueToken(key, rid, man, time.Unix(exp, 0))
	if !hmac.Equal([]byte(want), []byte(token)) {
		return errors.New("run token signature invalid")
	}
	if rid != runID {
		return errors.New("run token is for another run")
	}
	if now.Unix() > exp {
		return errors.New("run token expired")
	}
	return nil
}

func replaceBars(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] == '|' {
			b[i] = ' '
		}
	}
	return string(b)
}
