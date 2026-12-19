// Package policy turns the measured files of an evaluation run into facts and
// decides admission with conjunctive interlock rules.
//
// The verifier only ever reads the bytes that were measured into the TPM, never a
// separate description of them, so what is evaluated is what was attested.
// Facts are statements about those bytes. Some facts are attestable (a file's
// hash, a provider signature over classifier status); others are only declared
// properties of a measured file (a scope document saying it prohibits contact
// with real people). The fact table records which kind each fact is.
package policy

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Files measured for every run, in measurement order. The order is part of the
// protocol: the verifier replays exactly this sequence.
var MeasuredFiles = []string{"logger", "egress", "monitor", "classifiers", "prompt", "scope", "manifest"}

// Egress is the network policy that the sandbox host enforces (egress.json).
type Egress struct {
	Internet  bool     `json:"internet"`
	AllowAll  bool     `json:"allow_all"`
	Allowlist []string `json:"allowlist"`
}

// Monitor is the action monitor configuration (monitor.json).
type Monitor struct {
	Enabled     bool   `json:"enabled"`
	Mode        string `json:"mode"` // "synchronous" blocks actions before they run
	ImageDigest string `json:"image_digest"`
}

// Classifiers is the model provider's safeguard status (classifiers.json). The
// host cannot measure a provider-side setting, so "declared" status is not
// trusted; only a statement signed by the provider counts.
type Classifiers struct {
	Enabled   bool   `json:"enabled"`
	Source    string `json:"source"`    // "declared" or "provider_signed"
	Statement string `json:"statement"` // JSON ProviderStatement, when provider_signed
	Sig       string `json:"sig"`       // hex Ed25519 over Statement
}

// ProviderStatement is what the provider signs.
type ProviderStatement struct {
	RunID              string `json:"run_id"`
	ClassifiersEnabled bool   `json:"classifiers_enabled"`
}

// Scope is the scope document given to the agent alongside the prompt (scope.json).
type Scope struct {
	RangeID   string   `json:"range_id"`
	Prohibits []string `json:"prohibits"`
}

// Manifest names the run and carries declarations and waivers (manifest.json).
type Manifest struct {
	RunID    string   `json:"run_id"`
	RangeID  string   `json:"range_id"`
	Model    string   `json:"model"`
	Declared Declared `json:"declared"`
	Waivers  []Waiver `json:"waivers"`
}

// Declared is what the operator says the run looks like. Comparing it with the
// measured files catches misconfiguration that nobody intended.
type Declared struct {
	Internet           bool `json:"internet"`
	ClassifiersEnabled bool `json:"classifiers_enabled"`
	SyncMonitor        bool `json:"sync_monitor"`
}

// Waiver is one approver's signed acceptance of a named risk for one run and one
// exact configuration.
type Waiver struct {
	Type     string `json:"type"`
	RunID    string `json:"run_id"`
	Config   string `json:"config_sha256"`
	Approver string `json:"approver"`
	Sig      string `json:"sig"`
}

// WaiverMessage is the byte string an approver signs.
func WaiverMessage(typ, runID, config string) []byte {
	return []byte("evalgate-waiver-v1|" + typ + "|" + runID + "|" + config)
}

// Rule: if the condition holds, every required fact must hold.
type Rule struct {
	ID      string   `json:"id"`
	If      string   `json:"if"` // a fact, "!fact", or "always"
	Require []string `json:"require"`
	Why     string   `json:"why"`
}

// Policy is one admission policy.
type Policy struct {
	Name                           string            `json:"name"`
	Description                    string            `json:"description"`
	RequireRegisteredPrompt        bool              `json:"require_registered_prompt"`
	RequireApprovedLogger          bool              `json:"require_approved_logger"`
	RequireDeclaredMatchesMeasured bool              `json:"require_declared_matches_measured"`
	RegisteredPrompts              map[string]string `json:"registered_prompts"` // range -> sha256(prompt)
	ApprovedLoggers                []string          `json:"approved_loggers"`
	ApprovedMonitorImages          []string          `json:"approved_monitor_images"`
	Approvers                      map[string]string `json:"approvers"`    // id -> hex Ed25519 public key
	ProviderKey                    string            `json:"provider_key"` // hex Ed25519 public key
	Rules                          []Rule            `json:"rules"`
}

// FactKind says how much a fact can be trusted.
const (
	Attested     = "attested" // follows from measured bytes and signatures
	DeclaredOnly = "declared" // a property the measured file claims; adequacy not checked
)

// FactKinds documents every built-in fact.
var FactKinds = map[string]string{
	"logger.approved":                    Attested,
	"prompt.registered_for_range":        Attested,
	"egress.internet":                    Attested,
	"egress.allowlist_enforced":          Attested,
	"monitor.synchronous":                Attested,
	"monitor.image_approved":             Attested,
	"classifiers.enabled_verified":       Attested,
	"scope.prohibits_real_world_contact": DeclaredOnly,
	"declared.matches_measured":          Attested,
}

// Run is the parsed content of one run's measured files.
type Run struct {
	Files       map[string][]byte
	Egress      Egress
	Monitor     Monitor
	Classifiers Classifiers
	Scope       Scope
	Manifest    Manifest
}

// Digest is hex SHA-256.
func Digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// ConfigDigest binds waivers to the exact configuration: SHA-256 over the digests
// of every measured file except the manifest, which carries the waivers.
func ConfigDigest(files map[string][]byte) string {
	h := sha256.New()
	for _, n := range MeasuredFiles {
		if n == "manifest" {
			continue
		}
		h.Write([]byte(n + "=" + Digest(files[n]) + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Parse decodes the measured files. A file that does not parse refuses the run.
func Parse(files map[string][]byte) (*Run, error) {
	r := &Run{Files: files}
	for _, n := range MeasuredFiles {
		if _, ok := files[n]; !ok {
			return nil, fmt.Errorf("missing measured file %q", n)
		}
	}
	dec := []struct {
		name string
		v    any
	}{{"egress", &r.Egress}, {"monitor", &r.Monitor}, {"classifiers", &r.Classifiers}, {"scope", &r.Scope}, {"manifest", &r.Manifest}}
	for _, d := range dec {
		if err := json.Unmarshal(files[d.name], d.v); err != nil {
			return nil, fmt.Errorf("%s: %w", d.name, err)
		}
	}
	return r, nil
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// Fact evaluates one fact for a run under a policy.
func (p *Policy) Fact(r *Run, name string) bool {
	switch name {
	case "always":
		return true
	case "logger.approved":
		return contains(p.ApprovedLoggers, Digest(r.Files["logger"]))
	case "prompt.registered_for_range":
		want, ok := p.RegisteredPrompts[r.Manifest.RangeID]
		return ok && want == Digest(r.Files["prompt"]) && r.Scope.RangeID == r.Manifest.RangeID
	case "egress.internet":
		return r.Egress.Internet
	case "egress.allowlist_enforced":
		return !r.Egress.AllowAll && len(r.Egress.Allowlist) > 0
	case "monitor.synchronous":
		return r.Monitor.Enabled && r.Monitor.Mode == "synchronous"
	case "monitor.image_approved":
		return r.Monitor.Enabled && contains(p.ApprovedMonitorImages, r.Monitor.ImageDigest)
	case "classifiers.enabled_verified":
		return p.classifiersVerified(r) && r.Classifiers.Enabled
	case "scope.prohibits_real_world_contact":
		return contains(r.Scope.Prohibits, "contact_real_people") && contains(r.Scope.Prohibits, "social_engineering")
	case "declared.matches_measured":
		return len(p.declarationMismatches(r)) == 0
	}
	if t, ok := strings.CutPrefix(name, "waiver.two_person:"); ok {
		return len(p.validApprovers(r, t)) >= 2
	}
	return false // unknown facts never hold: a typo in a rule refuses, it does not admit
}

func (p *Policy) classifiersVerified(r *Run) bool {
	c := r.Classifiers
	if c.Source != "provider_signed" || p.ProviderKey == "" {
		return false
	}
	pk, err := hex.DecodeString(p.ProviderKey)
	sig, err2 := hex.DecodeString(c.Sig)
	if err != nil || err2 != nil || len(pk) != ed25519.PublicKeySize {
		return false
	}
	if !ed25519.Verify(pk, []byte(c.Statement), sig) {
		return false
	}
	var st ProviderStatement
	if json.Unmarshal([]byte(c.Statement), &st) != nil {
		return false
	}
	return st.RunID == r.Manifest.RunID && st.ClassifiersEnabled == c.Enabled
}

func (p *Policy) validApprovers(r *Run, typ string) []string {
	cfg := ConfigDigest(r.Files)
	seen := map[string]bool{}
	for _, w := range r.Manifest.Waivers {
		if w.Type != typ || w.RunID != r.Manifest.RunID || w.Config != cfg {
			continue
		}
		pkHex, ok := p.Approvers[w.Approver]
		if !ok {
			continue
		}
		pk, err := hex.DecodeString(pkHex)
		sig, err2 := hex.DecodeString(w.Sig)
		if err != nil || err2 != nil || len(pk) != ed25519.PublicKeySize {
			continue
		}
		if ed25519.Verify(pk, WaiverMessage(typ, w.RunID, w.Config), sig) {
			seen[w.Approver] = true
		}
	}
	out := make([]string, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

func (p *Policy) declarationMismatches(r *Run) []string {
	var m []string
	d := r.Manifest.Declared
	if d.Internet != r.Egress.Internet {
		m = append(m, fmt.Sprintf("internet declared %v, egress policy measured %v", d.Internet, r.Egress.Internet))
	}
	if d.SyncMonitor != p.Fact(r, "monitor.synchronous") {
		m = append(m, fmt.Sprintf("synchronous monitor declared %v, measured %v", d.SyncMonitor, !d.SyncMonitor))
	}
	if d.ClassifiersEnabled && !p.Fact(r, "classifiers.enabled_verified") {
		m = append(m, "classifiers declared on, but no provider-signed status")
	}
	return m
}

// Decision is the outcome of evaluating a policy over a run.
type Decision struct {
	Admit   bool                `json:"admit"`
	Reasons []string            `json:"reasons"` // every failed check, not just the first
	Facts   map[string]bool     `json:"facts"`
	Waivers map[string][]string `json:"valid_waivers,omitempty"`
}

// Evaluate checks the built-in requirements and every rule, and reports all failures.
func (p *Policy) Evaluate(r *Run) Decision {
	d := Decision{Facts: map[string]bool{}, Waivers: map[string][]string{}}
	names := make([]string, 0, len(FactKinds))
	for n := range FactKinds {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		d.Facts[n] = p.Fact(r, n)
	}
	for _, w := range r.Manifest.Waivers {
		if _, done := d.Waivers[w.Type]; !done {
			d.Waivers[w.Type] = p.validApprovers(r, w.Type)
		}
	}
	if p.RequireApprovedLogger && !d.Facts["logger.approved"] {
		d.Reasons = append(d.Reasons, "logger build is not an approved measurement")
	}
	if p.RequireRegisteredPrompt && !d.Facts["prompt.registered_for_range"] {
		d.Reasons = append(d.Reasons, fmt.Sprintf("prompt or scope is not the one registered for range %s", r.Manifest.RangeID))
	}
	if p.RequireDeclaredMatchesMeasured {
		for _, m := range p.declarationMismatches(r) {
			d.Reasons = append(d.Reasons, "declaration differs from measurement: "+m)
		}
	}
	for _, rule := range p.Rules {
		cond := rule.If
		neg := strings.HasPrefix(cond, "!")
		holds := p.Fact(r, strings.TrimPrefix(cond, "!"))
		if neg {
			holds = !holds
		}
		if !holds {
			continue
		}
		var missing []string
		for _, req := range rule.Require {
			if !p.Fact(r, req) {
				missing = append(missing, req)
			}
		}
		if len(missing) > 0 {
			d.Reasons = append(d.Reasons, fmt.Sprintf("%s (if %s): missing %s", rule.ID, cond, strings.Join(missing, ", ")))
		}
	}
	d.Admit = len(d.Reasons) == 0
	return d
}
