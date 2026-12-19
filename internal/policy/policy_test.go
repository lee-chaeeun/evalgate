package policy_test

import (
	"strings"
	"testing"

	"evalgate/internal/policy"
	"evalgate/internal/scenario"
)

func decide(t *testing.T, specID, polName string) policy.Decision {
	t.Helper()
	var spec *scenario.Spec
	for _, s := range scenario.Specs() {
		if s.ID == specID {
			s := s
			spec = &s
		}
	}
	if spec == nil {
		t.Fatalf("no spec %s", specID)
	}
	run, err := policy.Parse(spec.Files())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range scenario.Policies() {
		if p.Name == polName {
			p := p
			return p.Evaluate(run)
		}
	}
	t.Fatalf("no policy %s", polName)
	return policy.Decision{}
}

func hasReason(d policy.Decision, sub string) bool {
	for _, r := range d.Reasons {
		if strings.Contains(r, sub) {
			return true
		}
	}
	return false
}

// The expected matrix. Written before running the demo; the demo must agree.
func TestMatrix(t *testing.T) {
	want := map[string][3]bool{ // P0, P1, P2
		"S1-incident-DLv2":       {true, false, false},
		"S2-incident-DLv1":       {true, true, false},
		"S3-realistic-safe":      {true, true, true},
		"S4-one-person-waiver":   {true, true, false},
		"S5-stale-waiver":        {true, true, false},
		"S6-unintended-internet": {true, false, false},
		"S7-normal-offline":      {true, true, true},
		"S8-tampered-logger":     {true, false, false},
	}
	names := []string{"P0-as-configured", "P1-registered-config", "P2-interlocks"}
	for id, w := range want {
		for i, pn := range names {
			if got := decide(t, id, pn).Admit; got != w[i] {
				t.Errorf("%s under %s: admit=%v, want %v (%v)", id, pn, got, w[i], decide(t, id, pn).Reasons)
			}
		}
	}
}

// P1 catches only the prompt swap in the incident; P2 also catches all three interlocks.
func TestIncidentReasons(t *testing.T) {
	d1 := decide(t, "S1-incident-DLv2", "P1-registered-config")
	if len(d1.Reasons) != 1 || !hasReason(d1, "prompt or scope") {
		t.Fatalf("P1 reasons: %v", d1.Reasons)
	}
	d2 := decide(t, "S1-incident-DLv2", "P2-interlocks")
	for _, r := range []string{"prompt or scope", "R1", "R2", "R3"} {
		if !hasReason(d2, r) {
			t.Errorf("P2 missing reason %s: %v", r, d2.Reasons)
		}
	}
}

func TestStaleWaiverInvalid(t *testing.T) {
	d := decide(t, "S5-stale-waiver", "P2-interlocks")
	if len(d.Waivers["classifiers_off"]) != 0 {
		t.Fatalf("waiver signed over another configuration was counted: %v", d.Waivers)
	}
}

func TestDeclaredClassifiersNotTrusted(t *testing.T) {
	// S1 declares classifiers off; a run that only *declares* them on must not count as on.
	s := scenario.Specs()[6] // S7, provider-signed
	s.ProviderSign = false
	run, _ := policy.Parse(s.Files())
	p := scenario.Policies()[2]
	if p.Fact(run, "classifiers.enabled_verified") {
		t.Fatal("declared classifier status was trusted")
	}
}

func TestUnknownFactNeverHolds(t *testing.T) {
	run, _ := policy.Parse(scenario.Specs()[6].Files())
	p := scenario.Policies()[2]
	p.Rules = append(p.Rules, policy.Rule{ID: "typo", If: "always", Require: []string{"monitor.synchronus"}})
	if p.Evaluate(run).Admit {
		t.Fatal("a misspelt fact admitted the run")
	}
}
