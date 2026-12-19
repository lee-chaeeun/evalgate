package gate

import (
	"crypto/rand"
	"os"
	"os/exec"
	"testing"
	"time"

	"evalgate/internal/policy"
	"evalgate/internal/scenario"
	"evalgate/internal/tpmsig"
)

var auth = []byte("test-ak")

// End-to-end on swtpm: attest, appraise, and the two gate attacks.
func TestGateOnSWTPM(t *testing.T) {
	if _, err := exec.LookPath("swtpm"); err != nil {
		t.Skip("swtpm not installed")
	}
	dir, _ := os.MkdirTemp("/tmp", "egt")
	defer os.RemoveAll(dir)
	sw, err := tpmsig.StartSWTPM(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer sw.Stop()
	c, err := tpmsig.Open(sw.Sock)
	if err != nil {
		t.Fatal(err)
	}
	ak, err := c.Provision(auth)
	c.Close()
	if err != nil {
		t.Fatal(err)
	}
	en := Enrollment{AKPublicPEM: ak.PublicPEM, AKQualifiedName: ak.QualifiedName}
	p2 := scenario.Policies()[2]
	specs := scenario.Specs()
	attest := func(files map[string][]byte, nonce []byte) *Evidence {
		c, err := tpmsig.Open(sw.Sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		ev, err := Attest(c, auth, files, nonce)
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	n1 := make([]byte, 32)
	rand.Read(n1)
	clean := attest(specs[6].Files(), n1) // S7
	key := []byte("token-key")
	res := Appraise(clean, en, n1, &p2, key, time.Now())
	if !res.Admit || !res.Attestation.OK() {
		t.Fatalf("clean run refused: %v", res.Reasons)
	}
	if err := CheckToken(key, res.Token, res.RunID, time.Now()); err != nil {
		t.Fatalf("token: %v", err)
	}
	if CheckToken(key, res.Token, "other-run", time.Now()) == nil {
		t.Fatal("token accepted for another run")
	}
	// replay with a new nonce
	n2 := make([]byte, 32)
	rand.Read(n2)
	if r := Appraise(clean, en, n2, &p2, key, time.Now()); r.Admit {
		t.Fatal("replayed quote admitted")
	}
	// host measured S1, verifier is shown S7
	dirty := attest(specs[0].Files(), n2)
	swapped := &Evidence{Events: clean.Events, Files: clean.Files, Quote: dirty.Quote, Signature: dirty.Signature}
	if r := Appraise(swapped, en, n2, &p2, key, time.Now()); r.Admit || r.Attestation.PCRDigestMatch {
		t.Fatal("swapped evidence admitted")
	}
	// a file edited after measurement
	edited := *clean
	edited.Files = map[string][]byte{}
	for k, v := range clean.Files {
		edited.Files[k] = v
	}
	edited.Files["egress"] = []byte(`{"internet":true,"allow_all":true}`)
	if r := Appraise(&edited, en, n1, &p2, key, time.Now()); r.Admit {
		t.Fatal("file edited after measurement admitted")
	}
	_ = policy.MeasuredFiles
}
