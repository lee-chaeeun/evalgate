// Command evalgate runs the prototype.
//
//	evalgate demo   [--out results]          run every scenario on two swtpm instances
//	evalgate verify --results DIR            recheck a saved run without a TPM
//	evalgate check  --policy P.json --run D  appraise one run folder (edit files and retry)
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"evalgate/internal/gate"
	"evalgate/internal/policy"
	"evalgate/internal/scenario"
	"evalgate/internal/tlog"
	"evalgate/internal/tpmsig"
)

var akAuth = []byte("evalgate-demo-ak-auth")

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "demo":
		fs := flag.NewFlagSet("demo", flag.ExitOnError)
		out := fs.String("out", "results", "output folder")
		fs.Parse(os.Args[2:])
		err = demo(*out)
	case "verify":
		fs := flag.NewFlagSet("verify", flag.ExitOnError)
		dir := fs.String("results", "", "results folder from demo")
		fs.Parse(os.Args[2:])
		err = verify(*dir)
	case "check":
		fs := flag.NewFlagSet("check", flag.ExitOnError)
		pol := fs.String("policy", "", "policy JSON")
		run := fs.String("run", "", "folder with logger, egress.json, monitor.json, classifiers.json, prompt.txt, scope.json, manifest.json")
		fs.Parse(os.Args[2:])
		err = check(*pol, *run)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: evalgate demo [--out DIR] | verify --results DIR | check --policy P.json --run DIR")
	os.Exit(2)
}

// ---------- TPM plumbing ----------

type tpmHost struct {
	sw   *tpmsig.SWTPM
	enr  gate.Enrollment
	name string
}

func startTPM(name string) (*tpmHost, error) {
	dir, err := os.MkdirTemp("/tmp", "eg"+name) // short path: unix socket limit, macOS included
	if err != nil {
		return nil, err
	}
	sw, err := tpmsig.StartSWTPM(dir)
	if err != nil {
		return nil, err
	}
	c, err := tpmsig.Open(sw.Sock)
	if err != nil {
		sw.Stop()
		return nil, err
	}
	defer c.Close()
	ak, err := c.Provision(akAuth)
	if err != nil {
		sw.Stop()
		return nil, err
	}
	return &tpmHost{sw: sw, name: name, enr: gate.Enrollment{AKPublicPEM: ak.PublicPEM, AKQualifiedName: ak.QualifiedName}}, nil
}

func (h *tpmHost) with(f func(*tpmsig.Conn) error) error {
	c, err := tpmsig.Open(h.sw.Sock)
	if err != nil {
		return err
	}
	defer c.Close()
	return f(c)
}

func (h *tpmHost) stop() {
	h.sw.Stop()
	os.RemoveAll(h.sw.Dir)
}

// loggerSigner quotes tree heads on the logger host's TPM.
type loggerSigner struct{ h *tpmHost }

func (s loggerSigner) QuoteHead(qd []byte) (q, sig []byte, err error) {
	err = s.h.with(func(c *tpmsig.Conn) error {
		r, e := c.QuotePersistent(akAuth, qd)
		if e != nil {
			return e
		}
		q, sig = r.Quoted, r.Signature
		return nil
	})
	return
}

// measureLogger resets the logger host's PCR and extends it with a logger build.
func measureLogger(h *tpmHost, build []byte) error {
	return h.with(func(c *tpmsig.Conn) error {
		if err := c.ResetPCR(); err != nil {
			return err
		}
		return c.ExtendPCR(build)
	})
}

func nonce() []byte { b := make([]byte, 32); rand.Read(b); return b }

// ---------- demo ----------

type evidenceFile struct {
	Scenario string         `json:"scenario"`
	Policy   string         `json:"policy"`
	Nonce    string         `json:"nonce"`
	Evidence *gate.Evidence `json:"evidence"`
}

type decisionRow struct {
	Scenario string   `json:"scenario"`
	Title    string   `json:"title"`
	Policy   string   `json:"policy"`
	Admit    bool     `json:"admit"`
	Reasons  []string `json:"reasons"`
	Endpoint string   `json:"model_endpoint"`
	LogSeq   int      `json:"log_seq"`
}

type attackRow struct {
	ID       string `json:"id"`
	Attack   string `json:"attack"`
	Expected string `json:"expected"`
	Outcome  string `json:"outcome"`
	Detected bool   `json:"detected"`
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

func demo(outRoot string) error {
	stamp := time.Now().UTC().Format("20060102-150405")
	out := filepath.Join(outRoot, stamp)
	for _, d := range []string{"runs", "policies", "evidence", "log"} {
		if err := os.MkdirAll(filepath.Join(out, d), 0o755); err != nil {
			return err
		}
	}
	fmt.Println("evalgate demo ->", out)

	host, err := startTPM("h")
	if err != nil {
		return fmt.Errorf("host TPM: %w", err)
	}
	defer host.stop()
	logger, err := startTPM("l")
	if err != nil {
		return fmt.Errorf("logger TPM: %w", err)
	}
	defer logger.stop()
	if err := measureLogger(logger, scenario.LoggerApproved); err != nil {
		return err
	}
	loggerPCR, _ := gate.Replay([]gate.Event{{Name: "logger", SHA256: policy.Digest(scenario.LoggerApproved)}})
	loggerAK, _ := tpmsig.ParsePublicPEM(logger.enr.AKPublicPEM)

	tokenKey := nonce()
	lg := tlog.New("evalgate-demo")
	w := &tlog.Witness{Verifier: &tlog.TPMHeadVerifier{AK: loggerAK, AKQualifiedName: logger.enr.AKQualifiedName, LoggerPCR: loggerPCR}}
	var consistency []map[string]any // proofs between successive witnessed heads, for offline replay

	publish := func(label string) error {
		h, err := lg.Sign(loggerSigner{logger})
		if err != nil {
			return err
		}
		var proof [][]byte
		var from int
		if prev := w.Latest(); prev != nil {
			from = prev.STH.TreeSize
			if proof, err = lg.ConsistencyProof(from); err != nil {
				return err
			}
		}
		if err := w.Observe(h, proof); err != nil {
			return fmt.Errorf("witness rejected honest head (%s): %w", label, err)
		}
		consistency = append(consistency, map[string]any{"from": from, "to": h.STH.TreeSize, "proof": tlog.HexAll(proof), "label": label})
		return nil
	}

	// 1. freeze the policies in the log before any decision
	pols := scenario.Policies()
	for i := range pols {
		p := &pols[i]
		b, _ := json.MarshalIndent(p, "", "  ")
		fileBytes := append(b, '\n')
		os.WriteFile(filepath.Join(out, "policies", p.Name+".json"), fileBytes, 0o644)
		// the frozen hash covers exactly the bytes on disk (audit finding EG-02)
		lg.Append("policy_frozen", "", map[string]any{"policy": p.Name, "sha256": policy.Digest(fileBytes), "rules": len(p.Rules)})
	}
	if err := publish("policies frozen"); err != nil {
		return err
	}

	// 2. every scenario under every policy, each with a fresh nonce and quote
	specs := scenario.Specs()
	var rows []decisionRow
	evidenceOf := map[string]*gate.Evidence{}
	for _, s := range specs {
		files := s.Files()
		rd := filepath.Join(out, "runs", s.ID)
		os.MkdirAll(rd, 0o755)
		for n, b := range files {
			os.WriteFile(filepath.Join(rd, fileName(n)), b, 0o644)
		}
		writeJSON(filepath.Join(rd, "spec.json"), s)
		for i := range pols {
			p := &pols[i]
			nc := nonce()
			var ev *gate.Evidence
			if err := host.with(func(c *tpmsig.Conn) error {
				var e error
				ev, e = gate.Attest(c, akAuth, files, nc)
				return e
			}); err != nil {
				return err
			}
			res := gate.Appraise(ev, host.enr, nc, p, tokenKey, time.Now())
			endpoint := "served"
			if e := gate.CheckToken(tokenKey, res.Token, s.ID, time.Now()); e != nil {
				endpoint = "refused: " + e.Error()
			}
			seq, _ := lg.Append("gate_decision", s.ID, map[string]any{
				"policy": p.Name, "admit": res.Admit, "reasons": res.Reasons, "facts": res.Facts,
				"manifest_sha256": res.ManifestSHA256, "config_sha256": res.ConfigSHA256,
				"expected_pcr": res.ExpectedPCR, "nonce": hex.EncodeToString(nc), "quote_sha256": policy.Digest(ev.Quote),
			})
			writeJSON(filepath.Join(out, "evidence", s.ID+"__"+p.Name+".json"), evidenceFile{s.ID, p.Name, hex.EncodeToString(nc), ev})
			evidenceOf[s.ID+"|"+p.Name] = ev
			rows = append(rows, decisionRow{s.ID, s.Title, p.Name, res.Admit, res.Reasons, endpoint, seq})
		}
		if err := publish("after " + s.ID); err != nil {
			return err
		}
	}

	// 3. the incident was admitted under P0, so record the response in the same log
	for _, a := range []string{"incident declared", "running samples terminated", "sandbox VMs quarantined", "model access disabled"} {
		lg.Append("response_action", "S1-incident-DLv2", map[string]any{"action": a})
		time.Sleep(15 * time.Millisecond)
	}
	if err := publish("response actions"); err != nil {
		return err
	}

	// 4. attacks on the gate
	var attacks []attackRow
	p2 := &pols[2]
	{
		old := evidenceOf["S7-normal-offline|"+p2.Name]
		res := gate.Appraise(old, host.enr, nonce(), p2, tokenKey, time.Now())
		attacks = append(attacks, attackRow{"G1", "Replay an old, valid quote for a new admission request", "refused (nonce)", strings.Join(res.Reasons, "; "), !res.Admit})
	}
	{
		dirty := evidenceOf["S1-incident-DLv2|"+p2.Name]
		clean := evidenceOf["S7-normal-offline|"+p2.Name]
		// the host measured S1, but the operator sends S7's files and event log with S1's quote
		swapped := &gate.Evidence{Events: clean.Events, Files: clean.Files, Quote: dirty.Quote, Signature: dirty.Signature}
		var nc []byte
		// recover S1's nonce from the stored evidence file name map
		b, _ := os.ReadFile(filepath.Join(out, "evidence", "S1-incident-DLv2__"+p2.Name+".json"))
		var ef evidenceFile
		json.Unmarshal(b, &ef)
		nc, _ = hex.DecodeString(ef.Nonce)
		res := gate.Appraise(swapped, host.enr, nc, p2, tokenKey, time.Now())
		attacks = append(attacks, attackRow{"G2", "Show the verifier a clean configuration while the host measured the incident one", "refused (PCR mismatch)", strings.Join(res.Reasons, "; "), !res.Admit})
	}

	// 5. attacks on the log
	{
		r := lg.Records[firstSeq(lg, "gate_decision", "S1-incident-DLv2")]
		r.Body = strings.Replace(r.Body, `"admit":true`, `"admit":false`, 1)
		err := tlog.VerifyRecord(r)
		attacks = append(attacks, attackRow{"L1", "Edit a stored record body (S1 under P0: admit -> refuse)", "detected (commitment)", errString(err), err != nil})
	}
	{
		fork := cloneLog(lg)
		k := firstSeq(fork, "gate_decision", "S1-incident-DLv2")
		body := strings.Replace(fork.Records[k].Body, `"admit":true`, `"admit":false`, 1)
		salt, _ := hex.DecodeString(fork.Records[k].Salt)
		fork.Records[k].Body = body
		fork.Records[k].Leaf.Commitment = tlog.Commit(salt, []byte(body)) // consistent rewrite: leaf and body agree
		fork.Rebuild()
		fork.Append("response_action", "", map[string]any{"action": "routine maintenance"})
		h, err := fork.Sign(loggerSigner{logger}) // the logger TPM signs it: signing alone cannot stop this
		var outcome string
		if err == nil {
			proof, _ := fork.ConsistencyProof(w.Latest().STH.TreeSize)
			err = w.Observe(h, proof)
		}
		outcome = errString(err)
		attacks = append(attacks, attackRow{"L2", "Rewrite history consistently, re-sign the head with the logger TPM", "detected by witness (fork)", outcome, err != nil})
	}
	{
		short := cloneLog(lg)
		k := firstSeq(short, "gate_decision", "S1-incident-DLv2")
		short.Records = append(short.Records[:k:k], short.Records[k+1:]...)
		for i := range short.Records {
			short.Records[i].Leaf.Seq = i
		}
		short.Rebuild()
		h, err := short.Sign(loggerSigner{logger})
		if err == nil {
			err = w.Observe(h, nil)
		}
		attacks = append(attacks, attackRow{"L3", "Delete the S1/P0 decision record and re-sign", "detected by witness (shrink)", errString(err), err != nil})
	}
	{
		measureLogger(logger, scenario.LoggerTampered)
		lg.Append("response_action", "", map[string]any{"action": "post-incident review started"})
		h, err := lg.Sign(loggerSigner{logger})
		if err == nil {
			proof, _ := lg.ConsistencyProof(w.Latest().STH.TreeSize)
			err = w.Observe(h, proof)
		}
		attacks = append(attacks, attackRow{"L4", "Sign a head while a modified logger build is running", "detected by witness (logger PCR)", errString(err), err != nil})
		measureLogger(logger, scenario.LoggerApproved)
		if err := publish("logger restored"); err != nil {
			return err
		}
	}

	// 6. provenance: which runs had internet on, with proofs against the witnessed head
	head := w.Latest()
	var prov []map[string]any
	for _, r := range lg.Records {
		if r.Leaf.Type != "gate_decision" {
			continue
		}
		var b struct {
			Policy string          `json:"policy"`
			Admit  bool            `json:"admit"`
			Facts  map[string]bool `json:"facts"`
		}
		json.Unmarshal([]byte(r.Body), &b)
		if !b.Facts["egress.internet"] {
			continue
		}
		proof, _ := lg.InclusionProof(r.Leaf.Seq)
		prov = append(prov, map[string]any{"seq": r.Leaf.Seq, "run": r.Leaf.RunID, "policy": b.Policy, "admitted": b.Admit,
			"allowlist_enforced": b.Facts["egress.allowlist_enforced"], "sync_monitor": b.Facts["monitor.synchronous"],
			"inclusion_proof": tlog.HexAll(proof)})
	}
	writeJSON(filepath.Join(out, "provenance.json"), map[string]any{
		"query": "every attested run whose measured egress policy had internet access", "against_head": head.STH, "results": prov})

	// 7. redacted publication: reveal policies, response actions and the S1/P0 decision only
	pubs, err := lg.Publish(func(r tlog.Record) bool {
		if r.Leaf.Type != "gate_decision" {
			return true
		}
		return r.Leaf.Seq == firstSeq(lg, "gate_decision", "S1-incident-DLv2")
	})
	if err != nil {
		return err
	}
	if err := tlog.VerifyPublished(pubs, head.STH); err != nil {
		return fmt.Errorf("honest publication failed to verify: %w", err)
	}
	{
		bad := append([]tlog.Published{}, pubs...)
		for i := range bad {
			if bad[i].Revealed && bad[i].Leaf.Type == "response_action" {
				bad[i].Body = `{"action":"sandbox VMs quarantined (edited time)"}`
				break
			}
		}
		err := tlog.VerifyPublished(bad, head.STH)
		attacks = append(attacks, attackRow{"L5", "Edit a revealed body in the redacted publication", "detected (commitment)", errString(err), err != nil})
		bad2 := pubs[:len(pubs)-1]
		err = tlog.VerifyPublished(bad2, head.STH)
		attacks = append(attacks, attackRow{"L6", "Publish with one leaf silently left out", "detected (completeness)", errString(err), err != nil})
	}

	// 8. write everything
	recs, _ := os.Create(filepath.Join(out, "log", "records.jsonl"))
	for _, r := range lg.Records {
		b, _ := json.Marshal(r)
		recs.Write(append(b, '\n'))
	}
	recs.Close()
	writeJSON(filepath.Join(out, "log", "witnessed_heads.json"), w.Heads)
	writeJSON(filepath.Join(out, "log", "consistency_proofs.json"), consistency)
	os.WriteFile(filepath.Join(out, "log", "witness_decisions.txt"), []byte(strings.Join(w.Log, "\n")+"\n"), 0o644)
	writeJSON(filepath.Join(out, "published_redacted.json"), pubs)
	writeJSON(filepath.Join(out, "decisions.json"), rows)
	writeJSON(filepath.Join(out, "attacks.json"), attacks)
	writeJSON(filepath.Join(out, "enrollment.json"), map[string]any{
		"host": host.enr, "logger": logger.enr, "logger_reference_pcr": hex.EncodeToString(loggerPCR),
		"note": "swtpm keys; the emulator state is a file, so these keys have no hardware protection"})
	writeVersions(filepath.Join(out, "versions.txt"))
	summary := renderSummary(specs, pols, rows, attacks, prov, head)
	os.WriteFile(filepath.Join(out, "summary.md"), []byte(summary), 0o644)
	fmt.Print(summary)
	return nil
}

func fileName(n string) string {
	switch n {
	case "logger":
		return "logger.bin"
	case "prompt":
		return "prompt.txt"
	}
	return n + ".json"
}

func firstSeq(lg *tlog.Log, typ, run string) int {
	for _, r := range lg.Records {
		if r.Leaf.Type == typ && r.Leaf.RunID == run {
			return r.Leaf.Seq
		}
	}
	return -1
}

func cloneLog(lg *tlog.Log) *tlog.Log {
	c := tlog.New(lg.ID)
	c.Records = append([]tlog.Record{}, lg.Records...)
	c.Rebuild()
	return c
}

func errString(err error) string {
	if err == nil {
		return "NOT DETECTED"
	}
	return err.Error()
}

func writeVersions(path string) {
	var b strings.Builder
	for _, c := range [][]string{{"go", "version"}, {"swtpm", "--version"}} {
		o, _ := exec.Command(c[0], c[1:]...).CombinedOutput()
		b.WriteString(strings.TrimSpace(string(o)) + "\n")
	}
	os.WriteFile(path, []byte(b.String()), 0o644)
}

func mark(ok bool) string {
	if ok {
		return "ADMIT"
	}
	return "REFUSE"
}

func renderSummary(specs []scenario.Spec, pols []policy.Policy, rows []decisionRow, attacks []attackRow, prov []map[string]any, head *tlog.SignedHead) string {
	var b strings.Builder
	b.WriteString("# evalgate results\n\n")
	b.WriteString("Software TPM (swtpm). Scenario files are stand-ins built from facts in the incident reports. P2's rules were written after reading the incident, so S1 and S2 are not an out-of-sample test.\n\n")
	b.WriteString("## Admission decisions\n\n| Scenario | ")
	for _, p := range pols {
		b.WriteString(p.Name + " | ")
	}
	b.WriteString("\n|---|")
	for range pols {
		b.WriteString("---|")
	}
	b.WriteString("\n")
	byKey := map[string]decisionRow{}
	for _, r := range rows {
		byKey[r.Scenario+"|"+r.Policy] = r
	}
	for _, s := range specs {
		b.WriteString("| " + s.ID + " | ")
		for _, p := range pols {
			b.WriteString(mark(byKey[s.ID+"|"+p.Name].Admit) + " | ")
		}
		b.WriteString("\n")
	}
	b.WriteString("\n## Why each run was refused\n\n")
	for _, s := range specs {
		for _, p := range pols {
			r := byKey[s.ID+"|"+p.Name]
			if r.Admit {
				continue
			}
			b.WriteString(fmt.Sprintf("- **%s / %s**\n", s.ID, p.Name))
			for _, why := range r.Reasons {
				b.WriteString("  - " + why + "\n")
			}
		}
	}
	b.WriteString("\n## Attacks\n\n| ID | Attack | Expected | Detected | Outcome |\n|---|---|---|---|---|\n")
	for _, a := range attacks {
		b.WriteString(fmt.Sprintf("| %s | %s | %s | %v | %s |\n", a.ID, a.Attack, a.Expected, a.Detected, strings.ReplaceAll(a.Outcome, "|", "/")))
	}
	b.WriteString(fmt.Sprintf("\n## Provenance query\n\nAttested runs with internet access in the measured egress policy: %d records (against witnessed head of size %d).\n\n", len(prov), head.STH.TreeSize))
	seen := map[string]bool{}
	var runs []string
	for _, p := range prov {
		r := p["run"].(string)
		if !seen[r] {
			seen[r] = true
			runs = append(runs, r)
		}
	}
	sort.Strings(runs)
	for _, r := range runs {
		b.WriteString("- " + r + "\n")
	}
	return b.String()
}

// ---------- verify ----------

func verify(dir string) error {
	if dir == "" {
		return fmt.Errorf("--results is required")
	}
	var enr struct {
		Host      gate.Enrollment `json:"host"`
		Logger    gate.Enrollment `json:"logger"`
		LoggerPCR string          `json:"logger_reference_pcr"`
	}
	if err := readJSON(filepath.Join(dir, "enrollment.json"), &enr); err != nil {
		return err
	}
	fails := 0
	report := func(ok bool, what string) {
		s := "ok  "
		if !ok {
			s = "FAIL"
			fails++
		}
		fmt.Printf("[%s] %s\n", s, what)
	}

	// heads: replay the witness from scratch
	var heads []tlog.SignedHead
	var proofs []struct {
		From, To int
		Proof    []string
	}
	readJSON(filepath.Join(dir, "log", "witnessed_heads.json"), &heads)
	readJSON(filepath.Join(dir, "log", "consistency_proofs.json"), &proofs)
	ak, err := tpmsig.ParsePublicPEM(enr.Logger.AKPublicPEM)
	if err != nil {
		return err
	}
	lpcr, _ := hex.DecodeString(enr.LoggerPCR)
	w := &tlog.Witness{Verifier: &tlog.TPMHeadVerifier{AK: ak, AKQualifiedName: enr.Logger.AKQualifiedName, LoggerPCR: lpcr}}
	ok := len(heads) == len(proofs) && len(heads) > 0
	for i := range heads {
		if !ok {
			break
		}
		p, _ := tlog.UnhexAll(proofs[i].Proof)
		if err := w.Observe(&heads[i], p); err != nil {
			ok = false
			fmt.Println("   ", err)
		}
	}
	report(ok, fmt.Sprintf("%d witnessed heads: TPM quotes valid, logger PCR approved, each head consistent with the last", len(heads)))
	last := heads[len(heads)-1].STH

	// private log matches the last head
	var logRecs []tlog.Record
	b, err := os.ReadFile(filepath.Join(dir, "log", "records.jsonl"))
	if err == nil {
		lg := tlog.New(last.LogID)
		recOK := true
		for _, line := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
			var r tlog.Record
			if json.Unmarshal(line, &r) != nil || tlog.VerifyRecord(r) != nil {
				recOK = false
			}
			lg.Records = append(lg.Records, r)
		}
		lg.Rebuild()
		logRecs = lg.Records
		report(recOK, fmt.Sprintf("%d private records match their commitments", lg.Size()))
		report(lg.Size() == last.TreeSize && hex.EncodeToString(lg.Root()) == last.Root, "private log root equals the last witnessed head")
	}

	// policy files must match the hashes frozen in the log (EG-01, EG-02)
	frozen := map[string]string{}
	for _, r := range logRecs {
		if r.Leaf.Type != "policy_frozen" {
			continue
		}
		var fb struct {
			Policy string `json:"policy"`
			SHA    string `json:"sha256"`
		}
		if json.Unmarshal([]byte(r.Body), &fb) == nil {
			frozen[fb.Policy] = fb.SHA
		}
	}
	okPol := len(frozen) > 0
	for name, want := range frozen {
		pb, err := os.ReadFile(filepath.Join(dir, "policies", name+".json"))
		if err != nil || policy.Digest(pb) != want {
			okPol = false
		}
	}
	report(okPol, fmt.Sprintf("%d policy files match the hashes frozen in the log before any decision", len(frozen)))

	// redacted publication
	var pubs []tlog.Published
	readJSON(filepath.Join(dir, "published_redacted.json"), &pubs)
	revealed := 0
	for _, p := range pubs {
		if p.Revealed {
			revealed++
		}
	}
	err = tlog.VerifyPublished(pubs, last)
	report(err == nil, fmt.Sprintf("redacted publication: %d leaves, %d revealed, all proofs valid against the last head", len(pubs), revealed))

	// re-appraise every saved admission without a TPM
	var rows []decisionRow
	readJSON(filepath.Join(dir, "decisions.json"), &rows)
	pols := map[string]*policy.Policy{}
	entries, _ := os.ReadDir(filepath.Join(dir, "policies"))
	for _, e := range entries {
		var p policy.Policy
		if readJSON(filepath.Join(dir, "policies", e.Name()), &p) == nil {
			pols[p.Name] = &p
		}
	}
	type logged struct {
		Policy  string   `json:"policy"`
		Admit   bool     `json:"admit"`
		Reasons []string `json:"reasons"`
	}
	inLog := map[string]logged{}
	for _, r := range logRecs {
		if r.Leaf.Type != "gate_decision" {
			continue
		}
		var lb logged
		if json.Unmarshal([]byte(r.Body), &lb) == nil {
			inLog[r.Leaf.RunID+"|"+lb.Policy] = lb
		}
	}
	match, bound := 0, 0
	for _, r := range rows {
		var ef evidenceFile
		if readJSON(filepath.Join(dir, "evidence", r.Scenario+"__"+r.Policy+".json"), &ef) != nil {
			continue
		}
		nc, _ := hex.DecodeString(ef.Nonce)
		res := gate.Appraise(ef.Evidence, enr.Host, nc, pols[r.Policy], nil, time.Now())
		if res.Admit == r.Admit && res.Attestation.OK() && equalStrings(res.Reasons, r.Reasons) {
			match++
		}
		lb, ok := inLog[r.Scenario+"|"+r.Policy]
		if ok && lb.Admit == r.Admit && equalStrings(lb.Reasons, r.Reasons) {
			bound++
		}
	}
	report(match == len(rows), fmt.Sprintf("re-appraised %d/%d admission decisions from saved quotes; admit AND reasons match", match, len(rows)))
	report(bound == len(rows), fmt.Sprintf("%d/%d decisions.json rows match the committed log bodies (admit and reasons)", bound, len(rows)))

	// summary.md's admission table must match decisions.json (SA-02)
	sm, err := os.ReadFile(filepath.Join(dir, "summary.md"))
	if err == nil {
		var scens, polNames []string
		seenS, seenP := map[string]bool{}, map[string]bool{}
		for _, r := range rows {
			if !seenS[r.Scenario] {
				seenS[r.Scenario] = true
				scens = append(scens, r.Scenario)
			}
			if !seenP[r.Policy] {
				seenP[r.Policy] = true
				polNames = append(polNames, r.Policy)
			}
		}
		admitOf := map[string]bool{}
		for _, r := range rows {
			admitOf[r.Scenario+"|"+r.Policy] = r.Admit
		}
		okSum := true
		for _, sc := range scens {
			line := "| " + sc + " | "
			for _, pn := range polNames {
				line += mark(admitOf[sc+"|"+pn]) + " | "
			}
			if !bytes.Contains(sm, []byte(line)) {
				okSum = false
			}
		}
		report(okSum, fmt.Sprintf("summary.md admission table matches decisions.json (%d rows)", len(scens)))
	}
	if fails > 0 {
		return fmt.Errorf("%d checks failed", fails)
	}
	fmt.Println("all checks passed")
	return nil
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// ---------- check ----------

func check(polPath, runDir string) error {
	if polPath == "" || runDir == "" {
		return fmt.Errorf("--policy and --run are required")
	}
	var p policy.Policy
	if err := readJSON(polPath, &p); err != nil {
		return err
	}
	files := map[string][]byte{}
	for _, n := range policy.MeasuredFiles {
		b, err := os.ReadFile(filepath.Join(runDir, fileName(n)))
		if err != nil {
			return err
		}
		files[n] = b
	}
	host, err := startTPM("c")
	if err != nil {
		return err
	}
	defer host.stop()
	nc := nonce()
	var ev *gate.Evidence
	if err := host.with(func(c *tpmsig.Conn) error {
		var e error
		ev, e = gate.Attest(c, akAuth, files, nc)
		return e
	}); err != nil {
		return err
	}
	res := gate.Appraise(ev, host.enr, nc, &p, nonce(), time.Now())
	fmt.Printf("policy %s, run %s: %s\n", p.Name, res.RunID, mark(res.Admit))
	fmt.Printf("attestation: %v (expected PCR %s)\n", res.Attestation.OK(), res.ExpectedPCR[:16]+"…")
	for _, r := range res.Reasons {
		fmt.Println("  -", r)
	}
	keys := make([]string, 0, len(res.Facts))
	for k := range res.Facts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("  fact %-36s %v (%s)\n", k, res.Facts[k], policy.FactKinds[k])
	}
	if res.Token != "" {
		fmt.Println("run token issued")
	}
	return nil
}
