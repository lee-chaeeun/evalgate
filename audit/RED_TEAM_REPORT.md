# RED TEAM REPORT — evalgate

Adversarial audit of the evalgate prototype and its saved run `results/20261219-183224`.
The auditor treats the implementation, tests, documentation and results as untrusted.
Every claim below marked **Confirmed** was established by executing code in this audit;
the audit scripts are in `audit/` and change no implementation code.

**Thesis under audit.** Before an agentic evaluation runs, a verifier outside the
evaluator's control can check, from hardware-signed measurements, that the run's safety
configuration meets interlock policy (admission gate); afterwards, anyone can check that
the record of what was admitted has not been rewritten (witnessed Merkle log). Headline
result: a registered-configuration policy (P1) catches only the DL-v2 prompt swap and
admits the incident configuration on DL-v1, while interlocks (P2) refuse both and still
admit a realistic internet-enabled run with compensating controls.

## 1. Executive summary

- The headline admission matrix (8 scenarios × 3 policies) is **correct as computed**:
  an independent policy engine written in Python, evaluating only the JSON artifacts,
  reproduces all 24 decisions. All cryptographic artifacts of the saved run verify
  under an independent RFC 9162 + TPM-structure implementation, including a
  byte-level re-derivation of every Merkle root, proof, PCR value and ECDSA quote
  signature.
- Two genuine defects were found in the **accountability half** of the system, both
  outside the headline matrix: the published verifier never binds the policy files to
  the hashes frozen in the log (EG-01), and the frozen hashes themselves are computed
  over the file bytes minus the trailing newline (EG-02). Together they let a doctored
  policy file that flips no recorded decision pass `evalgate verify` — demonstrated
  with a reproduction.
- The headline result is a **construction, not an experiment**: scenarios and policies
  have the same author, and P2 was written after reading the incident. The README
  discloses this; the presentation must too. Sensitivity testing sharpened it: P1's
  refusal of S1 rests entirely on one registry entry, while P2's refusal survives a
  mis-registered prompt and no single compensating control alone admits the incident
  configuration.
- Verdict: **YELLOW** — defensible after targeted corrections (EG-01, EG-02) and with
  claims scoped as the README already scopes them.

## 2. Research pipeline overview

`scenario` (8 run specs + 3 policies, Ed25519 demo keys derived from fixed labels)
→ files per run → `gate.Attest` measures 7 files into PCR 16 of a host swtpm and
quotes with a verifier nonce → `gate.Appraise` replays the event log, verifies the
quote (via `tpmsig.VerifyQuote`, reused from A2A_proofed), parses only attested bytes,
evaluates the policy, issues an HMAC run token → every decision, frozen policy and
response action is committed (salted) into an RFC 9162 Merkle log → tree heads are
TPM-quoted on a second swtpm (logger host) and accepted by a witness only with a
consistency proof → outputs: `decisions.json`, `attacks.json`, `provenance.json`,
`published_redacted.json`, `log/`, `evidence/` → `evalgate verify` re-checks a saved
folder without a TPM.

Embedded assumptions: PCR 16 is reset and extended **by software on the host** (the
README's central disclosed limitation — measurements are host-chosen, so the demo's
threat model for the gate is post-hoc evidence tampering and operator error, not a
live malicious host); swtpm keys have no hardware protection; provider and approver
keys are simulated; scenario files are stand-ins.

## 3. Critical findings

### EG-01 — `verify` does not bind policy files to the frozen policy hashes
- **Severity: High** (for the accountability claim; the admission matrix is unaffected). **Confidence: Confirmed.**
- `cmd/evalgate/main.go` — `verify()` (line 549 ff.) loads `policies/*.json` from disk
  for re-appraisal but never compares their hashes with the `policy_frozen` records
  (written at lines 229–233) it is simultaneously proving were committed before any
  decision.
- **Repro (executed):** copy the results; in `P2-interlocks.json` doctor the
  description and add a redundant rule that flips no recorded decision;
  `evalgate verify` exits 0. (A rule change that flips any of the 24 decisions, such
  as deleting R2, *is* caught — but only indirectly, and only when a saved scenario
  exercises it.)
- **Impact:** an operator can misrepresent, after the fact, what the frozen policy
  said — precisely the class of claim the log exists to prevent. The data to catch it
  is already in the log; the verifier just never looks.
- **Fix:** in `verify()`, recompute the SHA-256 of each policy file and require
  equality with its `policy_frozen` record (after fixing EG-02). **Regression test:**
  tamper only a policy description in a copied results folder; `verify` must fail.

### EG-02 — frozen policy hash excludes the trailing newline written to disk
- **Severity: Medium. Confidence: Confirmed.**
- `cmd/evalgate/main.go:229–231`: the log commits `Digest(b)` while the file written
  is `append(b, '\n')`. Confirmed: for all three policies, the frozen hash equals the
  file hash only after stripping the final newline.
- **Impact:** anyone trying to bind the shipped policy files to the log gets a
  mismatch and must guess at normalisation; normalisation habits are how EG-01-style
  gaps stay invisible.
- **Fix:** hash exactly the bytes written. Regenerate the saved run afterwards.
  **Regression test:** `sha256(policies/<name>.json) == policy_frozen.sha256`, byte
  for byte.

## 4. Methodological vulnerabilities

### EG-07 — the matrix is authored, not sampled
- **Severity: Medium (claim-scoping). Confidence: Confirmed by construction.**
- Scenarios and policies share an author; P2 was written after reading the incident;
  the expected matrix in `policy_test.go` encodes the same intentions, so the Go tests
  alone cannot catch design circularity (they did catch none of EG-01/02, which live
  outside their scope). The independent Python engine removes *implementation* error
  from the matrix; it cannot remove *design* circularity.
- Mitigations present: README states the hindsight limitation; S1/S2 are labelled "not
  an out-of-sample test"; the out-of-sample test is the first next-10-hours item. Keep
  it that way in the talk; claim "demonstration", never "evaluation".

### Sensitivity results (executed)
- Registering the DL-v1 prompt under DL-v2 makes **P1 admit the incident run** — P1's
  contribution is exactly one registry entry. This supports, rather than undermines,
  the thesis ("the registry *is* the policy"), but say it out loud.
- P2 still refuses S1 under that mis-registration (6 independent reasons).
- No single compensating control (allowlist alone, monitor alone, scope alone) admits
  the incident configuration under P2.
- Placebo: P0 admits all 8 runs, so every refusal comes from policy content, not the
  attestation machinery. Fail-closed: a P2 variant with empty registries refuses all 8;
  an unknown/misspelt fact in a rule refuses rather than admits (Go test, confirmed).

## 5. Adversarial test results (all executed)

| Test | Result |
|---|---|
| RFC 6962/9162 known-answer vectors, tree sizes 1–8 | roots match published vectors |
| Independent re-derivation of the saved run (Python: commitments, leaf encodings, roots, 11 heads' quotes parsed and ECDSA-verified, clock monotonicity, consistency proofs verified **and regenerated identically**, 24 evidence quotes against replayed PCRs and stored nonces, nonce uniqueness) | all pass |
| Independent policy engine vs 24 recorded decisions | 24/24 agree |
| Tamper fuzz on the log: 300 random mutations across 9 kinds (body byte, salt, commitment, seq, time, type, drop, duplicate, swap) | 300/300 caught by commitment+sequence+root checks |
| Forged-proof fuzz: 6,000 random inclusion/consistency proofs; internal node offered as a leaf | 0 accepted |
| Waiver misuse: replay into another run's manifest; re-labelled type; duplicated single approver | all rejected (run, type and config binding hold) |
| Token probe: cross-run use, expiry, wrong key, flipped MAC, empty; hostile run IDs | no forgery or confusion; see EG-03 |
| Go gate with garbage bytes, empty prompt, missing manifest | refuses with reasons; no crash |
| One audit-harness bug found and fixed during fuzzing (a swap of an element with itself is a no-op; initially counted as a miss) | documented here for honesty |

### EG-03 — run tokens break for run IDs containing `|` or whitespace
- **Severity: Low (availability, fail-closed). Confidence: Confirmed** (tokenprobe + end-to-end: P0 admits a run named `S7|x` and issues a token `CheckToken` can never accept).
- `internal/gate/gate.go:162–196`: the token is `runID|manifest|exp|mac` parsed via
  `Sscanf` after bar-to-space replacement. `run_id` comes from the manifest, which the
  operator writes. No forgery or cross-run acceptance was found (the MAC covers the
  whole string and equality is over the full token).
- **Fix:** length-prefix or base64 the fields; have the policy reject run IDs outside
  `[A-Za-z0-9._-]+`. **Regression test:** tokens for hostile run IDs must round-trip
  or the manifest must be refused at parse.

### EG-04 — witness clock state advances on heads that are later rejected
- **Severity: Low. Confidence: Confirmed by inspection** (`internal/tlog/witness.go:25–42`:
  `VerifyHead` updates `lastClock` before `Observe` runs the consistency check). No
  exploit found — the TPM clock is monotonic regardless — but a rejected submission
  should not mutate verifier state. **Fix:** update clock state only after full
  acceptance.

## 6. Reproducibility assessment

- **go.sum is complete and correct.** A clean-cache build (no workspace, no
  pre-existing modules) resolved the full module graph with the committed `go.sum`
  and failed only at downloading `golang.org/x/sys` — an egress restriction of this
  audit sandbox, not a repo defect. The `x/sys` zip hash was closed independently:
  the module dirhash recomputed from the `v0.40.0` git tag matches the committed
  `h1:DBZZ…` byte for byte. On a normal network (default GOPROXY) the build needs
  nothing beyond `go.mod`/`go.sum`.
- `make smoke` and `make demo` work as documented; the README's `evalgate check` /
  `sed` walkthrough was executed, including on macOS-compatible `sed -i.bak` syntax.
- Determinism: the demo was run twice; all 24 decisions identical. Nondeterminism is
  confined to nonces, salts, timestamps and freshly provisioned TPM keys, as intended.
- `verify` re-appraises every decision from saved evidence without a TPM; tampering
  with records, decisions, revealed bodies or (now) any decision-flipping policy edit
  makes it fail. The non-flipping policy edit is EG-01.
- Housekeeping: `audit/` was added by this audit; the original implementation and the
  saved results are unmodified. `akAuth` is a hardcoded demo constant (fine for a
  prototype; worth a comment).

## 7. Robustness and sensitivity

See §4. The smallest defensible change that reverses a headline cell is one registry
entry (P1 × S1). No small change found reverses the P2 row: refusals rest on 3–6
independent reasons each, and the S3 admission requires all compensating controls plus
two valid waivers simultaneously.

## 8. Unverified assumptions (recorded, not resolved)

- Behaviour on a hardware TPM; the AK template and quote semantics are trusted as
  inherited unchanged from A2A_proofed and as accepted by swtpm.
- The user-facing default GOPROXY path end to end, and a macOS build.
- Scenario fidelity beyond the cited incident facts (stand-ins by design).
- EG-05 (Low): dead code carried from A2A_proofed (`SignWithTicket`,
  `CreateTransientAK`, `CloneState`) — zero references outside `tpmsig`; keep (it is
  documented as an unchanged copy) or prune.
- EG-06 (Info): redaction hides bodies only; leaf type, run ID and time stay public.
  One sentence in the README would prevent an examiner making the point for you.

## 9. Prioritized remediation plan

1. EG-02: hash the exact file bytes at freeze time; regenerate the saved run.
2. EG-01: add the policy-binding check to `verify`; regression-test with a doctored
   description.
3. EG-03: constrain run IDs at parse; restructure the token encoding.
4. EG-04: move the witness clock update after acceptance.
5. Scope language in the talk: "demonstration on authored scenarios", registry
   sensitivity stated, out-of-sample test named as the next step.
6. Optional: EG-05 pruning, EG-06 sentence.

## 10. Final academic defensibility verdict

- **Can the numerical results be trusted?** Yes — the matrix, proofs and quotes were
  reproduced independently from raw bytes in a second language.
- **Can the scientific conclusions be trusted?** As scoped in the README (a
  demonstration that interlocks separate the incident configuration from a controlled
  realistic one, on authored scenarios), yes. As an effectiveness claim about real
  evaluations, no — that requires the out-of-sample test.
- **Which results must be regenerated?** The saved run, after EG-01/EG-02, so the
  shipped artifacts bind cleanly. Decisions will not change (the fixes touch hashing
  and verification, not policy evaluation); confirm by diffing `decisions.json`.
- **What could invalidate the thesis?** Evidence that AISI's new pre-run checks
  already bind configuration to an independent verifier (unobservable from public
  sources), or an out-of-sample test in which the interlocks catch nothing.
- **What would an examiner criticize most severely?** The authored-scenario
  circularity (disclosed), the software-extended PCR (disclosed), and — if left
  unfixed — EG-01, because it contradicts the system's own thesis.
- **Sign-off for submission?** After items 1–2 and with scoped claims: yes.
- **Verdict: YELLOW — defensible after targeted corrections.**

## Audit coverage

Inspected: all 14 Go source files (2,848 lines), Makefile, go.mod/go.sum, README,
NOTICE, the saved results folder, and the zip as shipped. Executed: unit tests, two
full demo runs, offline verification, 13-check independent verifier, 6-section
adversarial suite, token probe, clean-cache build, dirhash reconstruction. Not
inspected: nothing in this repo; external dependencies audited only at hash level.
