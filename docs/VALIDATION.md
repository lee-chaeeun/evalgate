# Experimental validation

Every experiment states: the question it answers, why it is needed, the rubric
criterion it supports, the evidence it produces, how to read it, and what outcome
would have challenged the solution. Negative and inconvenient results are kept.

Reproduce everything: `make smoke && make demo && make check && make oos`
(Go 1.24+, swtpm, Python 3 with `cryptography`). The authoritative saved run is
`results/20261219-185342/`; `make check` re-verifies it without a TPM.

## E1 — Admission matrix (8 scenarios × 3 policies)
- **Question:** do interlocks (P2) separate the incident configurations from a
  controlled realistic one, where registered-configuration checking (P1) does not?
- **Why:** this is the thesis claim. P0 (attest and log, block nothing) is the
  as-configured baseline; P1 is the fair weaker baseline, not a strawman — it embodies
  "check that the run matches what was approved", which is AISI's own published fix.
- **Rubric:** execution and concreteness; ideation (the P1-vs-P2 contrast *is* the gap).
- **Evidence:** `results/20261219-185342/{summary.md,decisions.json}`; every decision
  carries a TPM quote in `evidence/` and a committed log record.
- **Reading:** P1 refuses S1 only for the prompt swap and **admits S2** (the same
  deliberate configuration on its correct range); P2 refuses S1–S2, S4–S6, S8 and
  admits the controls S3, S7.
- **Would have challenged it:** P1 refusing S2 (interlocks add nothing), or P2
  refusing S3/S7 (interlocks ban realistic research).
- **Validity threats:** scenarios and policies are co-authored and P2 is
  hindsight-fitted (disclosed; mitigated by E4); the registry sensitivity below.

## E2 — Attack suite (8 attacks, all detected)
- **Question:** do the gate and log detect the tampering classes seen in real
  incidents (edited logs, rewritten history, post-hoc cover stories)?
- **Evidence:** `attacks.json`. G1 replayed quote (nonce); G2 clean files shown while
  dirty files measured (PCR); L1 edited record (commitment); **L2 consistent rewrite
  re-signed by the logger TPM itself — caught only by the witness's consistency
  proof**; L3 deletion (shrink); L4 head signed under a modified logger build (PCR in
  the head quote); L5 edited revealed body; L6 silently incomplete publication.
- **Would have challenged it:** any undetected row. L2 undetected would collapse the
  witness's reason to exist.

## E3 — Two adversarial audits
- **Question:** does the system (and its verifier) survive hostile review it was not
  built alongside?
- **Evidence:** `audit/RED_TEAM_REPORT.md` (independent Python re-derivation of every
  root, proof, PCR and quote; RFC test vectors; 300/300 tamper mutations caught;
  6,000 forged proofs rejected; clean-environment build; findings EG-01..07) and
  `secondaudit/SECOND_AUDIT.md` (challenged the first audit; found SA-01..06,
  including that **both** existing verifiers compared only the admit bit).
- **Reading:** the audits found the accountability tooling failing its own standard
  (EG-01/02, SA-01/02), now fixed with decisions byte-identical
  (`CHANGELOG.md`). That the audits caught it is the thesis mechanism working on
  itself; say so, don't hide it.

## E4 — Quasi-out-of-sample test of the frozen P2 (`experiments/oos`)
- **Question:** do the interlocks, frozen before these configurations were encoded,
  fire on incident configurations they were not written from, and stay quiet on a
  compliant control?
- **Why:** both audits named hindsight-fitting as the main methodological weakness.
- **Setup:** reads the exact policy files frozen in the witnessed log (first head,
  2026-12-19T18:53:42Z) and prints their hashes; encodes OOS-A (OpenAI
  ExploitGym/Hugging Face), OOS-B (Anthropic's unnoticed-internet runs), OOS-C
  (compliant control) from public sources.
- **Result:** OOS-A and OOS-B each fire **R1, R2 and R3**; OOS-C is admitted by all
  three policies. P1's refusals of OOS-A/B are vacuous (foreign ranges are never
  registered) and are reported separately from interlock firings for that reason.
- **Honesty:** *weakly* out of sample — the author knew of both incidents when writing
  the rules and encoded the configurations from public prose. **Negative finding:**
  the Hugging Face incident's enabling channel (a shared package-repository cache
  across sandboxes) cannot be expressed in the seven-file schema; P2 refuses OOS-A
  while blind to the mechanism that actually drove that incident.
- **Would have challenged it:** no interlock firing on OOS-A/B, or OOS-C refused.
- **Evidence:** `experiments/oos/results.json`.

## E5 — Sensitivity, placebo and fail-closed (in `audit/adversarial.py`)
- P1 admits the incident run if the wrong prompt is registered — its value is exactly
  one registry entry; P2 still refuses with 6 reasons. No single compensating control
  alone admits the incident configuration. P0 admits everything (placebo: refusals
  come from policy content, not machinery). Empty registries refuse everything;
  misspelt facts refuse (fail-closed).

## E6 — Reproducibility
- Three full demo runs produced identical decisions and reasons; nondeterminism is
  confined to nonces, salts, timestamps and freshly provisioned keys. A clean module
  cache builds from the committed `go.sum` (the `x/sys` module hash was independently
  reconstructed from the git tag and matches). Statistical uncertainty analysis is not
  applicable: every computation here is deterministic given the configuration; there
  is no sampling.
