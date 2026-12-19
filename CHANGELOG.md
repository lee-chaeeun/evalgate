# Changelog

Significant changes with their academic rationale. All dates 2026-12-19 (CET).

## Prototype built (run `results/20261219-183224`)
- Attested admission gate, interlock policies P0/P1/P2, witnessed RFC 9162 log,
  8 scenarios × 3 policies, 8 attack demonstrations, offline `verify`.
  TPM access adapted from A2A_proofed (NOTICE). Rationale: the M3 execution criterion;
  the thesis mechanism itself.

## First adversarial audit (`audit/RED_TEAM_REPORT.md`)
- Independent Python re-derivation of all artifacts; RFC test vectors; tamper and
  forged-proof fuzzing; clean-environment build; findings EG-01..07.
  Verdict YELLOW. Rationale: results must not grade themselves.

## Second adversarial audit (`secondaudit/SECOND_AUDIT.md`)
- Treated the first audit as untrusted; confirmed EG-01/02, no false positives; new
  findings SA-01..06 (decision reasons and summary unbound, enforcement notional,
  audit-tool escaping precondition, simulated separation, fact naming). Verdict
  concurs YELLOW.

## Remediation (run `results/20261219-185342`, authoritative)
- EG-02: frozen policy hashes now cover the exact file bytes. EG-01: `verify` binds
  policy files to the frozen hashes. SA-01: `verify` compares admit AND reasons
  against re-appraisal and the committed log. SA-02: `verify` checks `summary.md`'s
  table against `decisions.json`. SA-03: README enforcement wording corrected.
- Saved run regenerated; **all 24 decisions and reasons byte-identical** to the
  pre-fix run (the fixes touch verification, not evaluation). The pre-fix run is kept
  as evidence of EG-01/02. Rationale: the audits' P0/P1 items; honesty of the
  accountability claim.

## Out-of-sample experiment (`experiments/oos`)
- Frozen P2 (hashes printed from the witnessed log's policy files) evaluated against
  the ExploitGym/Hugging Face configuration, Anthropic's unnoticed-internet runs, and
  a compliant control. Interlocks fire on both incident configs (R1,R2,R3); control
  admitted. Recorded as *weakly* out-of-sample, with the schema-gap negative finding
  (cross-sandbox coordination channels inexpressible). Rationale: both audits' top
  methodological ask (EG-07).

## Repository restructure (this revision)
- `docs/` set and CHANGELOG added on the A2A_proofed pattern; README rewritten;
  `make check` (re-verify the saved run, no TPM) and `make oos` targets; dead TPM
  functions pruned per EG-05 (~130 lines: `SignWithTicket`, `CreateTransientAK`,
  `Flush`, `CloneState`, `Transport`), NOTICE updated. No evidence deleted; audit
  folders and both saved runs kept verbatim. Verified: full test suite, `make check`,
  both audit suites, and a fresh demo with identical decisions after the prune.

## Cleanup (same day)
- Submission-prep documents (rubric traceability, gap analysis, writing guide,
  assessment, integration notes) moved out of the repository; they are personal
  preparation material, not research documentation. docs/ keeps DESIGN, CODE_MAP and
  VALIDATION (renamed from EXPERIMENTAL_VALIDATION). No code changes.
