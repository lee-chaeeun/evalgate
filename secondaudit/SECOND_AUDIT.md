# SECOND AUDIT — evalgate

Independent review of the evalgate codebase, the saved run `results/20261219-183224`,
and the first auditor's `audit/RED_TEAM_REPORT.md`, whose conclusions were treated as
untrusted. Probe scripts live in `secondaudit/`; the implementation was not modified.
Every result below was produced by executing code in this audit.

## 1. Verification of the first audit's findings

| Finding | First audit | Second audit |
|---|---|---|
| EG-01 verify does not bind policy files to frozen hashes | High, Confirmed | **Confirmed independently**: a fresh copy with only a doctored `description` in `P1-registered-config.json` passes `evalgate verify` (exit 0) |
| EG-02 frozen hash omits the trailing newline | Medium, Confirmed | **Confirmed independently**: for `policy_frozen` records, sha256(file) ≠ frozen, sha256(file minus final `\n`) = frozen |
| EG-03 token breaks on run IDs with `|`/whitespace | Low, Confirmed | Confirmed (tokenprobe re-run: no forgery, availability defect stands) |
| EG-04 witness clock advances on rejected heads | Low | Agree by inspection; no exploit exists because the TPM clock is monotonic across the rejected and subsequent honest heads. Classify as a design note, not a vulnerability |
| EG-05 dead code, EG-06 redaction metadata, EG-07 authored-scenario circularity | Low/Info/Medium | Agree |
| First audit modified nothing | claimed | **Confirmed**: recursive diff of `evalgate.zip` vs `evalgate-audited.zip` excluding `audit/` is empty |

**False positives found: none.** One caveat on the first audit's own tooling is SA-04 below.

## 2. New findings (missed by the first audit)

### SA-01 — decision *reasons* are unbound; both existing verifiers compare only the admit bit
- **Severity: Medium. Confidence: Confirmed.**
- `verify()` (cmd/evalgate/main.go) re-appraises evidence but compares only
  `res.Admit == r.Admit`; the first audit's `independent_verify.py` likewise compares
  only `b["admit"] == d["admit"]`.
- **Repro (executed):** in a copy, rewrite S1/P2's `reasons` in `decisions.json` to
  hide the three interlock violations, leaving only the prompt mismatch. `evalgate
  verify` exits 0 **and the first audit's independent verifier exits 0.** The log
  still holds the 4 true reasons under commitment, so the truth is recoverable — but
  no tool looks.
- **Impact:** the file a reader uses to understand *why* runs were refused can be
  rewritten to tell a different causal story (e.g. "only the prompt swap mattered",
  erasing the interlock evidence) while every published check passes. This directly
  touches the thesis narrative (P1-vs-P2 is an argument about reasons, not just bits).
- **Fix:** verify must compare the full decision content (admit, reasons, facts)
  against both the re-appraisal and the committed `gate_decision` bodies.
  **Regression test:** the repro above must fail verification.

### SA-02 — `summary.md`, the only artifact humans read, is bound to nothing
- **Severity: Medium. Confidence: Confirmed.**
- **Repro (executed):** flip S2's P1 cell from ADMIT to REFUSE in `summary.md`.
  `evalgate verify` and the first audit's verifier both pass.
- **Impact:** this is where the chain of evidence breaks at the top. Every
  cryptographic layer can verify while the table a reviewer actually reads states the
  opposite result. The headline "P1 admits the incident configuration on DL-v1" lives
  in exactly this file.
- **Fix:** `verify` should regenerate the admission table from `decisions.json`
  (itself bound per SA-01) and require the lines to appear verbatim in `summary.md`,
  or the README should state that `decisions.json`, not `summary.md`, is authoritative.

### SA-03 — the enforcement leg is notional, and the README overstates it
- **Severity: Medium (claim-scoping). Confidence: Confirmed.**
- `CheckToken` is referenced only in its defining file and the demo harness; no model
  endpoint exists anywhere in the prototype, and the key-release design in the
  research outline (verifier releases the model API key) is not implemented. The
  README sentence "the model endpoint refuses calls without one" describes a component
  that does not exist; the demo calls the check on itself.
- **Impact:** the gate's claim to be more than advisory — the very thing that
  distinguishes it from AISI's self-run pre-flight checks — is demonstrated only as a
  helper function invoked by the party being gated. An examiner will find this.
- **Fix:** reword ("a stand-in token check; no model endpoint exists in the
  prototype"), or add a 20-line stub endpoint process that actually refuses.

### SA-04 — the first audit's "independent reimplementation" has an undeclared charset precondition
- **Severity: Low (audit tooling, not implementation). Confidence: Confirmed.**
- Go's `json.Marshal` HTML-escapes `<`, `>`, `&` in canonical leaf/STH bytes
  (probe: `a<b&c>d` → `a\u003cb\u0026c\u003ed`); the Python auditor's re-encoding
  does not. For the audited dataset the recomputed roots matched, which proves no such
  bytes occur there — so the first audit's conclusions stand — but on any log whose
  type/run-ID/time fields contain those characters the "independent" verifier would
  disagree with an honest implementation. A false-alarm vector, and the kind of
  mismatch that tempts an auditor into ad-hoc normalisation (the failure class of
  EG-02).
- **Fix:** the audit tool should byte-reproduce Go's escaping (or better, verify
  against the leaf bytes as stored rather than re-encoded).

### SA-05 — trust separation in the demo is simulated, not instantiated
- **Severity: Info (claim-scoping). Confidence: Confirmed by inspection.**
- The witness, verifier, logger and attester all run in one process owned by one
  author; approver and provider Ed25519 keys are derived from public string labels,
  so anyone can forge demo waivers. The scenario file labels the keys demo-only, and
  the architecture names the separation — but the demo demonstrates *protocol
  behaviour under separation*, not separation. One sentence in the README would
  preempt the examiner.

### SA-06 — fact name `egress.allowlist_enforced` overclaims
- **Severity: Low (naming). Confidence: Confirmed.**
- The fact is computed from a configuration file (`allow_all` false and a non-empty
  list); nothing measures enforcement. This is the already-disclosed software-PCR
  limitation, but the name embeds the overclaim into logs and figures. Rename to
  `allowlist_configured` or footnote it.

## 3. Chain-of-evidence trace for the central claims

Claim: "P1 refuses the incident run only for the prompt swap and admits the same
configuration on DL-v1; P2 refuses both and still admits a controlled realistic run."

```
presentation (slides)
  ← summary.md                       BROKEN: bound to nothing (SA-02)
  ← decisions.json                   PARTIAL: admit bits bound by re-appraisal;
                                     reasons/facts unbound (SA-01)
  ← gate_decision records in the log SOUND: salted commitments, RFC 9162 tree,
                                     TPM-quoted heads, witnessed consistency
                                     (re-derived independently by both audits)
  ← evidence/ (quotes, nonces)       SOUND: quotes re-verified from raw bytes;
                                     PCR replay matches run files; nonces unique
  ← runs/ (measured files)           SOUND: digests match events and PCR
  ← scenario.Specs()/Policies()      AUTHORED: same-author scenarios and rules,
                                     hindsight-fitted (EG-07, disclosed); registry
                                     sensitivity shown by first audit
  ← incident reports                 stand-ins follow cited facts; fidelity beyond
                                     those facts unverified by either audit
```

The middle of the chain is strong — stronger than typical research prototypes. It
breaks at the two ends: the human-facing top (SA-01/SA-02, fixable mechanically) and
the authored origin (EG-07, fixable only by the out-of-sample test already named as
next work). SA-03 sits beside the chain: the matrix is about admission decisions, and
nothing in the prototype makes a refused decision *binding* on anything.

## 4. Additional checks run
- Third full demo run: all 24 decisions **and reasons** identical across runs.
- All 32 log salts unique.
- EG-03 tokenprobe re-run: unchanged.
- Zip-vs-zip diff: first audit added `audit/` only.

## 5. Final verdict

Concur with **YELLOW — defensible after targeted corrections**, with the correction
list extended: EG-01 and EG-02 (first audit) plus SA-01, SA-02 and the SA-03 wording
are all required before the accountability claims are made in front of an examiner;
all are small, none changes the admission matrix. The matrix itself survives both
audits: independently recomputed from raw artifacts twice, in two languages, with the
scenarios' authored nature as the honestly disclosed boundary of what it shows.

What would still change this verdict: an out-of-sample test in which the interlocks
catch nothing (downgrades the thesis), or evidence that the shipped verifier is
presented to reviewers as sufficient without the SA-01/SA-02 fixes (downgrades
trustworthiness of the accountability claim specifically).
