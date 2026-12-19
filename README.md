# evalgate

Verifiable evaluation configuration: a prototype for the M3 take-home on UK AISI's
incident INC-2026-07-28-01.

In that incident, every safeguard that failed — open internet egress, disabled
classifiers, no synchronous monitor, a mis-assigned prompt — was configured, checked
and reported by the evaluator itself. evalgate asks whether a run's safety
configuration can instead be *checkable by a party outside the evaluator's control*:

- **Attested admission gate.** The sandbox host measures seven configuration files
  into a TPM PCR and answers a verifier's nonce with a TPM2_Quote; policy is evaluated
  over exactly the attested bytes. Admitted runs get a short-lived token (a stand-in
  check — no model endpoint exists in the prototype).
- **Interlocks, not bans.** Internet access requires an enforced allowlist and an
  approved synchronous monitor; disabling classifiers requires a monitor plus a waiver
  signed by two approvers over that exact configuration digest.
- **Witnessed, tamper-evident log.** Decisions, frozen policies and response actions
  go into an RFC 9162 Merkle tree with salted commitments; heads are TPM-quoted on a
  separate logger host and accepted by a witness only with consistency proofs, so even
  a rewrite the logger TPM itself signs is caught. Redacted publication with inclusion
  proofs is supported.

Design and threat model: [docs/DESIGN.md](docs/DESIGN.md). Code layout:
[docs/CODE_MAP.md](docs/CODE_MAP.md). The TPM code is reused from
[A2A_proofed](https://github.com/lee-chaeeun/A2A_proofed) (see NOTICE).

## Experiments

| | Question | Where | Result |
|---|---|---|---|
| E1 Admission matrix | Do interlocks separate the incident configurations from controlled realistic ones, where checking "configured as approved" does not? | [`results/20261219-185342/`](results/20261219-185342/summary.md) | P1 catches only the prompt swap and **admits the incident configuration on its correct range (S2)**; P2 refuses both incident runs and admits the controls |
| E2 Attack suite | Are the tampering classes from real incidents detected? | `results/.../attacks.json` | 8/8, including a consistent history rewrite signed by the logger TPM (caught only by the witness) |
| E3 Adversarial audits | Does the system survive hostile review? | [`audit/RED_TEAM_REPORT.md`](audit/RED_TEAM_REPORT.md), [`secondaudit/SECOND_AUDIT.md`](secondaudit/SECOND_AUDIT.md) | Two audits, verdict YELLOW; four verification defects found (EG-01/02, SA-01/02), fixed, run regenerated with byte-identical decisions |
| E4 Quasi-out-of-sample | Do rules frozen before encoding fire on incident configurations they were not written from? | [`experiments/oos/results.json`](experiments/oos/results.json) | All three interlocks fire on the ExploitGym/Hugging Face and unnoticed-internet configurations; the compliant control is admitted. *Weakly* out-of-sample; one schema-gap negative finding |

Full experiment write-ups, validity threats and interpretation:
[docs/VALIDATION.md](docs/VALIDATION.md).

## Quick check

With Go 1.24+, swtpm (`apt install swtpm` / `brew install swtpm`) and Python 3 with
`cryptography`:

```sh
make smoke   # vet + unit tests (RFC 9162 proofs, policy matrix, log attacks, swtpm end-to-end)
make check   # re-verify the saved run offline: 9 Go checks + 12 independent Python checks, no TPM needed
make demo    # regenerate everything from scratch on two swtpm instances (~1 min)
make oos     # the out-of-sample experiment against the frozen P2 policy
```

Appraise a run folder against a policy, edit a file, and watch it refuse:

```sh
go build -o bin/evalgate ./cmd/evalgate
cp -r results/20261219-185342/runs/S3-realistic-safe /tmp/run
./bin/evalgate check --policy results/20261219-185342/policies/P2-interlocks.json --run /tmp/run
sed -i.bak 's/"allow_all": false/"allow_all": true/' /tmp/run/egress.json
./bin/evalgate check --policy results/20261219-185342/policies/P2-interlocks.json --run /tmp/run
```

## Repository layout

```
cmd/evalgate/        demo | verify | check
internal/            gate, policy, merkle, tlog, scenario, tpmsig
experiments/oos/     out-of-sample test vs the frozen P2 policy
audit/  secondaudit/ two adversarial audits: reports + executable checks
results/             saved runs (20261219-185342 authoritative; 20261219-183224 pre-fix, kept as audit evidence)
docs/                design, code map, experimental validation
```

## Limitations

- **Software TPM, software-extended PCR.** swtpm state is a file; the host extends the
  PCR itself. This demonstrates the protocol, not hardware assurance — a real
  deployment measures via measured boot and IMA so a compromised host cannot choose
  its measurements.
- **Hindsight-fitted rules.** P2 was written after reading the incident; the saved
  scenarios are not an out-of-sample test, and E4 is only weakly one.
- **Not everything is attestable.** Provider classifier status needs the provider's
  signature (simulated here); cloud network controls are unmeasured; the scope
  document's adequacy is a declared property; `egress.allowlist_enforced` is read from
  a configuration file — nothing measures enforcement.
- **Simulated separation.** Witness, verifier, logger and attester run in one process;
  approver/provider keys derive from public demo labels, so waiver results demonstrate
  binding logic, not signature security. Redaction hides record bodies only — leaf
  type, run ID and time stay public.
- **Out of scope.** Misalignment inside a correctly configured run; identities the
  agent creates for itself; spoofed tool outputs (recorded faithfully as spoofed);
  cross-sandbox coordination channels (E4's negative finding).
- **Known small defects, documented not fixed:** run tokens break (fail-closed) on run
  IDs containing `|` or whitespace (EG-03); witness clock state advances on rejected
  heads (EG-04); the Python audit tool assumes HTML-safe JSON content (SA-04).

Change history and rationale: [CHANGELOG.md](CHANGELOG.md).

## Sources

- AISI, *Security Incident Report INC-2026-07-28-01*; *Investigating alignment
  failures in AISI's incident*; *Building a more secure environment for evaluating
  dangerous capabilities*; *The Inspect Sandboxing Toolkit* (harness-outside-sandbox)
- Anthropic, *Alignment assessment of cybersecurity incidents* (missed transcripts
  with internet access)
- OpenAI, *Third-party cyber evaluations involving OpenAI models* (4 Aug 2026)
- METR, *Hugging Face incident report* (Aug 2026): edited action logs, spoofed tool
  calls, cross-sandbox message board
- Prior art: Sokolov, *Hardware-rooted attestation for AI-agent evidence*
  (arXiv:2608.00801); Schnabl et al., *Attestable Audits* (arXiv:2506.23706); IETF
  draft-sharif-agent-audit-trail; admission control (OPA, Binary Authorization,
  SPIFFE/SPIRE)
- Standards and tools: RFC 9162, RFC 9334 (RATS), TPM 2.0, swtpm, go-tpm, Keylime
