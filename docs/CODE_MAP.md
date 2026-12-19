# Code map

| Path | Responsibility |
|---|---|
| `cmd/evalgate/` | `demo` (run all scenarios and attacks on two swtpm instances), `verify` (re-check a saved results folder, no TPM needed), `check` (appraise one run folder against a policy) |
| `internal/tpmsig/` | TPM access over a swtpm unix socket: AK provisioning, PCR reset/extend/read, TPM2_Quote, quote verification, TPM clock parsing. Adapted from [A2A_proofed](https://github.com/lee-chaeeun/A2A_proofed) (see NOTICE) |
| `internal/gate/` | Attester (measure files, quote a nonce), verifier (replay events, verify quote, evaluate policy over attested bytes only), run tokens |
| `internal/policy/` | Measured-file formats, attested facts, interlock rules, two-person waivers, configuration digests |
| `internal/merkle/` | RFC 9162 Merkle tree: leaf/node hashing with domain separation, inclusion and consistency proofs, verifiers |
| `internal/tlog/` | Append-only log with salted commitments, TPM-quoted signed tree heads, witness, redacted publication |
| `internal/scenario/` | The eight demo scenarios (incident-derived and controls) and three policies P0/P1/P2 |
| `experiments/oos/` | Quasi-out-of-sample test of the frozen P2 policy against two external incident configurations and a control |
| `audit/` | First adversarial audit: `RED_TEAM_REPORT.md`, independent Python verifier, adversarial test suite, token probe |
| `secondaudit/` | Second adversarial audit: `SECOND_AUDIT.md`, JSON-escaping probe |
| `results/<timestamp>/` | A saved run: decisions, evidence (quotes per decision), log records, witnessed heads, consistency proofs, redacted publication, run files, frozen policies, summary |
|  `docs/` | Design, code map, experimental validation |

Two saved runs are kept deliberately: `20261219-183224` is the pre-fix run that
exhibits audit findings EG-01/EG-02 (historical evidence); `20261219-185342` is the
authoritative post-fix run with identical decisions.
