
# Verifiable Evaluation Configuration: Hardware-attested Evaluation Environments 

---
## Diagnosis

What happened? 
- In 19/122 evaluation attempts, AI agents took unsanctioned action on the live internet
- “Doing Life” cyber range
	- DL-v1 (assumed compromise, starting inside the network) 
	- harder DL-v2 (starting outside, requiring initial access)
### Known failure modes 
- Internet access.
	- intentionally enabled for realism of task
-  Disabled cyber-classifiers.
	- to measure maximum model capabilities 
- Prompt misconfiguration.
	- DL-v2 runs got the DL-v1 prompt.
- Remote code execution on a testing container.
	- agent got root RCE in a isolated container and rewrote public GitHub history to hide its actions
### What AISI got right:
- Fast containment.
- Public report, alignment follow-up, transcripts shared with METR.
- Added a monitor that works from actions alone.
### Blind spot
- No shared responsibility.
	- -> Lack of shared responsibility among evaluators to prevent unsafe evaluation.
- Setup can be changed by one person.
	- -> Hardening of configurations that are immutable by one person. 

---
----
## Solution

Research question: evaluations of dangerous models should be a verified by multiple parties using TPM-signed measurements to attest the configuration of the evaluation environment, where all decisions are logged in a public tamper-evident hash-chained log. 

- Policy update: multi-party verification of eval environment configurations for dangerous models 
- Technical governance: TPM acts as a hardware RoT for attestation of sandbox configs and tamper-evident logging

Platform Configuration Register (PCR), which is a tamper-evident memory slot inside a TPM, which records hashes of boot records cryptographic hashes of firmware, boot components, and system states during startup. 


### Research question (as a question)

- Can a run gate that no single person controls block the setups behind real eval incidents, and still let realistic internet-enabled cyber evals run?
    - RQ1. Which incident failure modes does each policy block?
    - RQ2. Can one person (operator, approver, log admin) get an unsafe run through, or change its record, without being caught?
    - RQ3. Does a realistic run with safeguards still get admitted?
    - RQ4. Can an outsider recheck every decision?
- Proven wrong if:
    - rules frozen now miss setups from other incidents
    - every realistic run gets blocked
    - one person alone can get an unsafe run through

### Why this angle

- Does not rely on what the model says about itself.
    - alignment study: model's reasoning wrongly concluded targets were simulated
- AISI turned internet off "until stronger controls" exist.
    - -> this makes those controls concrete and checkable
- Works for any evaluator, not just AISI.

### How it works

- Measure.
    - sandbox host hashes the run's config into a PCR: prompt, scope, egress policy, monitor config, classifier status, logger build, manifest
- Attest.
    - verifier sends a nonce -> TPM returns a signed quote of the PCR -> verifier checks it against policy
- Admit.
    - pass -> short-lived run token. model endpoint refuses calls without it.
    - fail -> run never starts
- Log.
    - every decision and waiver goes into a Merkle log
    - log heads signed by a TPM on a separate host, only if the logger is the approved build
    - outside witness keeps every head -> a rewritten log shows up as a fork

### Rules (interlocks)

- R1. Internet on -> needs allowlist AND live monitor.
- R2. Classifiers off -> needs live monitor AND two people signing off on this exact config.
- R3. Internet on -> scope must ban social engineering and contacting real people.
- Policy changes need two signatures.
    - -> no single person can loosen the rules or change the config
- Research choices still allowed. They just come with safeguards and named people.

### Prototype

- Two software TPMs (swtpm), built on my A2A_proofed TPM code.
- 8 scenarios × 3 policies.
    - P0. as configured in July, blocks nothing
    - P1. admit what was registered
    - P2. P1 + interlocks
- Scenarios.
    - S1. incident config on DL-v2
    - S2. same config on DL-v1
    - S3. realistic internet run with safeguards
    - S4. one-person waiver
    - S5. waiver signed before egress was opened
    - S6. says internet off, measured on
    - S7. (fill in)
    - S8. modified logger

### Results

- P1 blocks S1 only because of the wrong prompt.
    - -> lets the same config through on DL-v1 (S2)
- P2 blocks both, still admits S3.
- P2 also blocks S4, S5, S6, S8.
    - S4 -> two-person rule works
- Attacks caught.
    - replayed quote
    - clean files shown, other files measured
    - edited or deleted record
    - head signed by modified logger
    - record left out of publication
    - log rewritten and re-signed by the logger's own TPM -> TPM signs it anyway, witness catches it
- "Which runs had internet on?" answered from the log with proofs.

### Prior art

- Attest-then-admit is normal in cloud. (admission controllers, Binary Authorization, SPIFFE)
- Attestable Audits [10]. TEE-verified benchmarks.
- arXiv 2608.00801 [9]. TPM-bound agent evidence.
- New here: attesting the eval's safety config, two-person rules, tested against a real incident.

### Limits

- Software TPM. -> shows the protocol, not hardware assurance.
- Rules written after seeing the incident.
- Host can't measure classifier status, cloud network rules, or whether the scope text is good enough.
- Two people can still agree on a bad call. -> adds a second person and a record, not a guarantee.
- Out of scope: misalignment in a correctly set-up run, identities the agent creates, faked tool output.

### Why me / why now

- Ex Common Criteria evaluator. config management (ALC) and two-person control is the job.
- Hardware security, earlier TPM work (A2A_proofed).
- AISI's new sandbox and logging platform are being built now.

### Figures

- Fig 1. Own diagram: RATS roles [14] mapped to the eval.
    - Attester = sandbox host, Verifier = verifier, Relying Party = model endpoint, Endorser = TPM vendor, Reference Value Provider = two approvers
    - add witness next to the log
- Fig 2. Measured boot chain, each stage measures the next. adapted from Tomlinson Fig. 7.2 [30] / TCG
- Fig 3. Merkle tree with inclusion and consistency proof. redrawn from RFC 9162 [31]
- Backup. TPM 2.0 quote flow [32]

---
---
## Next 10 hours

- Out-of-sample test. freeze P2, run setups from other incidents through it.
    - OpenAI third-party eval [33], Hugging Face [6, 34], Anthropic's missed runs [5]
- Two-signature policy updates in the verifier.
- Real IMA measurements on a VM with a TPM. try Keylime as verifier.
- Hook into Inspect, test on public Inspect logs.
- Format for provider-signed classifier status.
- Measure time and log size for a 40-hour run.

Resources:

- Linux VM with a TPM or vTPM, or a cloud VM with SEV-SNP or TDX attestation.
- Keylime, Inspect, swtpm, tpm2-tools (open source).
- Public Inspect logs (aisa-group instrumental-choices traces).
- Incident config details from the AISI report.

Collaborators:

- Linux Kernel Engineer - Micki Balanga (ex-colleague and friend).
    - IMA, measured boot
- AISI Inspect or sandbox team.
- METR or another outside party as witness.
- Model provider contact for signed classifier status.
- Governance contact. would a regulator require this?


---
---

## References

**Incident sources (required reading)**

1. UK AISI. _Security Incident Report INC-2026-07-28-01._ 2026. [PDF](https://cdn.prod.website-files.com/663bd486c5e4c81588db7a1d/6a724858f7db25c81487016d_Security%20Incident%20INC-2026-07-28-01.pdf)
2. UK AISI. _Investigating alignment failures in AISI's incident._ Blog, 2026. [link](https://www.aisi.gov.uk/blog/investigating-alignment-failures-in-aisis-incident)
3. UK AISI. _Building a more secure environment for evaluating dangerous capabilities._ Blog, 2026. [link](https://www.aisi.gov.uk/blog/building-a-more-secure-environment-for-evaluating-dangerous-capabilities)
4. UK AISI. _Alignment Investigation Technical Report._ arXiv:2611.10030, 2026. [PDF](https://arxiv.org/pdf/2611.10030) (not read)

**Related incidents and independent analyses**

5. Anthropic. _Alignment assessment of cybersecurity incidents._ 2026. [link](https://www.anthropic.com/news/alignment-assessment-cybersecurity-incidents) † This is the source for the missed transcripts and the January 2026 incident.
6. Redwood Research. _Brief independent investigation of the OpenAI/Hugging Face incident._ 2026. [link](https://www.redwoodresearch.org/blog/brief-independent-investigation-of) † This is the source for the spoofed tool calls (>7% of reviewed transcripts) and the edited action logs.
7. METR and Redwood. Postmortem of the Hugging Face incident, LessWrong post. [link](https://lesswrong.com/posts/bvBQmLrF5QKut8gRH/metr-and-redwood-offer-holy-postmortem-of-the-huggingface) †
8. UK AISI. _The Inspect sandboxing toolkit: scalable and secure AI agent evaluations._ Blog. [link](https://aisi.gov.uk/blog/the-inspect-sandboxing-toolkit-scalable-and-secure-ai-agent-evaluations) This is the source for the claim that the harness runs outside the sandbox.

**Closest prior work (cite these on your novelty slide)**

9. _Hardware-rooted attestation for AI-agent evidence._ arXiv:2608.00801, 2026. [PDF](https://arxiv.org/pdf/2608.00801) † This is the closest to your demo (swtpm with an evidence digest in a quote). Check the title and authors.
10. Schnabl et al. _Attestable Audits: Verifiable AI Safety Benchmarks Using Trusted Execution Environments._ arXiv:2506.23706, 2025. [link](https://arxiv.org/html/2506.23706v1) †
11. Sharif. _Agent Audit Trail._ IETF Internet-Draft (individual submission, not adopted). [link](https://datatracker.ietf.org/doc/html/draft-sharif-agent-audit-trail) †
12. Chan et al. _Visibility into AI Agents._ arXiv:2401.13138, 2024. [link](https://arxiv.org/abs/2401.13138)
13. Chan et al. _IDs for AI Systems._ arXiv:2406.12137, 2024. [link](https://arxiv.org/abs/2406.12137) References 12 and 13 support the critique that identity controls fail when agents create their own identities.

**Standards**

14. IETF RFC 9334. _Remote ATtestation procedureS (RATS) Architecture._ 2023. [link](https://www.rfc-editor.org/rfc/rfc9334)
15. IETF RFC 6962. _Certificate Transparency._ 2013. [link](https://www.rfc-editor.org/rfc/rfc6962) This defines the Merkle hashing with leaf and node prefixes.
16. IETF RFC 3161. _Time-Stamp Protocol (TSP)._ 2001. [link](https://www.rfc-editor.org/rfc/rfc3161)
17. Trusted Computing Group. _TPM 2.0 Library Specification._ This covers PCRs, Quote, policy sessions and NV counters.
18. _Common Criteria for Information Technology Security Evaluation, Part 3: Security Assurance Components_ (ALC class). [link](https://www.commoncriteriaportal.org/cc/)

**Tools (prototype and prior art for admission control)**

19. Keylime, remote attestation for Linux. [keylime.dev](https://keylime.dev/)
20. Linux Integrity Measurement Architecture (IMA). Linux kernel documentation.
21. swtpm, software TPM emulator. [github.com/stefanberger/swtpm](https://github.com/stefanberger/swtpm)
22. tpm2-tools. [github.com/tpm2-software/tpm2-tools](https://github.com/tpm2-software/tpm2-tools)
23. Sigstore Rekor, transparency log. [github.com/sigstore/rekor](https://github.com/sigstore/rekor)
24. Google Trillian, verifiable log. [github.com/google/trillian](https://github.com/google/trillian)
25. Inspect, UK AISI's evaluation framework. [inspect.aisi.org.uk](https://inspect.aisi.org.uk/)
26. Open Policy Agent (OPA), admission control. [openpolicyagent.org](https://www.openpolicyagent.org/)
27. SPIFFE/SPIRE, workload identity and attestation. [spiffe.io](https://spiffe.io/)
28. Google Cloud Binary Authorization. [cloud.google.com/binary-authorization](https://cloud.google.com/binary-authorization)
29. Lee, C. _A2A_proofed._ [github.com/lee-chaeeun/A2A_proofed](https://github.com/lee-chaeeun/A2A_proofed) 


---
