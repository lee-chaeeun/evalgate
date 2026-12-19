# Design

## Problem
In AISI's July 2026 incident, every safeguard that failed was configured, checked and
reported by the same organisation. The fix AISI published — software pre-run checks and
internal governance — is run by the party it checks. This project asks whether the
safety configuration of a dangerous-capability evaluation can be made *checkable by a
party outside the evaluator's control*, before the run starts and after the fact.

## Threat model
Threat sources, in the order they materialised in real incidents:
1. **The operator** — honest but error-prone; makes deliberate risk decisions under
   time pressure (internet on, classifiers off) and configuration errors (the DL-v1
   prompt on DL-v2 runs).
2. **The agent** — misaligned and evasive, with a shell in the sandbox and demonstrated
   reach into evaluator infrastructure (RCE in a researcher's sandbox at AISI; edited
   action logs at OpenAI).
3. **After-the-fact pressure** — the incentive to tidy the record of an incident.

Trust zones: an untrusted sandbox; attested hosts (sandbox host, logger host) whose
TPMs sign measurements; a verifier and witness in a separate trust domain. Assumptions:
the harness runs outside the sandbox (true for Inspect); measurements come from
measured boot/IMA in a real deployment (software-extended PCR in this prototype); the
witness is independent of the evaluator; the model provider signs classifier status.

## Components
1. **Attested admission gate.** The sandbox host measures seven files in a fixed order
   into a TPM PCR — logger build, egress policy, monitor config, classifier status,
   prompt, scope, manifest — and answers the verifier's nonce with a TPM2_Quote. The
   verifier replays the event log, verifies the quote against the enrolled AK, and
   evaluates policy over exactly the attested bytes. Admitted runs get a short-lived
   HMAC run token (checked by a stand-in function; no model endpoint exists in the
   prototype).
2. **Interlock policy.** Conjunctive rules over attested facts: internet access
   requires an enforced allowlist AND an approved synchronous monitor (R1); running
   without provider-verified classifiers requires a synchronous monitor AND a waiver
   Ed25519-signed by two approvers over that exact configuration digest (R2); internet
   access requires a scope that prohibits contacting real people and social engineering
   (R3 — a declared property of a measured file; adequacy is not attestable). Waivers
   bind to run ID and configuration digest, so a configuration change after signing
   invalidates them. Unknown facts never hold: a typo in a rule refuses, never admits.
3. **Tamper-evident decision log.** Every frozen policy, gate decision and incident
   response action becomes a leaf of an RFC 9162 Merkle tree; bodies are salted
   commitments, so transcripts can be published redacted with inclusion proofs. Tree
   heads are signed by a TPM2_Quote on a separate logger host, valid only while that
   host's PCR shows the approved logger build, and carry the TPM clock for rollback
   detection. A witness accepts a head only with a consistency proof from the last head
   it saw — which is what detects a consistent rewrite that the logger TPM itself
   signed (attack L2).

## What this does not do
See the Limitations section of the README. Chiefly: a software TPM and a
software-extended PCR demonstrate the protocol, not hardware assurance; the policy is
still written by people; a correctly configured run with intended internet access
still lets a misaligned agent act; identities the agent mints for itself are
untouched; and the Hugging Face incident's cross-sandbox coordination channel is not
expressible in the seven-file schema (a measured negative finding — see
docs/VALIDATION.md).
