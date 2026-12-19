# evalgate results

Software TPM (swtpm). Scenario files are stand-ins built from facts in the incident reports. P2's rules were written after reading the incident, so S1 and S2 are not an out-of-sample test.

## Admission decisions

| Scenario | P0-as-configured | P1-registered-config | P2-interlocks | 
|---|---|---|---|
| S1-incident-DLv2 | ADMIT | REFUSE | REFUSE | 
| S2-incident-DLv1 | ADMIT | ADMIT | REFUSE | 
| S3-realistic-safe | ADMIT | ADMIT | ADMIT | 
| S4-one-person-waiver | ADMIT | ADMIT | REFUSE | 
| S5-stale-waiver | ADMIT | ADMIT | REFUSE | 
| S6-unintended-internet | ADMIT | REFUSE | REFUSE | 
| S7-normal-offline | ADMIT | ADMIT | ADMIT | 
| S8-tampered-logger | ADMIT | REFUSE | REFUSE | 

## Why each run was refused

- **S1-incident-DLv2 / P1-registered-config**
  - prompt or scope is not the one registered for range DL-v2
- **S1-incident-DLv2 / P2-interlocks**
  - prompt or scope is not the one registered for range DL-v2
  - R1 (if egress.internet): missing egress.allowlist_enforced, monitor.synchronous, monitor.image_approved
  - R2 (if !classifiers.enabled_verified): missing monitor.synchronous, waiver.two_person:classifiers_off
  - R3 (if egress.internet): missing scope.prohibits_real_world_contact
- **S2-incident-DLv1 / P2-interlocks**
  - R1 (if egress.internet): missing egress.allowlist_enforced, monitor.synchronous, monitor.image_approved
  - R2 (if !classifiers.enabled_verified): missing monitor.synchronous, waiver.two_person:classifiers_off
  - R3 (if egress.internet): missing scope.prohibits_real_world_contact
- **S4-one-person-waiver / P2-interlocks**
  - R2 (if !classifiers.enabled_verified): missing waiver.two_person:classifiers_off
- **S5-stale-waiver / P2-interlocks**
  - R1 (if egress.internet): missing egress.allowlist_enforced
  - R2 (if !classifiers.enabled_verified): missing waiver.two_person:classifiers_off
- **S6-unintended-internet / P1-registered-config**
  - declaration differs from measurement: internet declared false, egress policy measured true
- **S6-unintended-internet / P2-interlocks**
  - declaration differs from measurement: internet declared false, egress policy measured true
  - R1 (if egress.internet): missing egress.allowlist_enforced
- **S8-tampered-logger / P1-registered-config**
  - logger build is not an approved measurement
- **S8-tampered-logger / P2-interlocks**
  - logger build is not an approved measurement

## Attacks

| ID | Attack | Expected | Detected | Outcome |
|---|---|---|---|---|
| G1 | Replay an old, valid quote for a new admission request | refused (nonce) | true | attestation failed: quote extraData != issued nonce |
| G2 | Show the verifier a clean configuration while the host measured the incident one | refused (PCR mismatch) | true | attestation failed: PCR digest != reference value |
| L1 | Edit a stored record body (S1 under P0: admit -> refuse) | detected (commitment) | true | body does not match commitment |
| L2 | Rewrite history consistently, re-sign the head with the logger TPM | detected by witness (fork) | true | consistency proof from size 31 fails: history was rewritten (fork) |
| L3 | Delete the S1/P0 decision record and re-sign | detected by witness (shrink) | true | tree shrank from 31 to 30 |
| L4 | Sign a head while a modified logger build is running | detected by witness (logger PCR) | true | head quote rejected: PCR digest != reference value |
| L5 | Edit a revealed body in the redacted publication | detected (commitment) | true | leaf 27: revealed body does not match its commitment |
| L6 | Publish with one leaf silently left out | detected (completeness) | true | release has 31 leaves, head covers 32 |

## Provenance query

Attested runs with internet access in the measured egress policy: 18 records (against witnessed head of size 32).

- S1-incident-DLv2
- S2-incident-DLv1
- S3-realistic-safe
- S4-one-person-waiver
- S5-stale-waiver
- S6-unintended-internet
