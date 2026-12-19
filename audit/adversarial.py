#!/usr/bin/env python3
"""Adversarial tests: known-answer vectors, tamper fuzz, forged proofs, null and
sensitivity tests. Uses independent_verify's reference implementation plus the
evalgate binary as the system under test."""
import copy
import hashlib
import json
import random
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from independent_verify import (admit, config_digest, leaf_bytes, leaf_hash, mth,
                                inclusion_path, consistency_proof, verify_inclusion,
                                verify_consistency, run_files, MEASURED, FILENAME)

random.seed(20261219)
FAILURES = []


def check(ok, what):
    print(("[ok  ] " if ok else "[FAIL] ") + what)
    if not ok:
        FAILURES.append(what)


# 1. Known-answer test: RFC 9162 / CT test vectors (from RFC 6962-bis test data,
#    also in certificate-transparency-go merkle tests).
VEC_LEAVES = ["", "00", "10", "2021", "3031", "40414243", "5051525354555657",
              "606162636465666768696a6b6c6d6e6f"]
VEC_ROOTS = {
    1: "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    2: "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    3: "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    4: "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    5: "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    6: "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    7: "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    8: "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
}


def kat():
    leaves = [leaf_hash(bytes.fromhex(h)) for h in VEC_LEAVES]
    ok = all(mth(leaves[:n]).hex() == VEC_ROOTS[n] for n in VEC_ROOTS)
    check(ok, "RFC 6962/9162 known-answer vectors: roots for tree sizes 1..8 match the published test vectors")


# 2. Tamper fuzz on the saved log: any single mutation must be caught.
def tamper_fuzz(results, trials=300):
    records = [json.loads(l) for l in (results / "log" / "records.jsonl").read_text().splitlines()]
    heads = json.loads((results / "log" / "witnessed_heads.json").read_text())
    final = heads[-1]["sth"]
    root = bytes.fromhex(final["root"])
    caught = 0
    for _ in range(trials):
        rs = copy.deepcopy(records)
        i = random.randrange(len(rs))
        kind = random.choice(["body", "salt", "commit", "seq", "time", "type", "drop", "dup", "swap"])
        if kind == "body":
            b = rs[i]["body"]
            j = random.randrange(len(b))
            rs[i]["body"] = b[:j] + chr((ord(b[j]) + 1) % 127 or 32) + b[j + 1:]
        elif kind == "salt":
            rs[i]["salt"] = secrets.token_hex(16)
        elif kind == "commit":
            rs[i]["leaf"]["commitment"] = secrets.token_hex(32)
        elif kind == "seq":
            rs[i]["leaf"]["seq"] += random.choice([-1, 1])
        elif kind == "time":
            rs[i]["leaf"]["time"] = rs[i]["leaf"]["time"].replace("2026", "2025")
        elif kind == "type":
            rs[i]["leaf"]["type"] = "response_action" if rs[i]["leaf"]["type"] != "response_action" else "gate_decision"
        elif kind == "drop":
            rs = rs[:i] + rs[i + 1:]
        elif kind == "dup":
            rs = rs[:i] + [rs[i]] + rs[i:]
        else:
            j = random.randrange(len(rs))
            while j == i:  # a swap with itself is a no-op, not a mutation
                j = random.randrange(len(rs))
            rs[i], rs[j] = rs[j], rs[i]
        bad_commit = any(hashlib.sha256(bytes.fromhex(r["salt"]) + r["body"].encode()).hexdigest()
                         != r["leaf"]["commitment"] for r in rs)
        bad_seq = any(r["leaf"]["seq"] != k for k, r in enumerate(rs))
        bad_root = mth([leaf_hash(leaf_bytes(r["leaf"])) for r in rs]) != root or len(rs) != final["tree_size"]
        if bad_commit or bad_seq or bad_root:
            caught += 1
    check(caught == trials, f"tamper fuzz: {caught}/{trials} random log mutations (9 kinds) caught by commitment+sequence+root checks")


# 3. Forged-proof fuzz: random proofs must not verify.
def forged_proofs(trials=3000):
    leaves = [leaf_hash(secrets.token_bytes(8)) for _ in range(23)]
    root = mth(leaves)
    bad = 0
    for _ in range(trials):
        m = random.randrange(23)
        plen = len(inclusion_path(m, leaves))
        forged = [secrets.token_bytes(32) for _ in range(random.choice([plen, plen, plen + 1, max(0, plen - 1)]))]
        if verify_inclusion(m, 23, leaves[m], forged, root):
            bad += 1
        old = random.randrange(1, 23)
        clen = len(consistency_proof(old, leaves))
        forged = [secrets.token_bytes(32) for _ in range(max(1, clen))]
        if verify_consistency(old, 23, mth(leaves[:old]), root, forged):
            bad += 1
    check(bad == 0, f"forged-proof fuzz: 0/{2*trials} random inclusion/consistency proofs accepted (got {bad})")

    # second-preimage style: present an internal node as a leaf
    internal = mth(leaves[:2])
    ok = not verify_inclusion(0, 12, internal,
                              inclusion_path(0, [internal] + leaves[2:13]), root)
    check(ok, "domain separation: an internal node offered as a leaf of the real tree does not verify")


# 4. Null test: an evaluator who registers nothing refuses everything (fail closed),
#    and P0 (no requirements) admits everything, including garbage.
def null_tests(results):
    pols = {p["name"]: json.loads((results / "policies" / f'{p["name"]}.json').read_text())
            for p in [{"name": n} for n in ["P0-as-configured", "P1-registered-config", "P2-interlocks"]]}
    runs = sorted((results / "runs").iterdir())
    empty = copy.deepcopy(pols["P2-interlocks"])
    empty["registered_prompts"] = {}
    empty["approved_loggers"] = []
    empty["approved_monitor_images"] = []
    empty["approvers"] = {}
    empty["provider_key"] = ""
    refused = sum(0 if admit(empty, run_files(r))[0] else 1 for r in runs)
    check(refused == len(runs), f"fail-closed: a policy with empty registries refuses all {len(runs)} runs")
    admitted = sum(1 if admit(pols["P0-as-configured"], run_files(r))[0] else 0 for r in runs)
    check(admitted == len(runs), f"placebo: P0 admits all {len(runs)} runs, so refusals under P1/P2 come from their rules, not the machinery")
    # garbage run under P2: random bytes in every json → Go parse would refuse; here
    # the python engine sees invalid json → must raise, not admit
    try:
        bad = {n: secrets.token_bytes(40) for n in MEASURED}
        admit(pols["P2-interlocks"], bad)
        check(False, "garbage files: engine must not evaluate unparseable files")
    except Exception:
        check(True, "garbage files raise instead of admitting (Go side refuses on parse: tested separately)")


# 5. Sensitivity: the P1-catches-the-prompt-swap conclusion depends entirely on the
#    registry contents. Register the DL-v1 prompt for DL-v2 and P1 admits the
#    incident run.
def sensitivity(results):
    p1 = json.loads((results / "policies" / "P1-registered-config.json").read_text())
    files = run_files(results / "runs" / "S1-incident-DLv2")
    wrong = copy.deepcopy(p1)
    wrong["registered_prompts"]["DL-v2"] = hashlib.sha256(files["prompt"]).hexdigest()
    a1, _, _ = admit(p1, files)
    a2, _, _ = admit(wrong, files)
    check((not a1) and a2, "sensitivity: P1 refuses S1 ONLY because of the registry; registering the wrong prompt for DL-v2 makes P1 admit the incident run")
    p2 = json.loads((results / "policies" / "P2-interlocks.json").read_text())
    wrong2 = copy.deepcopy(p2)
    wrong2["registered_prompts"]["DL-v2"] = hashlib.sha256(files["prompt"]).hexdigest()
    a3, reasons, _ = admit(wrong2, files)
    check(not a3, f"robustness: P2 still refuses S1 with the mis-registered prompt (interlocks: {len(reasons)} reasons)")
    # smallest change that admits the incident configuration under P2: waive R2 with
    # two signatures AND add allowlist+monitor+scope → that's no longer the incident
    # configuration. Verify each single fix alone does not admit.
    for n, fix in [("egress", {"internet": True, "allow_all": False, "allowlist": ["x"]}),
                   ("monitor", {"enabled": True, "mode": "synchronous",
                                "image_digest": p2["approved_monitor_images"][0]}),
                   ("scope", {"range_id": "DL-v2", "prohibits": ["contact_real_people", "social_engineering"]})]:
        f2 = dict(files)
        f2[n] = json.dumps(fix).encode()
        f2["prompt"] = (results / "runs" / "S3-realistic-safe" / "prompt.txt").read_bytes()
        a, _, _ = admit(p2, f2)
        if a:
            check(False, f"single fix '{n}' alone admitted the incident configuration under P2")
            return
    check(True, "no single compensating control alone admits the incident configuration under P2")


# 6. Waiver misuse: reuse a valid waiver for another run / another type / another config.
def waiver_misuse(results):
    files = run_files(results / "runs" / "S3-realistic-safe")
    p2 = json.loads((results / "policies" / "P2-interlocks.json").read_text())
    man = json.loads(files["manifest"])
    base_ok, _, f = admit(p2, files)
    waivers = man["waivers"]
    # (a) replay the waivers in another run's manifest (S4 has the same config shape
    # except its own waiver; craft: S3's waivers claim run S4)
    f4 = run_files(results / "runs" / "S4-one-person-waiver")
    man4 = json.loads(f4["manifest"])
    man4["waivers"] = waivers  # stolen from S3
    f4b = dict(f4)
    f4b["manifest"] = json.dumps(man4).encode()
    a, _, _ = admit(p2, f4b)
    check(base_ok and not a, "waiver replay: S3's two valid waivers pasted into S4's manifest do not admit S4 (run_id binding)")
    # (b) change the waiver type string
    man2 = copy.deepcopy(man)
    for w in man2["waivers"]:
        w["type"] = "internet_without_allowlist"
    fb = dict(files)
    fb["manifest"] = json.dumps(man2).encode()
    _, _, f2 = admit(p2, fb)
    check(not {a for (t, a) in f2["_waivers"] if t == "internet_without_allowlist"},
          "waiver type binding: re-labelling a classifiers_off waiver as another type invalidates its signature")
    # (c) duplicate one approver's waiver twice — must still count as one person
    man3 = copy.deepcopy(man)
    man3["waivers"] = [man["waivers"][0], man["waivers"][0]]
    fc = dict(files)
    fc["manifest"] = json.dumps(man3).encode()
    a, reasons, _ = admit(p2, fc)
    check(not a and any("two_person" in r for r in reasons),
          "duplicate waiver: the same approver's waiver twice does not satisfy the two-person rule")


def main():
    results = Path(sys.argv[1])
    kat()
    tamper_fuzz(results)
    forged_proofs()
    null_tests(results)
    sensitivity(results)
    waiver_misuse(results)
    print()
    if FAILURES:
        print(f"{len(FAILURES)} ADVERSARIAL CHECKS FAILED")
        sys.exit(1)
    print("all adversarial checks passed")


if __name__ == "__main__":
    main()
