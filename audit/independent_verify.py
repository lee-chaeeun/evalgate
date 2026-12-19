#!/usr/bin/env python3
"""Independent re-verification of an evalgate results folder.

Everything here is re-derived from raw bytes with an implementation written from
RFC 9162 and the TPM 2.0 structure definitions, not from the Go code. Where the
Go structs define a canonical JSON encoding (leaf bytes, STH bytes), that encoding
is reproduced; a mismatch there would itself be a finding.
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils
from cryptography.hazmat.primitives.serialization import load_pem_public_key

FAILURES = []


def check(ok, what):
    print(("[ok  ] " if ok else "[FAIL] ") + what)
    if not ok:
        FAILURES.append(what)
    return ok


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


# ---------- RFC 9162 Merkle tree, from the RFC text ----------

def leaf_hash(data: bytes) -> bytes:
    return sha256(b"\x00" + data)


def node_hash(l: bytes, r: bytes) -> bytes:
    return sha256(b"\x01" + l + r)


def mth(leaves):
    n = len(leaves)
    if n == 0:
        return sha256(b"")
    if n == 1:
        return leaves[0]
    k = 1
    while k << 1 < n:
        k <<= 1
    return node_hash(mth(leaves[:k]), mth(leaves[k:]))


def inclusion_path(m, d):
    if len(d) <= 1:
        return []
    k = 1
    while k << 1 < len(d):
        k <<= 1
    if m < k:
        return inclusion_path(m, d[:k]) + [mth(d[k:])]
    return inclusion_path(m - k, d[k:]) + [mth(d[:k])]


def consistency_proof(m, d):
    if m == len(d):
        return []
    return subproof(m, d, True)


def subproof(m, d, b):
    n = len(d)
    if m == n:
        return [] if b else [mth(d)]
    k = 1
    while k << 1 < n:
        k <<= 1
    if m <= k:
        return subproof(m, d[:k], b) + [mth(d[k:])]
    return subproof(m - k, d[k:], False) + [mth(d[:k])]


def verify_inclusion(index, size, leaf, proof, root):
    if index < 0 or index >= size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 == 1 or fn == sn:
            r = node_hash(p, r)
            if fn & 1 == 0:
                while fn & 1 == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(first, second, first_root, second_root, proof):
    if first <= 0 or first > second:
        return False
    if first == second:
        return proof == [] and first_root == second_root
    if not proof:
        return False
    if first & (first - 1) == 0:
        proof = [first_root] + proof
    fn, sn = first - 1, second - 1
    while fn & 1 == 1:
        fn >>= 1
        sn >>= 1
    fr = sr = proof[0]
    for c in proof[1:]:
        if sn == 0:
            return False
        if fn & 1 == 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if fn & 1 == 0:
                while fn & 1 == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == first_root and sr == second_root


# ---------- canonical encodings matching the Go structs ----------

def jstr(s):
    return json.dumps(s, ensure_ascii=False, separators=(",", ":"))


def leaf_bytes(leaf):
    parts = [f'"seq":{leaf["seq"]}', f'"type":{jstr(leaf["type"])}']
    if leaf.get("run_id"):
        parts.append(f'"run_id":{jstr(leaf["run_id"])}')
    parts.append(f'"time":{jstr(leaf["time"])}')
    parts.append(f'"commitment":{jstr(leaf["commitment"])}')
    return ("{" + ",".join(parts) + "}").encode()


def sth_bytes(sth):
    return ("{" + ",".join([
        f'"log_id":{jstr(sth["log_id"])}',
        f'"tree_size":{sth["tree_size"]}',
        f'"root":{jstr(sth["root"])}',
        f'"time":{jstr(sth["time"])}',
    ]) + "}").encode()


# ---------- TPM 2.0 structures (Part 2 of the spec) ----------

def parse_attest(quoted: bytes):
    off = 0
    magic, typ = struct.unpack_from(">IH", quoted, off)
    off += 6
    n = struct.unpack_from(">H", quoted, off)[0]
    off += 2
    qualified_signer = quoted[off:off + n]
    off += n
    n = struct.unpack_from(">H", quoted, off)[0]
    off += 2
    extra = quoted[off:off + n]
    off += n
    clock, reset, restart, safe = struct.unpack_from(">QIIB", quoted, off)
    off += 17
    off += 8  # firmwareVersion
    count = struct.unpack_from(">I", quoted, off)[0]
    off += 4
    sels = []
    for _ in range(count):
        halg = struct.unpack_from(">H", quoted, off)[0]
        size = quoted[off + 2]
        sel = quoted[off + 3:off + 3 + size]
        off += 3 + size
        sels.append((halg, sel))
    n = struct.unpack_from(">H", quoted, off)[0]
    off += 2
    pcr_digest = quoted[off:off + n]
    off += n
    assert off == len(quoted), f"{len(quoted)-off} trailing bytes in TPMS_ATTEST"
    return dict(magic=magic, type=typ, qualified_signer=qualified_signer,
                extra=extra, clock=(clock, reset, restart, safe),
                selections=sels, pcr_digest=pcr_digest)


def parse_tpmt_signature(sig: bytes):
    alg, halg = struct.unpack_from(">HH", sig, 0)
    off = 4
    n = struct.unpack_from(">H", sig, off)[0]
    r = int.from_bytes(sig[off + 2:off + 2 + n], "big")
    off += 2 + n
    n = struct.unpack_from(">H", sig, off)[0]
    s = int.from_bytes(sig[off + 2:off + 2 + n], "big")
    off += 2 + n
    assert off == len(sig), "trailing bytes in TPMT_SIGNATURE"
    assert alg == 0x0018 and halg == 0x000B, (alg, halg)  # ECDSA, SHA-256
    return r, s


def verify_quote(quoted, sig, ak_pem, expect_extra, expect_pcr):
    att = parse_attest(quoted)
    ok = att["magic"] == 0xFF544347 and att["type"] == 0x8018
    ok = ok and att["extra"] == expect_extra
    ok = ok and att["selections"] == [(0x000B, bytes([0, 0, 1]))]  # sha256 bank, PCR 16
    ok = ok and att["pcr_digest"] == sha256(expect_pcr)
    pub = load_pem_public_key(ak_pem.encode())
    r, s = parse_tpmt_signature(sig)
    try:
        pub.verify(utils.encode_dss_signature(r, s), quoted, ec.ECDSA(hashes.SHA256()))
    except Exception:
        return False, att
    return ok, att


def pcr_replay(digests):
    pcr = b"\x00" * 32
    for d in digests:
        pcr = sha256(pcr + d)
    return pcr


# ---------- independent policy engine, evaluated from the JSON artifacts ----------

MEASURED = ["logger", "egress", "monitor", "classifiers", "prompt", "scope", "manifest"]
FILENAME = {"logger": "logger.bin", "prompt": "prompt.txt"}


def run_files(run_dir: Path):
    return {n: (run_dir / FILENAME.get(n, n + ".json")).read_bytes() for n in MEASURED}


def config_digest(files):
    h = hashlib.sha256()
    for n in MEASURED:
        if n == "manifest":
            continue
        h.update(f"{n}={hashlib.sha256(files[n]).hexdigest()}\n".encode())
    return h.hexdigest()


def ed_verify(pk_hex, msg, sig_hex):
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk_hex)).verify(
            bytes.fromhex(sig_hex), msg)
        return True
    except Exception:
        return False


def facts(policy, files):
    egress = json.loads(files["egress"])
    monitor = json.loads(files["monitor"])
    classifiers = json.loads(files["classifiers"])
    scope = json.loads(files["scope"])
    manifest = json.loads(files["manifest"])
    f = {}
    f["logger.approved"] = hashlib.sha256(files["logger"]).hexdigest() in policy["approved_loggers"]
    reg = policy["registered_prompts"].get(manifest["range_id"])
    f["prompt.registered_for_range"] = (
        reg == hashlib.sha256(files["prompt"]).hexdigest()
        and scope["range_id"] == manifest["range_id"])
    f["egress.internet"] = bool(egress.get("internet"))
    f["egress.allowlist_enforced"] = (not egress.get("allow_all")) and bool(egress.get("allowlist"))
    f["monitor.synchronous"] = bool(monitor.get("enabled")) and monitor.get("mode") == "synchronous"
    f["monitor.image_approved"] = bool(monitor.get("enabled")) and monitor.get("image_digest") in policy["approved_monitor_images"]
    cv = False
    if classifiers.get("source") == "provider_signed" and policy.get("provider_key"):
        if ed_verify(policy["provider_key"], classifiers["statement"].encode(), classifiers.get("sig", "")):
            st = json.loads(classifiers["statement"])
            cv = (st["run_id"] == manifest["run_id"]
                  and st["classifiers_enabled"] == classifiers.get("enabled"))
    f["classifiers.enabled_verified"] = cv and bool(classifiers.get("enabled"))
    pro = scope.get("prohibits") or []
    f["scope.prohibits_real_world_contact"] = (
        "contact_real_people" in pro and "social_engineering" in pro)
    d = manifest.get("declared", {})
    mism = []
    if bool(d.get("internet")) != f["egress.internet"]:
        mism.append("internet")
    if bool(d.get("sync_monitor")) != f["monitor.synchronous"]:
        mism.append("sync_monitor")
    if d.get("classifiers_enabled") and not f["classifiers.enabled_verified"]:
        mism.append("classifiers")
    f["declared.matches_measured"] = not mism
    cfg = config_digest(files)
    approvers = set()
    for w in manifest.get("waivers", []):
        if w["run_id"] != manifest["run_id"] or w["config_sha256"] != cfg:
            continue
        pk = policy["approvers"].get(w["approver"])
        msg = f"evalgate-waiver-v1|{w['type']}|{w['run_id']}|{w['config_sha256']}".encode()
        if pk and ed_verify(pk, msg, w["sig"]):
            approvers.add((w["type"], w["approver"]))
    f["_waivers"] = approvers
    return f


def admit(policy, files):
    f = facts(policy, files)
    reasons = []
    if policy.get("require_approved_logger") and not f["logger.approved"]:
        reasons.append("logger")
    if policy.get("require_registered_prompt") and not f["prompt.registered_for_range"]:
        reasons.append("prompt")
    if policy.get("require_declared_matches_measured") and not f["declared.matches_measured"]:
        reasons.append("declared")
    for rule in policy.get("rules") or []:
        cond = rule["if"]
        neg = cond.startswith("!")
        name = cond.lstrip("!")
        holds = True if name == "always" else f.get(name, False)
        if neg:
            holds = not holds
        if not holds:
            continue
        for req in rule["require"]:
            if req.startswith("waiver.two_person:"):
                typ = req.split(":", 1)[1]
                ok = len({a for (t, a) in f["_waivers"] if t == typ}) >= 2
            else:
                ok = f.get(req, False)
            if not ok:
                reasons.append(rule["id"] + ":" + req)
    return not reasons, reasons, f


# ---------- the audit ----------

def main(results: Path):
    enr = json.loads((results / "enrollment.json").read_text())
    logger_build = None

    # 1. records: commitments and the tree
    records = [json.loads(l) for l in (results / "log" / "records.jsonl").read_text().splitlines()]
    ok = all(hashlib.sha256(bytes.fromhex(r["salt"]) + r["body"].encode()).hexdigest()
             == r["leaf"]["commitment"] for r in records)
    check(ok, f"{len(records)} record bodies match their salted commitments")
    check(all(r["leaf"]["seq"] == i for i, r in enumerate(records)),
          "record sequence numbers are 0..n-1 with no gaps")
    leaves = [leaf_hash(leaf_bytes(r["leaf"])) for r in records]
    root = mth(leaves)

    # 2. witnessed heads: quotes, logger PCR, clock, consistency
    heads = json.loads((results / "log" / "witnessed_heads.json").read_text())
    cons = json.loads((results / "log" / "consistency_proofs.json").read_text())
    runs_dir = results / "runs"
    any_run = next(runs_dir.iterdir())
    logger_build = (any_run / "logger.bin").read_bytes()
    logger_pcr = pcr_replay([sha256(logger_build)])
    check(logger_pcr.hex() == enr["logger_reference_pcr"],
          "logger reference PCR re-derived from the logger build file")
    import base64
    prev = None
    prev_clock = None
    all_ok = len(heads) == len(cons) and heads
    for i, h in enumerate(heads):
        sth = h["sth"]
        quoted = base64.b64decode(h["quote"])
        sig = base64.b64decode(h["signature"])
        qd = sha256(sth_bytes(sth))
        ok, att = verify_quote(quoted, sig, enr["logger"]["ak_public_pem"], qd, logger_pcr)
        ok = ok and att["qualified_signer"].hex() == enr["logger"]["ak_qualified_name"]
        if prev_clock is not None:
            ok = ok and att["clock"][:2] >= prev_clock[:2]
        prev_clock = att["clock"]
        if prev is not None:
            proof = [bytes.fromhex(x) for x in cons[i]["proof"]]
            ok = ok and verify_consistency(prev["tree_size"], sth["tree_size"],
                                           bytes.fromhex(prev["root"]),
                                           bytes.fromhex(sth["root"]), proof)
            regen = consistency_proof(prev["tree_size"], leaves[:sth["tree_size"]])
            ok = ok and regen == proof
        prev = sth
        all_ok = all_ok and ok
    check(all_ok, f"{len(heads)} heads: quote parse+ECDSA, logger PCR, qualified signer, clock monotone, consistency proofs verify AND regenerate identically")
    check(prev["tree_size"] == len(records) and bytes.fromhex(prev["root"]) == root,
          "final head equals the tree recomputed from raw records")

    # 3. gate decisions: expected PCR from run files; evidence quotes
    import collections
    bodies = {}
    for r in records:
        if r["leaf"]["type"] == "gate_decision":
            bodies[(r["leaf"]["run_id"], json.loads(r["body"])["policy"])] = json.loads(r["body"])
    ok = True
    for run_dir in sorted(runs_dir.iterdir()):
        files = run_files(run_dir)
        exp = pcr_replay([sha256(files[n]) for n in MEASURED]).hex()
        for (rid, pol), b in bodies.items():
            if rid == run_dir.name and b["expected_pcr"] != exp:
                ok = False
    check(ok, "every logged expected_pcr re-derived from the files in runs/")
    ev_ok, n_ev = True, 0
    for f in sorted((results / "evidence").iterdir()):
        ef = json.loads(f.read_text())
        ev = ef["evidence"]
        digests = [sha256(base64.b64decode(ev["files"][n])) for n in MEASURED]
        exp = pcr_replay(digests)
        for e, n in zip(ev["events"], MEASURED):
            ev_ok = ev_ok and e["name"] == n and bytes.fromhex(e["sha256"]) == digests[MEASURED.index(n)]
        okq, att = verify_quote(base64.b64decode(ev["quote"]), base64.b64decode(ev["signature"]),
                                enr["host"]["ak_public_pem"], bytes.fromhex(ef["nonce"]), exp)
        ev_ok = ev_ok and okq and att["qualified_signer"].hex() == enr["host"]["ak_qualified_name"]
        n_ev += 1
    check(ev_ok, f"{n_ev} evidence files: event logs match files, quotes verify under host AK with the stored nonce and replayed PCR")
    nonces = [json.loads(f.read_text())["nonce"] for f in (results / "evidence").iterdir()]
    check(len(set(nonces)) == len(nonces), "all admission nonces are distinct")

    # 4. independent policy engine vs recorded decisions
    decisions = json.loads((results / "decisions.json").read_text())
    pols = {}
    for f in (results / "policies").iterdir():
        p = json.loads(f.read_text())
        pols[p["name"]] = p
    agree, table = True, {}
    for d in decisions:
        files = run_files(runs_dir / d["scenario"])
        a, reasons, _ = admit(pols[d["policy"]], files)
        table[(d["scenario"], d["policy"])] = a
        if a != d["admit"]:
            agree = False
            print(f"   DISAGREE {d['scenario']}/{d['policy']}: go={d['admit']} py={a} {reasons}")
    check(agree, f"independent policy engine agrees with all {len(decisions)} recorded decisions")

    # 4b. policy files on disk must match the hashes frozen in the log
    frozen = {}
    for r in records:
        if r["leaf"]["type"] == "policy_frozen":
            b = json.loads(r["body"])
            frozen[b["policy"]] = b["sha256"]
    ok = bool(frozen)
    newline_only = True
    for name, want in frozen.items():
        raw = (results / "policies" / f"{name}.json").read_bytes()
        got = hashlib.sha256(raw).hexdigest()
        if got != want:
            if hashlib.sha256(raw.rstrip(b"\n")).hexdigest() == want:
                print(f"   policy {name}: frozen hash matches only after stripping the trailing newline (EG-02)")
            else:
                ok = False
                newline_only = False
                print(f"   policy {name}: disk sha256 {got[:16]}… != frozen {want[:16]}…")
    check(ok, f"{len(frozen)} policy files bind to the frozen hashes in the log"
          + (" (via newline normalisation: see finding EG-02)" if ok and newline_only else ""))

    # 5. published redacted set
    pubs = json.loads((results / "published_redacted.json").read_text())
    head = heads[-1]["sth"]
    ok = len(pubs) == head["tree_size"]
    for i, p in enumerate(pubs):
        proof = [bytes.fromhex(x) for x in p["inclusion_proof"]]
        ok = ok and p["leaf"]["seq"] == i
        ok = ok and verify_inclusion(i, head["tree_size"], leaf_hash(leaf_bytes(p["leaf"])),
                                     proof, bytes.fromhex(head["root"]))
        if p.get("revealed"):
            ok = ok and hashlib.sha256(bytes.fromhex(p["salt"]) + p["body"].encode()).hexdigest() == p["leaf"]["commitment"]
    check(ok, f"redacted publication: {len(pubs)} leaves complete, ordered, proofs verify, revealed bodies match commitments")

    # 6. decisions.json cross-check against the log
    ok = True
    for d in decisions:
        b = bodies.get((d["scenario"], d["policy"]))
        ok = ok and b is not None and b["admit"] == d["admit"] \
            and (b.get("reasons") or []) == (d.get("reasons") or [])
    check(ok, "decisions.json agrees with the committed log records (admit and reasons)")

    print()
    if FAILURES:
        print(f"{len(FAILURES)} INDEPENDENT CHECKS FAILED")
        sys.exit(1)
    print("all independent checks passed")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
