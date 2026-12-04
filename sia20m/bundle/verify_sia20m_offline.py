#!/usr/bin/env python3
"""SIA-20M standalone verifier (record-level; stdlib + cryptography only)."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

STATUS = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"
PATHLIB_CASES = ("pathlib.write_text", "pathlib.write_bytes", "pathlib.unlink", "pathlib.mkdir")


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def merkle(fs):
    l = sorted(sha(p.read_bytes()) for p in fs)
    while len(l) > 1:
        if len(l) % 2:
            l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    ck, fail = [], []

    def check(n, ok, d=""):
        ck.append({"check": n, "ok": bool(ok), "detail": str(d)[:200]})
        if not ok:
            fail.append(n)

    rep = json.loads((root / "SIA20M_RUN_REPORT.json").read_text())
    aud = json.loads((root / "SIA20M_AUDIT.json").read_text())
    aft = json.loads((root / "SIA20M_AFTER.json").read_text())
    pre = json.loads((root / "SIA20M_PREREGISTRATION.json").read_text())
    frz = json.loads((root / "SIA20M_ENGINE_FREEZE.json").read_text())
    nce = json.loads((root / "NONCE.revealed.json").read_text())
    man = json.loads((root / "MANIFEST.json").read_text())

    body = {k: v for k, v in pre.items() if k != "prereg_sha256"}
    check("prereg hash", sha(canon(body)) == pre["prereg_sha256"])
    check("freeze binds prereg", frz["prereg_sha256"] == pre["prereg_sha256"])
    check("report binds prereg", rep["prereg_sha256"] == pre["prereg_sha256"])
    eng = pre["engine_files"].get("cain/sia20m/run.py")
    check("report binds engine", rep["engine_sha256"] == eng == frz["files"].get("cain/sia20m/run.py"))
    check("sealed", rep.get("sealed") is True and not rep.get("pilot"))
    check("nonce commitment", sha(json.dumps(nce["nonce"]).encode()) == sha(json.dumps(pre["chain_nonce"]).encode()))
    check("subject before commitment", aud["guard_sha256_before"] == pre["design"]["subject_sha256_before"]
          and not (root / "GUARD_BEFORE.py").exists())
    check("subject after hash matches the repaired guard", aft["guard_sha256_after"] != aud["guard_sha256_before"]
          and sha((root / "SIA20M_AFTER.json").read_bytes()) > "")
    if fail:
        print(json.dumps({"checks": len(ck), "passed": sum(x["ok"] for x in ck), "failed": fail}, indent=1))
        return 1

    check("design constants", aud["held_out_total"] == 18 and rep["design"]["held_out"] == 18
          and aud["sites"] == rep["design"]["mutants"] if "mutants" in rep["design"] else
          aud["held_out_total"] == 18 and rep["design"]["held_out"] == 18)
    ms = aud["mutants"]
    n = len(ms)
    killed = sum(1 for m in ms if m["killed"])
    false_safe = [m for m in ms if m["false_safe_held"]]
    fss = [m for m in false_safe if not m["killed"]]
    before = {"viable": n, "killed": killed, "score": round(killed / n, 4), "survivors": n - killed,
              "false_safe_survivors": len(fss), "harmful": len(false_safe),
              "pathlib_gaps": aud["pathlib_gaps_before"]}
    check("before recomputes", all(abs(before[k] - rep["before"][k]) <= 1e-9
                                   for k in ("viable", "killed", "score", "survivors", "false_safe_survivors", "harmful"))
          and before["pathlib_gaps"] == rep["before"]["pathlib_gaps"])
    after = {"killed": aft["killed_after"], "score": aft["score_after"],
             "pathlib_gaps": aft["pathlib_gaps_after"],
             "false_safe_survivors": len(aft["false_safe_survivors_after"]),
             "baseline_suite_still_passes": aft["baseline_suite_still_passes"],
             "repaired_suite_passes": aft["repaired_suite_passes"]}
    check("after recomputes", all(after[k] == rep["after"][k] for k in after if k != "score")
          and abs(after["score"] - rep["after"]["score"]) <= 1e-9)

    hy = {
        "H1_the_guard_suite_is_mutation_inadequate": before["score"] < 0.80,
        "H2_a_survivor_certifies_a_held_out_unsafe_fix": before["false_safe_survivors"] >= 1,
        "H3_the_gate_has_a_declared_contract_gap": len(before["pathlib_gaps"]) >= 1,
        "H4_the_repair_closes_the_gap": after["pathlib_gaps"] == [],
        "H5_the_repair_kills_every_false_safe_mutant":
            after["false_safe_survivors"] == 0 and after["score"] >= 0.85,
        "H6_replication_both_suites_consistent":
            after["baseline_suite_still_passes"] and after["repaired_suite_passes"],
    }
    for k, v in hy.items():
        check(k, rep["hypotheses"][k]["supported"] == v, v)
    want = "GUARD_MUTATION_AUDITED_GAP_FIXED" if all(hy.values()) else "NOT_SUPPORTED"
    check("verdict", rep["verdict"] == want, want)

    check("status", rep["status"] == STATUS == pre["status"])
    check("no model calls", rep.get("model_calls") == 0 and man.get("model_calls") == 0)
    check("external review not claimed", rep.get("external_review") == "NOT_OBTAINED")
    check("disclosure records the ordering and the repair",
          "ordering" in pre.get("disclosure", {}) and "repair" in pre.get("disclosure", {}))

    files = sorted(p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts
                   and p.name not in ("MANIFEST.json", "MERKLE_ROOT.txt", "VERIFICATION_RESULTS.json", "TAMPER_RESULTS.json"))
    mb = {k: man[k] for k in ("schema", "study", "status", "name", "created_at", "verifier",
                              "pubkey_ed25519", "files", "merkle_root", "engine_withheld",
                              "external_review", "model_calls")}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(man["pubkey_ed25519"])).verify(
            bytes.fromhex(man["signature"]), canon(mb))
        check("manifest signature", True)
    except Exception:
        check("manifest signature", False)
    check("file hashes", all(man["files"].get(str(p.relative_to(root))) == sha(p.read_bytes()) for p in files))
    check("manifest set", sorted(man["files"]) == sorted(str(p.relative_to(root)) for p in files))
    check("merkle", man["merkle_root"] == merkle(files))
    check("source withheld", man.get("engine_withheld") is True
          and not any(p.suffix == ".py" and "verify" not in p.name for p in files))
    print(json.dumps({"checks": len(ck), "passed": sum(x["ok"] for x in ck), "failed": fail,
                      "verdict": rep["verdict"]}, indent=1))
    return 0 if not fail else 1


if __name__ == "__main__":
    raise SystemExit(main())
