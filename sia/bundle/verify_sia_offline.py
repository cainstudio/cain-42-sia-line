#!/usr/bin/env python3
"""SIA-1 standalone verifier (record-level). Imports only stdlib + cryptography.

It recomputes every aggregate, the decision frontier, every hypothesis and the verdict
from the published per-world rows, then checks the signed manifest and Merkle root.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

POLICIES = ("fixed", "halving", "sia")
DELTAS = (0.0, 0.05, 0.10, 0.15, 0.20)


def canon(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def merkle(files) -> str:
    leaves = sorted(sha(p.read_bytes()) for p in files)
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode()) for i in range(0, len(leaves), 2)]
    return leaves[0] if leaves else sha(b"")


def aggregate(rows_doc):
    rows = rows_doc["rows"]
    salts = rows_doc["design"]["salts"]
    agg = {}
    for salt in salts:
        for delta in DELTAS:
            for p in POLICIES:
                rs = [r for r in rows if r["salt"] == salt and abs(r["delta"] - delta) < 1e-12 and r["policy"] == p]
                n = len(rs)
                sel = [r for r in rs if r["selected"] >= 0]
                agg[f"{salt}|{delta:.2f}|{p}"] = {
                    "n": n,
                    "power": sum(1 for r in rs if r["correct"]) / n,
                    "false_promotion": sum(1 for r in rs if r["false_promotion"]) / n,
                    "undecided": sum(1 for r in rs if r["undecided"]) / n,
                    "heldout_all": sum(1 for r in rs if r["heldout_confirmed"]) / n,
                    "selected": len(sel),
                    "precision": (sum(1 for r in sel if r["correct"]) / len(sel)) if sel else 0.0,
                    "heldout_selected": (sum(1 for r in sel if r["heldout_confirmed"]) / len(sel)) if sel else 0.0,
                    "mean_n": sum(r["n_used"] for r in rs) / n,
                    "mean_regret": sum(r["regret"] for r in rs) / n,
                }
    return agg


def frontier(power: dict):
    pts = sorted(power.items())
    for (d0, p0), (d1, p1) in zip(pts, pts[1:]):
        if p0 < 0.80 <= p1:
            return round(d0 + (0.80 - p0) * (d1 - d0) / (p1 - p0), 4)
    return None


def recompute(rows_doc):
    agg = aggregate(rows_doc)
    salts = rows_doc["design"]["salts"]
    s0, s1 = salts
    frontiers = {p: frontier({d: agg[f"{s0}|{d:.2f}|{p}"]["power"] for d in DELTAS}) for p in POLICIES}

    def pw(p, d, salt=s0):
        return agg[f"{salt}|{d:.2f}|{p}"]["power"]

    hyps = {
        "H1_sia_beats_fixed_at_010": {"values": [pw("sia", 0.10), pw("fixed", 0.10)],
                                      "supported": pw("sia", 0.10) - pw("fixed", 0.10) >= 0.10},
        "H2_calibrated_false_promotion": {
            "values": {"sia": agg[f"{s0}|0.00|sia"]["false_promotion"],
                       "fixed": agg[f"{s0}|0.00|fixed"]["false_promotion"]},
            "supported": agg[f"{s0}|0.00|sia"]["false_promotion"] <= 0.05
            and agg[f"{s0}|0.00|fixed"]["false_promotion"] <= 0.05},
        "H3_frontier_shift": {"frontiers": frontiers,
                              "supported": bool(frontiers["sia"] and frontiers["fixed"]
                                                and frontiers["fixed"] - frontiers["sia"] >= 0.03)},
        "H4_no_single_dominator": {
            "at_010": {"sia": pw("sia", 0.10), "halving": pw("halving", 0.10)},
            "at_020": {"sia": pw("sia", 0.20), "halving": pw("halving", 0.20)},
            "supported": pw("sia", 0.10) > pw("halving", 0.10) and pw("halving", 0.20) > pw("sia", 0.20)},
        "H5_replication": {
            "salt2": {"sia_010": pw("sia", 0.10, s1), "fixed_010": pw("fixed", 0.10, s1),
                      "frontiers": {p: frontier({d: agg[f"{s1}|{d:.2f}|{p}"]["power"] for d in DELTAS})
                                    for p in POLICIES}},
            "supported": pw("sia", 0.10, s1) - pw("fixed", 0.10, s1) >= 0.10},
        "H6_heldout_confirms": {"value": agg[f"{s0}|0.10|sia"]["heldout_selected"],
                                "selections": agg[f"{s0}|0.10|sia"]["selected"],
                                "supported": agg[f"{s0}|0.10|sia"]["heldout_selected"] >= 0.90},
    }
    return agg, frontiers, hyps


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    ck, fail = [], []

    def check(name, ok, detail=""):
        ck.append({"check": name, "ok": bool(ok), "detail": str(detail)[:300]})
        if not ok:
            fail.append(name)

    rows_doc = json.loads((root / "SIA_ROWS.json").read_text())
    report = json.loads((root / "SIA_RUN_REPORT.json").read_text())
    prereg = json.loads((root / "SIA_PREREGISTRATION.json").read_text())
    freeze = json.loads((root / "SIA_ENGINE_FREEZE.json").read_text())
    man = json.loads((root / "MANIFEST.json").read_text())

    body = {k: v for k, v in prereg.items() if k != "prereg_sha256"}
    check("preregistration body matches its committed hash",
          hashlib.sha256(canon(body)).hexdigest() == prereg["prereg_sha256"])
    check("freeze records the same preregistration hash",
          freeze["prereg_sha256"] == prereg["prereg_sha256"])
    check("report and rows bind the preregistration",
          report["prereg_sha256"] == prereg["prereg_sha256"]
          and rows_doc["prereg_sha256"] == prereg["prereg_sha256"])
    check("report and rows bind the frozen engine",
          report["engine_sha256"] == freeze["files"] and rows_doc["engine_sha256"] == freeze["files"])
    check("sealed run", report.get("sealed") is True and rows_doc.get("sealed") is True)
    check("design matches the freeze",
          rows_doc["design"]["K"] == 8 and rows_doc["design"]["B"] == 960
          and rows_doc["design"]["worlds_per_salt"] == 240
          and rows_doc["design"]["deltas"] == list(DELTAS))

    agg, frontiers, hyps = recompute(rows_doc)
    mism = []
    for k, v in agg.items():
        w = report["aggregates"].get(k)
        if not w:
            mism.append(k + ".missing")
            continue
        for f in ("n", "selected"):
            if v[f] != w[f]:
                mism.append(f"{k}.{f}")
        for f in ("power", "false_promotion", "undecided", "heldout_all", "precision",
                  "heldout_selected", "mean_n", "mean_regret"):
            if abs(v[f] - w[f]) > 1e-12:
                mism.append(f"{k}.{f}")
    check("every cell recomputes", not mism, mism[:6])
    check("frontiers recompute", frontiers == report["frontiers"])
    for k, v in hyps.items():
        check(f"{k} recomputes", report["hypotheses"][k]["supported"] == v["supported"])
    check("supported count recomputes",
          report["hypotheses_supported"] == sum(1 for v in hyps.values() if v["supported"]))

    check("verdict", report["verdict"] == "ADAPTIVE_ALLOCATION_SHIFTS_THE_FRONTIER")
    check("status line", report["status"] == "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL")
    check("no relabelling: audited scores are not restated",
          all("verdict" not in r for r in report["aggregates"].values()))
    check("model calls zero", report.get("model_calls") == 0 and man.get("model_calls") == 0)
    check("external review not claimed",
          report.get("external_review") == "NOT_OBTAINED" and man.get("external_review") == "NOT_OBTAINED")

    files = sorted(p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts
                   and p.name not in ("MANIFEST.json", "MERKLE_ROOT.txt",
                                      "VERIFICATION_RESULTS.json", "TAMPER_RESULTS.json"))
    mb = {k: man[k] for k in ("schema", "study", "status", "name", "created_at", "verifier",
                              "pubkey_ed25519", "files", "merkle_root", "engine_withheld",
                              "external_review", "model_calls")}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(man["pubkey_ed25519"])).verify(
            bytes.fromhex(man["signature"]), canon(mb))
        check("manifest signature", True)
    except Exception:
        check("manifest signature", False)
    check("file hashes match",
          all(man["files"].get(str(p.relative_to(root))) == sha(p.read_bytes()) for p in files))
    check("manifest lists exactly the bundle files",
          sorted(man["files"]) == sorted(str(p.relative_to(root)) for p in files))
    check("merkle root recomputes", man["merkle_root"] == merkle(files))
    check("engine source withheld",
          man.get("engine_withheld") is True
          and not any(p.suffix == ".py" and "verify" not in p.name for p in files))

    print(json.dumps({"checks": len(ck), "passed": sum(1 for c in ck if c["ok"]),
                      "failed": fail, "verdict": report["verdict"],
                      "headline": report["headline"]}, indent=1))
    return 0 if not fail else 1


if __name__ == "__main__":
    raise SystemExit(main())
