#!/usr/bin/env python3
"""SIA-18C standalone verifier (record-level; stdlib + cryptography only)."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

STATUS = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"
POLICIES = ("uniform", "pilot_rank", "pilot_rank_cost", "oracle")
CELLS = ["random|uniform|stationary", "random|uniform|bursty", "random|hetero|stationary", "random|hetero|bursty",
         "adversarial|uniform|stationary", "adversarial|uniform|bursty", "adversarial|hetero|stationary",
         "adversarial|hetero|bursty"]
BASE, HET, ADV, BUR = "random|uniform|stationary", "random|hetero|stationary", "adversarial|uniform|stationary", "random|uniform|bursty"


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

    rd = json.loads((root / "SIA18C_ROWS.json").read_text())
    rep = json.loads((root / "SIA18C_RUN_REPORT.json").read_text())
    pre = json.loads((root / "SIA18C_PREREGISTRATION.json").read_text())
    frz = json.loads((root / "SIA18C_ENGINE_FREEZE.json").read_text())
    rev = json.loads((root / "SALTS.revealed.json").read_text())
    man = json.loads((root / "MANIFEST.json").read_text())

    body = {k: v for k, v in pre.items() if k != "prereg_sha256"}
    check("prereg hash", sha(canon(body)) == pre["prereg_sha256"])
    check("freeze binds prereg", frz["prereg_sha256"] == pre["prereg_sha256"])
    check("report/rows bind prereg", rep["prereg_sha256"] == pre["prereg_sha256"] == rd["prereg_sha256"])
    eng = pre["engine_files"].get("cain/sia18c/run.py")
    check("report/rows bind engine", rep["engine_sha256"] == rd["engine_sha256"] == eng == frz["files"].get("cain/sia18c/run.py"))
    check("sealed", rep.get("sealed") is True and rd.get("sealed") is True and not rep.get("pilot"))
    salts = rev["salts"]
    check("salt commitment", sha(json.dumps(salts).encode()) == pre["salt_commitment"])
    check("salts used", rd["design"]["salts"] == salts == rep["design"]["salts"])
    if fail:
        print(json.dumps({"checks": len(ck), "passed": sum(x["ok"] for x in ck), "failed": fail}, indent=1))
        return 1

    fixed = {"n_cand": 120, "n_real": 6, "p0": 0.5, "delta": 0.35, "budget": 2400,
             "pilot": 12, "confirm": 48, "worlds": 40, "tau": 0.675, "n_expensive": 40}
    check("design constants", all(rd["design"].get(k) == v for k, v in fixed.items())
          and all(rep["design"].get(k) == v for k, v in fixed.items())
          and rd["design"]["cells"] == CELLS == rep["design"]["cells"]
          and rd["design"]["policies"] == list(POLICIES) == rep["design"]["policies"])

    sums = {}
    for tag in ("primary", "replication"):
        sums[tag] = {}
        for c in CELLS:
            rows = rd["salts"][tag]["run"]["cells"][c]
            n = len(rows)
            sums[tag][c] = {"worlds": n}
            for p in POLICIES:
                sums[tag][c][p] = {
                    "true": round(sum(r["arms"][p]["true"] for r in rows) / n, 4),
                    "false": round(sum(r["arms"][p]["false"] for r in rows) / n, 4),
                    "spent": round(sum(r["arms"][p]["spent"] for r in rows) / n, 1)}
    check("cell world count", all(len(rd["salts"][t]["run"]["cells"][c]) == 40 for t in sums for c in CELLS))
    mism = []
    for t in sums:
        for c in CELLS:
            for p in POLICIES:
                for k in ("true", "false", "spent"):
                    if abs(sums[t][c][p][k] - rep["summary"][t][c][p][k]) > 1e-9:
                        mism.append(f"{t}/{c}/{p}/{k}")
    check("summary recomputes", not mism, mism[:4])

    def s(t, c, p, k):
        return sums[t][c][p][k]

    hy = {
        "H1_base_precision_win_replicates":
            all(s(t, BASE, "pilot_rank", "false") <= s(t, BASE, "uniform", "false") / 10 for t in sums),
        "H2_cost_aware_ranking_does_not_help":
            all(s(t, HET, "pilot_rank_cost", "true") <= s(t, HET, "pilot_rank", "true") + 0.10 for t in sums),
        "H3_no_difference_under_uniform_cost":
            all(s(t, BASE, "pilot_rank_cost", "true") == s(t, BASE, "pilot_rank", "true") for t in sums),
        "H4_adversarial_order_barely_matters":
            all(abs(s(t, ADV, "pilot_rank", "true") - s(t, BASE, "pilot_rank", "true")) <= 0.50 for t in sums),
        "H5_bursty_rate_barely_matters":
            all(abs(s(t, BUR, "pilot_rank", "true") - s(t, BASE, "pilot_rank", "true")) <= 0.50 for t in sums),
        "H6_pilot_never_worse_on_false_discoveries":
            all(s(t, c, "pilot_rank", "false") <= s(t, c, "uniform", "false") for t in sums for c in CELLS),
    }
    for k, v in hy.items():
        check(k, rep["hypotheses"][k]["supported"] == v, v)
    want = "STREAMING_PRECISION_ROBUST" if all(hy.values()) else "NOT_SUPPORTED"
    check("verdict", rep["verdict"] == want, want)

    check("status", rep["status"] == STATUS == pre["status"])
    check("no model calls", rep.get("model_calls") == 0 and man.get("model_calls") == 0)
    check("external review not claimed", rep.get("external_review") == "NOT_OBTAINED")
    check("disclosure records the refutation and the bug",
          "restatement" in pre.get("disclosure", {}) and "bug" in pre.get("disclosure", {}))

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
