#!/usr/bin/env python3
"""SIA-19V standalone verifier (record-level; stdlib + cryptography only).

Recomputes every aggregate and every hypothesis from the exported mutant rows, replays the
test-selection arithmetic exactly, and checks the preregistration, seeds, engine and manifest.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

STATUS = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"
BASELINE = ("large", "tiny", "noisy", "zero")
PILOT_N = 20
RANDOM_DRAWS = 200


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


def selection(mutants, seed):
    from itertools import combinations
    import random as _r
    out = {"full_kills": sum(1 for m in mutants if m["killed"]), "n_mutants": len(mutants)}
    for k in (1, 2, 3):
        best = max(sum(1 for m in mutants if set(combo) & set(m["base_fails"]))
                   for combo in combinations(BASELINE, k))
        pilot, rest = mutants[:PILOT_N], mutants[PILOT_N:]
        rank = sorted(BASELINE, key=lambda t: -sum(1 for m in pilot if t in m["base_fails"]))
        sub = set(rank[:k])
        ranked = sum(1 for m in rest if set(sub) & set(m["base_fails"]))
        rng = _r.Random(seed * 100 + k)
        trials = [sum(1 for m in rest if set(rng.sample(list(BASELINE), k)) & set(m["base_fails"]))
                  for _ in range(RANDOM_DRAWS)]
        out[k] = {"best_subset": best, "ranked_rest": ranked,
                  "random_rest_mean": round(sum(trials) / len(trials), 3), "rest_n": len(rest)}
    return out


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    ck, fail = [], []

    def check(n, ok, d=""):
        ck.append({"check": n, "ok": bool(ok), "detail": str(d)[:200]})
        if not ok:
            fail.append(n)

    rd = json.loads((root / "SIA19V_ROWS.json").read_text())
    rep = json.loads((root / "SIA19V_RUN_REPORT.json").read_text())
    pre = json.loads((root / "SIA19V_PREREGISTRATION.json").read_text())
    frz = json.loads((root / "SIA19V_ENGINE_FREEZE.json").read_text())
    rev = json.loads((root / "SEEDS.revealed.json").read_text())
    man = json.loads((root / "MANIFEST.json").read_text())

    body = {k: v for k, v in pre.items() if k != "prereg_sha256"}
    check("prereg hash", sha(canon(body)) == pre["prereg_sha256"])
    check("freeze binds prereg", frz["prereg_sha256"] == pre["prereg_sha256"])
    check("report/rows bind prereg", rep["prereg_sha256"] == pre["prereg_sha256"] == rd["prereg_sha256"])
    eng = pre["engine_files"].get("cain/sia19v/run.py")
    check("report/rows bind engine", rep["engine_sha256"] == rd["engine_sha256"] == eng == frz["files"].get("cain/sia19v/run.py"))
    check("sealed", rep.get("sealed") is True and rd.get("sealed") is True and not rep.get("pilot"))
    seeds = rev["seeds"]
    check("seed commitment", sha(json.dumps(seeds, sort_keys=True).encode()) == pre["salt_commitment"])
    check("seed set", sorted(rd["generations"]) == sorted(seeds) == ["alpha", "beta"])
    if fail:
        print(json.dumps({"checks": len(ck), "passed": sum(x["ok"] for x in ck), "failed": fail}, indent=1))
        return 1

    fixed = {"pilot_n": 20, "random_draws": 200, "published_rows": 50}
    check("design constants", all(rd["design"].get(k) == v for k, v in fixed.items())
          and all(rep["design"].get(k) == v for k, v in fixed.items())
          and rd["design"]["baseline_tests"] == list(BASELINE) == rep["design"]["baseline_tests"]
          and "golden" in rd["design"]["repaired_tests"])

    sums = {}
    for tag in ("alpha", "beta"):
        ms = rd["generations"][tag]["mutants"]
        n = len(ms)
        killed = sum(1 for m in ms if m["killed"])
        killed_fixed = sum(1 for m in ms if m["killed_fixed"])
        surv = [m for m in ms if not m["killed"]]
        harmful = [m for m in ms if m["row_harmful"]]
        sums[tag] = {
            "viable": n, "killed": killed, "score": round(killed / n, 4),
            "survivors": len(surv),
            "harmful_survivors": sum(1 for m in surv if m["row_harmful"]),
            "harmful_total": len(harmful),
            "harmful_killed_fixed": sum(1 for m in harmful if m["killed_fixed"]),
            "killed_fixed": killed_fixed, "score_fixed": round(killed_fixed / n, 4),
            "survivors_fixed": n - killed_fixed,
            "selection": selection(ms, seeds[tag])}
    mism = []
    for tag in sums:
        for k in ("viable", "killed", "score", "survivors", "harmful_survivors", "harmful_total",
                  "harmful_killed_fixed", "killed_fixed", "score_fixed", "survivors_fixed"):
            if abs(sums[tag][k] - rep["summary"][tag][k]) > 1e-9:
                mism.append(f"{tag}/{k}")
        for k in ("1", "2", "3"):
            a, b = sums[tag]["selection"][int(k)], rep["summary"][tag]["selection"][k]
            for f in ("best_subset", "ranked_rest", "random_rest_mean", "rest_n"):
                if abs(a[f] - b[f]) > 1e-9:
                    mism.append(f"{tag}/sel{k}/{f}")
    check("summary and selection recompute", not mism, mism[:4])

    def s(t, k):
        return sums[t][k]

    hy = {
        "H1_the_suite_is_mutation_inadequate": all(s(t, "score") < 0.80 for t in sums),
        "H2_most_mutants_survive": all(s(t, "survivors") >= 0.50 * s(t, "viable") for t in sums),
        "H3_untested_defects_change_published_verdicts":
            all(s(t, "harmful_survivors") >= 0.25 * s(t, "survivors") for t in sums),
        "H4_the_repair_kills_every_harmful_mutant":
            all(s(t, "harmful_killed_fixed") == s(t, "harmful_total") for t in sums),
        "H5_the_repair_reaches_adequacy": all(s(t, "score_fixed") >= 0.80 for t in sums),
        "H6_pilot_ranking_does_not_beat_random":
            all(abs(sums[t]["selection"][2]["ranked_rest"] - sums[t]["selection"][2]["random_rest_mean"]) <= 1.0
                for t in sums),
    }
    for k, v in hy.items():
        check(k, rep["hypotheses"][k]["supported"] == v, v)
    want = "STATISTICAL_CORE_UNDER_TESTED_REPAIR_PROVEN" if all(hy.values()) else "NOT_SUPPORTED"
    check("verdict", rep["verdict"] == want, want)

    check("status", rep["status"] == STATUS == pre["status"])
    check("no model calls", rep.get("model_calls") == 0 and man.get("model_calls") == 0)
    check("external review not claimed", rep.get("external_review") == "NOT_OBTAINED")
    check("disclosure records the restatement and the repair extension",
          "restatement" in pre.get("disclosure", {}) and "repair_extension" in pre.get("disclosure", {}))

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
