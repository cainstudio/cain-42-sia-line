#!/usr/bin/env python3
"""SIA-13R standalone verifier (record-level; stdlib + cryptography only)."""
from __future__ import annotations
import hashlib, json, math, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

STATUS = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"
ARMS = ("BASE", "PERCENT", "REORDER", "SYNONYM", "PCT+REORDER", "FULL", "LEARNED", "META")
CAND = ARMS[1:]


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


def sd(xs):
    m = sum(xs) / len(xs)
    return math.sqrt(sum((x - m) ** 2 for x in xs) / (len(xs) - 1))


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    ck, fail = [], []

    def check(n, ok, d=""):
        ck.append({"check": n, "ok": bool(ok), "detail": str(d)[:200]})
        if not ok:
            fail.append(n)

    rd = json.loads((root / "SIA13R_ROWS.json").read_text())
    rep = json.loads((root / "SIA13R_RUN_REPORT.json").read_text())
    pre = json.loads((root / "SIA13R_PREREGISTRATION.json").read_text())
    frz = json.loads((root / "SIA13R_ENGINE_FREEZE.json").read_text())
    rev = json.loads((root / "SALTS.revealed.json").read_text())
    man = json.loads((root / "MANIFEST.json").read_text())

    body = {k: v for k, v in pre.items() if k != "prereg_sha256"}
    check("prereg hash", sha(canon(body)) == pre["prereg_sha256"])
    check("freeze binds prereg", frz["prereg_sha256"] == pre["prereg_sha256"])
    check("report/rows bind prereg", rep["prereg_sha256"] == pre["prereg_sha256"] == rd["prereg_sha256"])
    eng = pre["engine_files"].get("cain/sia13r/run.py")
    check("report/rows bind engine", rep["engine_sha256"] == rd["engine_sha256"] == eng == frz["files"].get("cain/sia13r/run.py"))
    check("sealed", rep.get("sealed") is True and rd.get("sealed") is True and not rep.get("pilot"))
    salts = rev["salts"]
    check("salt commitment", sha(json.dumps(salts).encode()) == pre["salt_commitment"])
    check("salts used", rd["design"]["salts"] == salts == rep["design"]["salts"])
    if fail:
        print(json.dumps({"checks": len(ck), "passed": sum(x["ok"] for x in ck), "failed": fail}, indent=1))
        return 1

    sums = {}
    for tag in ("primary", "replication"):
        d = rd["salts"][tag]["run"]["draws"]
        s = {"lambda": rd["salts"][tag]["run"]["lambda"],
             "factor_count": rd["salts"][tag]["run"]["factor_count"]}
        for a in ("plain", "uncapped", "shrunk", "rank1"):
            se = sd([x[a + "_full_est"] for x in d])
            s[a] = {"se": round(se, 6),
                    "sel_full": round(sum(1 for x in d if x[a + "_pick"] == "FULL") / len(d), 4),
                    "ho": round(sum(x[a + "_ho"] for x in d) / len(d), 4)}
        s["se_ratio_uncapped"] = round(s["uncapped"]["se"] / s["plain"]["se"], 4)
        s["se_ratio_shrunk"] = round(s["shrunk"]["se"] / s["plain"]["se"], 4)
        sums[tag] = s
    check("draw count", all(len(rd["salts"][t]["run"]["draws"]) == rd["design"]["draws"]
                            for t in ("primary", "replication")))
    mism = []
    for t in sums:
        for a in ("plain", "uncapped", "shrunk", "rank1"):
            for k in ("se", "sel_full", "ho"):
                if abs(sums[t][a][k] - rep["summary"][t][a][k]) > 1e-9:
                    mism.append(f"{t}/{a}/{k}")
        for k in ("se_ratio_uncapped", "se_ratio_shrunk", "lambda", "factor_count"):
            if abs(sums[t][k] - rep["summary"][t][k]) > 1e-9:
                mism.append(f"{t}/{k}")
    check("summary recomputes", not mism, mism[:4])

    def s(t, a, k):
        return sums[t][a][k]

    hy = {
        "H1_the_uncapped_failure_replicates":
            s("replication", "uncapped", "sel_full") <= s("replication", "plain", "sel_full") - 0.10,
        "H2_cv_detects_over_correction": sums["replication"]["lambda"] < 1.0,
        "H3_shrinkage_restores_selection":
            (s("replication", "shrunk", "sel_full") >= s("replication", "plain", "sel_full") - 0.02
             and s("replication", "shrunk", "sel_full") >= s("replication", "uncapped", "sel_full") + 0.20),
        "H4_the_repair_is_not_a_lift":
            all(s(t, "shrunk", "sel_full") <= s(t, "plain", "sel_full") + 0.02 for t in sums),
        "H5_held_out_accuracy_is_not_worse":
            all(s(t, "shrunk", "ho") >= s(t, "plain", "ho") - 0.01 for t in sums),
        "H6_the_mechanism_is_the_lambda":
            all((sums[t]["lambda"] == 1.0) == (sums[t]["factor_count"] == 1) for t in sums),
    }
    for k, v in hy.items():
        check(k, rep["hypotheses"][k]["supported"] == v, v)
    want = "CV_SHRINKAGE_SAFETY_FIX_SUPPORTED" if all(hy.values()) else "NOT_SUPPORTED"
    check("verdict", rep["verdict"] == want, want)

    check("status", rep["status"] == STATUS == pre["status"])
    check("no model calls", rep.get("model_calls") == 0 and man.get("model_calls") == 0)
    check("external review not claimed", rep.get("external_review") == "NOT_OBTAINED")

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
