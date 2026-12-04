#!/usr/bin/env python3
"""SIA-4 standalone verifier (record-level)."""
from __future__ import annotations
import hashlib, json, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

POLICIES = ("fixed", "halving", "screen", "meta", "oracle")
REGIMES = ("R1", "R2", "R3", "R4")

def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
def sha(b): return hashlib.sha256(b).hexdigest()
def merkle(fs):
    l = sorted(sha(p.read_bytes()) for p in fs)
    while len(l) > 1:
        if len(l) % 2: l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")

def cells(rd):
    rows = rd["rows"]; out = {}
    for salt in rd["design"]["salts"]:
        for reg in REGIMES:
            for p in POLICIES:
                rs = [r for r in rows if r["salt"] == salt and r["regime"] == reg and r["policy"] == p]
                n = len(rs); tf = sum(r["true_found"] for r in rs); ff = sum(r["false_found"] for r in rs)
                sn = sum(r["selected_n"] for r in rs)
                out[f"{salt}|{reg}|{p}"] = {"n": n, "mean_true": tf / n, "mean_false": ff / n,
                                            "precision": (tf / sn) if sn else 0.0}
    return out

def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    ck, fail = [], []
    def check(n, ok, d=""):
        ck.append({"check": n, "ok": bool(ok), "detail": str(d)[:200]})
        if not ok: fail.append(n)
    rd = json.loads((root / "SIA4_ROWS.json").read_text())
    rep = json.loads((root / "SIA4_RUN_REPORT.json").read_text())
    pre = json.loads((root / "SIA4_PREREGISTRATION.json").read_text())
    frz = json.loads((root / "SIA4_ENGINE_FREEZE.json").read_text())
    man = json.loads((root / "MANIFEST.json").read_text())
    body = {k: v for k, v in pre.items() if k != "prereg_sha256"}
    check("prereg hash", hashlib.sha256(canon(body)).hexdigest() == pre["prereg_sha256"])
    check("freeze binds prereg", frz["prereg_sha256"] == pre["prereg_sha256"])
    check("report/rows bind prereg", rep["prereg_sha256"] == pre["prereg_sha256"] and rd["prereg_sha256"] == pre["prereg_sha256"])
    check("report/rows bind engine", rep["engine_sha256"] == frz["files"] and rd["engine_sha256"] == frz["files"])
    check("sealed", rep.get("sealed") is True and rd.get("sealed") is True)
    c = cells(rd); mism = []
    for k, v in c.items():
        w = rep["cells"].get(k)
        if not w: mism.append(k); continue
        for f in ("n",):
            if v[f] != w[f]: mism.append(f"{k}.{f}")
        for f in ("mean_true", "mean_false", "precision"):
            if abs(v[f] - w[f]) > 1e-12: mism.append(f"{k}.{f}")
    check("every cell recomputes", not mism, mism[:5])
    salts = rd["design"]["salts"]
    def m(reg, p, salt=salts[0], key="mean_true"): return c[f"{salt}|{reg}|{p}"][key]
    avg = lambda p, salt=salts[0]: sum(m(r, p, salt) for r in REGIMES) / len(REGIMES)
    best = max(("fixed", "halving", "screen"), key=lambda p: avg(p))
    oracle_avg = sum(max(m(r, p) for p in ("fixed", "halving", "screen")) for r in REGIMES) / len(REGIMES)
    hy = {
        "H1_no_universal_policy": len({max(("fixed", "halving", "screen"), key=lambda p: m(r, p)) for r in REGIMES}) > 1,
        "H2_meta_beats_best_single": avg("meta") - avg(best) >= 0.05,
        "H3_meta_near_oracle": oracle_avg - avg("meta") <= 0.10,
        "H4_meta_false_bounded": all(m(r, "meta", key="mean_false") <= 0.25 for r in REGIMES),
        "H5_replication": avg("meta", salts[1]) - avg(best, salts[1]) >= 0.05,
        "H6_bounded_loss": all(max(m(r, p) for p in ("fixed", "halving", "screen")) - m(r, "meta") <= 0.25 for r in REGIMES),
    }
    for k, v in hy.items(): check(k, rep["hypotheses"][k]["supported"] == v)
    check("verdict", rep["verdict"] in ("REGIME_TRANSFER_PARTIAL", "REGIME_TRANSFER_SUPPORTED"))
    check("status", rep["status"] == "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL")
    check("no model calls", rep.get("model_calls") == 0 and man.get("model_calls") == 0)
    check("external review not claimed", rep.get("external_review") == "NOT_OBTAINED")
    files = sorted(p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts
                   and p.name not in ("MANIFEST.json", "MERKLE_ROOT.txt", "VERIFICATION_RESULTS.json", "TAMPER_RESULTS.json"))
    mb = {k: man[k] for k in ("schema", "study", "status", "name", "created_at", "verifier", "pubkey_ed25519",
                              "files", "merkle_root", "engine_withheld", "external_review", "model_calls")}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(man["pubkey_ed25519"])).verify(bytes.fromhex(man["signature"]), canon(mb))
        check("manifest signature", True)
    except Exception: check("manifest signature", False)
    check("file hashes", all(man["files"].get(str(p.relative_to(root))) == sha(p.read_bytes()) for p in files))
    check("manifest set", sorted(man["files"]) == sorted(str(p.relative_to(root)) for p in files))
    check("merkle", man["merkle_root"] == merkle(files))
    check("source withheld", man.get("engine_withheld") is True and not any(p.suffix == ".py" and "verify" not in p.name for p in files))
    print(json.dumps({"checks": len(ck), "passed": sum(1 for x in ck if x["ok"]), "failed": fail,
                      "verdict": rep["verdict"], "headline": rep["headline"]}, indent=1))
    return 0 if not fail else 1

if __name__ == "__main__":
    raise SystemExit(main())
