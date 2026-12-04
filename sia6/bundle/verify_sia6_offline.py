#!/usr/bin/env python3
"""SIA-6 standalone verifier (record-level; imports no CAIN code)."""
from __future__ import annotations
import hashlib, json, math, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
POL = ("halving", "sia5", "cv", "oracle"); HET = ("homog", "mild", "strong")
STATUS = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
def sha(b): return hashlib.sha256(b).hexdigest()
def merkle(fs):
    l = sorted(sha(p.read_bytes()) for p in fs)
    while len(l) > 1:
        if len(l) % 2: l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")
def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve(); ck, fail = [], []
    def check(n, ok, d=""):
        ck.append({"check": n, "ok": bool(ok), "detail": str(d)[:200]})
        if not ok: fail.append(n)
    rd = json.loads((root / "SIA6_ROWS.json").read_text()); rep = json.loads((root / "SIA6_RUN_REPORT.json").read_text())
    pre = json.loads((root / "SIA6_PREREGISTRATION.json").read_text()); frz = json.loads((root / "SIA6_ENGINE_FREEZE.json").read_text())
    rev = json.loads((root / "SALTS.revealed.json").read_text()); man = json.loads((root / "MANIFEST.json").read_text())
    body = {k: v for k, v in pre.items() if k != "prereg_sha256"}
    check("prereg hash", sha(canon(body)) == pre["prereg_sha256"])
    check("freeze binds prereg", frz["prereg_sha256"] == pre["prereg_sha256"])
    check("report/rows bind prereg", rep["prereg_sha256"] == pre["prereg_sha256"] == rd["prereg_sha256"])
    check("report/rows bind engine", rep["engine_sha256"] == frz["files"] == rd["engine_sha256"] == pre["engine_files"])
    check("sealed", rep.get("sealed") is True and rd.get("sealed") is True and not rep.get("pilot"))
    salts = rev["salts"]
    check("salt commitment", sha(json.dumps(salts).encode()) == pre["salt_commitment"])
    check("salts used", rd["design"]["salts"] == salts == rep["design"]["salts"])
    if fail:
        print(json.dumps({"checks": len(ck), "passed": sum(x["ok"] for x in ck), "failed": fail}, indent=1)); return 1
    rows = rd["rows"]; regs = rd["design"]["regimes"]
    cells = {}
    for s in salts:
        for rg in regs:
            for p in POL:
                rs = [r for r in rows if r["salt"] == s and r["regime"] == rg and r["policy"] == p]
                n = len(rs); tf = sum(r["true_found"] for r in rs); ff = sum(r["false_found"] for r in rs); sn = sum(r["selected_n"] for r in rs)
                cells[f"{s}|{rg}|{p}"] = {"n": n, "mean_true": tf / n, "mean_false": ff / n, "precision": (tf / sn) if sn else 1.0,
                                          "max_budget": max(r["budget_used"] for r in rs)}
    check("world count", all(c["n"] == rd["design"]["worlds_per_cell"] for c in cells.values()))
    mism = [k for k, v in cells.items() if k not in rep["cells"] or any(abs(v[f] - rep["cells"][k][f]) > 1e-9 for f in v)]
    check("every cell recomputes", not mism, mism[:4])
    m = lambda rg, p, s, key="mean_true": cells[f"{s}|{rg}|{p}"][key]
    sp = lambda h: [r for r in regs if r.startswith(f"sparse|{h}|")]
    avg = lambda p, s, h: sum(m(r, p, s) for r in sp(h)) / len(sp(h))
    nulls = [r for r in regs if r.startswith("null")]; ns = "noshock|homog|0.15|4800"; s1, s2 = salts
    gs = lambda s: avg("cv", s, "strong") - avg("sia5", s, "strong") >= 0.20
    gn = lambda s: all(m(r, "cv", s, "mean_false") <= 0.10 for r in nulls)
    gh = lambda s: avg("cv", s, "homog") >= avg("sia5", s, "homog") - 0.10
    gv = lambda s: all(avg("cv", s, h) > avg("halving", s, h) for h in HET)
    hy = {"H1_sia5_degrades_under_strong_heterogeneity": (avg("sia5", s1, "homog") - avg("halving", s1, "homog")) - (avg("sia5", s1, "strong") - avg("halving", s1, "strong")) >= 0.15,
          "H2_cv_beats_sia5_under_strong_heterogeneity": gs(s1), "H3_cv_no_harm_homogeneous": gh(s1),
          "H4_cv_beats_halving_every_level": gv(s1), "H5_false_discoveries_bounded": gn(s1),
          "H6_precision": all(m(r, "cv", s1, "precision") >= 0.90 for h in HET for r in sp(h)),
          "H7_no_harm_without_shock": m(ns, "cv", s1) >= m(ns, "halving", s1) - 0.30,
          "H8_budget_respected": all(c["max_budget"] <= regs[k.split("|", 1)[1].rsplit("|", 1)[0]][4] for k, c in cells.items() if not k.endswith("|oracle")),
          "H9_replication": gs(s2) and gh(s2) and gv(s2) and gn(s2)}
    for k, v in hy.items(): check(k, rep["hypotheses"][k]["supported"] == v, v)
    check("verdict", rep["verdict"] == ("HETEROGENEITY_ROBUST_METHOD_SUPPORTED" if all(hy.values()) else "NOT_SUPPORTED"))
    dm = []
    for s in salts:
        idx = {(r["regime"], r["world"], r["policy"]): r["true_found"] for r in rows if r["salt"] == s}
        for h in HET:
            for b in ("sia5", "halving"):
                d = [idx[(rg, w, "cv")] - idx[(rg, w, b)] for (rg, w, p) in idx if p == "cv" and rg in sp(h)]
                n = len(d); mu = sum(d) / n; sd = math.sqrt(sum((x - mu) ** 2 for x in d) / (n - 1))
                wv = rep["decidability"][f"{s}|cv_vs_{b}_{h}"]
                if wv["n"] != n or abs(wv["mean"] - mu) > 1e-9 or abs(wv["mde80"] - 2.801585 * sd / math.sqrt(n)) > 1e-9: dm.append(f"{h}/{b}")
    check("decidability recomputes", not dm, dm)
    check("status", rep["status"] == STATUS == pre["status"])
    check("no model calls", rep.get("model_calls") == 0 and man.get("model_calls") == 0)
    check("external review not claimed", rep.get("external_review") == "NOT_OBTAINED")
    files = sorted(p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts and p.name not in ("MANIFEST.json", "MERKLE_ROOT.txt", "VERIFICATION_RESULTS.json", "TAMPER_RESULTS.json"))
    mb = {k: man[k] for k in ("schema", "study", "status", "name", "created_at", "verifier", "pubkey_ed25519", "files", "merkle_root", "engine_withheld", "external_review", "model_calls")}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(man["pubkey_ed25519"])).verify(bytes.fromhex(man["signature"]), canon(mb)); check("manifest signature", True)
    except Exception: check("manifest signature", False)
    check("file hashes", all(man["files"].get(str(p.relative_to(root))) == sha(p.read_bytes()) for p in files))
    check("manifest set", sorted(man["files"]) == sorted(str(p.relative_to(root)) for p in files))
    check("merkle", man["merkle_root"] == merkle(files))
    check("source withheld", man.get("engine_withheld") is True and not any(p.suffix == ".py" and "verify" not in p.name for p in files))
    print(json.dumps({"checks": len(ck), "passed": sum(x["ok"] for x in ck), "failed": fail, "verdict": rep["verdict"]}, indent=1))
    return 0 if not fail else 1
if __name__ == "__main__": raise SystemExit(main())
