#!/usr/bin/env python3
"""SIA-7C standalone verifier (record-level; imports no CAIN code, stdlib + cryptography only).

It re-derives every cell, every hypothesis, the verdict and every decidability contrast from the raw
rows, then checks the preregistration hash, the salt commitment, the engine hash and the manifest.
"""
from __future__ import annotations
import hashlib, json, math, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

STATUS = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"
POLICIES = ("fixed_raw", "fixed_pair", "fixed_cv", "fixed_mf", "fixed_mf_full", "halving", "oracle")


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

    rd = json.loads((root / "SIA7C_ROWS.json").read_text())
    rep = json.loads((root / "SIA7C_RUN_REPORT.json").read_text())
    pre = json.loads((root / "SIA7C_PREREGISTRATION.json").read_text())
    frz = json.loads((root / "SIA7C_ENGINE_FREEZE.json").read_text())
    rev = json.loads((root / "SALTS.revealed.json").read_text())
    man = json.loads((root / "MANIFEST.json").read_text())

    body = {k: v for k, v in pre.items() if k != "prereg_sha256"}
    check("prereg hash", sha(canon(body)) == pre["prereg_sha256"])
    check("freeze binds prereg", frz["prereg_sha256"] == pre["prereg_sha256"])
    check("report/rows bind prereg", rep["prereg_sha256"] == pre["prereg_sha256"] == rd["prereg_sha256"])
    eng = pre["engine_files"].get("cain/sia7c/run.py")
    check("report/rows bind engine", rep["engine_sha256"] == rd["engine_sha256"] == eng == frz["files"].get("cain/sia7c/run.py"))
    check("sealed", rep.get("sealed") is True and rd.get("sealed") is True and not rep.get("pilot"))
    salts = rev["salts"]
    check("salt commitment", sha(json.dumps(salts).encode()) == pre["salt_commitment"])
    check("salts used", rd["design"]["salts"] == salts == rep["design"]["salts"])
    if fail:
        print(json.dumps({"checks": len(ck), "passed": sum(x["ok"] for x in ck), "failed": fail}, indent=1))
        return 1

    rows = rd["rows"]
    regs = rd["design"]["regimes"]
    worlds = rd["design"]["worlds_per_cell"]
    pos_of = {k: v[0] for k, v in regs.items()}
    budget_of = {k: v[5] for k, v in regs.items()}

    # recompute f1 per row and every cell
    cells = {}
    bad_f1 = 0
    for s in salts:
        for rg in regs:
            for p in POLICIES:
                rs = [r for r in rows if r["salt"] == s and r["regime"] == rg and r["policy"] == p]
                n = len(rs)
                tf = sum(r["true_found"] for r in rs)
                ff = sum(r["false_found"] for r in rs)
                sn = sum(r["selected_n"] for r in rs)
                f1s = []
                for r in rs:
                    fn = max(0, pos_of[rg] - r["true_found"])
                    den = r["true_found"] + r["false_found"] + fn
                    f1 = round((2.0 * r["true_found"] / (2.0 * r["true_found"] + r["false_found"] + fn)) if den else 0.0, 6)
                    if abs(f1 - r["f1"]) > 1e-9:
                        bad_f1 += 1
                    f1s.append(f1)
                cells[f"{s}|{rg}|{p}"] = {
                    "n": n, "mean_true": tf / n, "mean_false": ff / n, "mean_f1": sum(f1s) / n,
                    "precision": (tf / sn) if sn else 1.0,
                    "max_budget": max(r["budget_used"] for r in rs)}
    check("row f1 recomputes", bad_f1 == 0, bad_f1)
    check("world count", all(c["n"] == worlds for c in cells.values()))
    mism = [k for k, v in cells.items() if k not in rep["cells"]
            or any(abs(v[f] - rep["cells"][k][f]) > 1e-9 for f in v)]
    check("every cell recomputes", not mism, mism[:4])

    s1, s2 = salts

    def m(rg, p, s, key="mean_f1"):
        return cells[f"{s}|{rg}|{p}"][key]

    def mean_of(p, s, rs, key="mean_f1"):
        return sum(m(r, p, s, key) for r in rs) / len(rs)

    sparse = [r for r in regs if r.startswith(("f1_clean", "f2_contrast", "f3_contrast", "f1_contam"))]
    contrast = [r for r in regs if r.startswith("f2_contrast") and r.endswith("4800")]
    contrast += [r for r in regs if r.startswith("f3_contrast") and r.endswith("4800")]
    clean1 = [r for r in regs if r.startswith("f1_clean")]
    nulls = [r for r in regs if r.startswith("null_")]
    ns = "noshock|0.20|4800"

    def g1(s):
        return mean_of("fixed_mf", s, contrast) - mean_of("fixed_pair", s, contrast) >= 0.30

    def g2(s):
        return mean_of("fixed_mf", s, clean1) >= mean_of("fixed_pair", s, clean1) - 0.05

    def g3(s):
        return all(m(r, "fixed_mf", s) > m(r, "halving", s) for r in sparse)

    def g4(s):
        return all(m(r, "fixed_mf", s, "mean_false") <= 0.10 for r in nulls)

    def g5(s):
        return all(m(r, "fixed_mf", s, "precision") >= 0.90 for r in sparse)

    def g6(s):
        return m(ns, "fixed_mf", s) >= m(ns, "halving", s) - 0.10

    def g9(s):
        w = [r for r in rows if r["salt"] == s and r["policy"] == "fixed_mf"]
        want = {"f2_contrast": 1, "f3_contrast": 2, "noshock": 0, "f1_clean": 0}
        vals = {}
        for pref, k in want.items():
            xs = [r["f_hat"] for r in w if r["regime"].startswith(pref)]
            vals[pref] = sum(1 for x in xs if x == k) / len(xs)
        return all(v >= 2 / 3 for v in vals.values()), vals

    m9, d9 = g9(s1)
    hy = {
        "H1_contrast_shock_beats_block_mean": g1(s1),
        "H2_no_harm_common_mode": g2(s1),
        "H3_beats_halving_every_sparse_regime": g3(s1),
        "H4_false_discoveries_bounded": g4(s1),
        "H5_precision": g5(s1),
        "H6_no_harm_without_shock": g6(s1),
        "H7_budget_respected": all(c["max_budget"] <= budget_of[k.split("|", 1)[1].rsplit("|", 1)[0]]
                                   for k, c in cells.items() if not k.endswith("|oracle")),
        "H8_replication": g1(s2) and g2(s2) and g4(s2),
        "H9_factor_count_recovered": m9,
    }
    for k, v in hy.items():
        check(k, rep["hypotheses"][k]["supported"] == v, v)
    check("H9 detail", rep["hypotheses"]["H9_factor_count_recovered"]["values"] == d9, d9)
    want_verdict = "MULTIFACTOR_SHOCK_MODEL_SUPPORTED" if all(hy.values()) else "NOT_SUPPORTED"
    check("verdict", rep["verdict"] == want_verdict)

    # decidability recomputes
    dm = []
    for s in salts:
        idx = {(r["regime"], r["world"], r["policy"]): r["f1"] for r in rows if r["salt"] == s}
        for b in ("fixed_pair", "fixed_cv", "halving"):
            d = [idx[(rg, w, "fixed_mf")] - idx[(rg, w, b)] for (rg, w, p) in idx if p == "fixed_mf" and rg in contrast]
            n = len(d); mu = sum(d) / n
            sd = math.sqrt(sum((x - mu) ** 2 for x in d) / (n - 1))
            mde = 2.801585 * sd / math.sqrt(n)
            wv = rep["decidability"][f"{s}|mf_vs_{b}_contrast"]
            if wv["n"] != n or abs(wv["mean"] - mu) > 1e-9 or abs(wv["mde80"] - mde) > 1e-9:
                dm.append(f"{s}/{b}")
        d = [idx[(rg, w, "fixed_mf")] - idx[(rg, w, "fixed_pair")] for (rg, w, p) in idx if p == "fixed_mf" and rg in clean1]
        n = len(d); mu = sum(d) / n
        sd = math.sqrt(sum((x - mu) ** 2 for x in d) / (n - 1))
        wv = rep["decidability"][f"{s}|mf_vs_pair_clean1"]
        if wv["n"] != n or abs(wv["mean"] - mu) > 1e-9 or abs(wv["mde80"] - 2.801585 * sd / math.sqrt(n)) > 1e-9:
            dm.append(f"{s}/clean1")
    check("decidability recomputes", not dm, dm)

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
