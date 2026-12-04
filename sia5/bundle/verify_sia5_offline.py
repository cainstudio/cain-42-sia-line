#!/usr/bin/env python3
"""SIA-5 standalone verifier (record-level; imports no CAIN code).

Recomputes every cell, every hypothesis, the paired decidability table and the verdict from the
exported rows; checks the salt commitment, prereg/freeze binding, manifest signature and Merkle root.
"""
from __future__ import annotations
import hashlib, json, math, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

POL = ("halving", "adapt", "pair_always", "block_raw", "oracle")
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
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    ck, fail = [], []
    def check(n, ok, d=""):
        ck.append({"check": n, "ok": bool(ok), "detail": str(d)[:200]})
        if not ok: fail.append(n)
    rd = json.loads((root / "SIA5_ROWS.json").read_text())
    rep = json.loads((root / "SIA5_RUN_REPORT.json").read_text())
    pre = json.loads((root / "SIA5_PREREGISTRATION.json").read_text())
    frz = json.loads((root / "SIA5_ENGINE_FREEZE.json").read_text())
    rev = json.loads((root / "SALTS.revealed.json").read_text())
    man = json.loads((root / "MANIFEST.json").read_text())
    body = {k: v for k, v in pre.items() if k != "prereg_sha256"}
    check("prereg hash", sha(canon(body)) == pre["prereg_sha256"])
    check("freeze binds prereg", frz["prereg_sha256"] == pre["prereg_sha256"])
    check("report/rows bind prereg", rep["prereg_sha256"] == pre["prereg_sha256"] == rd["prereg_sha256"])
    check("report/rows bind engine", rep["engine_sha256"] == frz["files"] == rd["engine_sha256"])
    check("engine frozen in prereg", pre["engine_files"] == frz["files"])
    check("sealed", rep.get("sealed") is True and rd.get("sealed") is True and not rep.get("pilot"))
    salts = rev["salts"]
    check("salt commitment", sha(json.dumps(salts).encode()) == pre["salt_commitment"])
    check("salts used", rd["design"]["salts"] == salts == rep["design"]["salts"])
    if fail:
        print(json.dumps({"checks": len(ck), "passed": sum(1 for x in ck if x["ok"]), "failed": fail,
                          "verdict": rep.get("verdict")}, indent=1))
        return 1
    rows = rd["rows"]; regs = rd["design"]["regimes"]
    budgets = {k: v[3] for k, v in regs.items()}
    cells = {}
    for salt in salts:
        for rg in regs:
            for p in POL:
                rs = [r for r in rows if r["salt"] == salt and r["regime"] == rg and r["policy"] == p]
                n = len(rs); tf = sum(r["true_found"] for r in rs); ff = sum(r["false_found"] for r in rs)
                sn = sum(r["selected_n"] for r in rs)
                cells[f"{salt}|{rg}|{p}"] = {"n": n, "mean_true": tf / n, "mean_false": ff / n,
                    "precision": (tf / sn) if sn else 1.0, "mean_budget": sum(r["budget_used"] for r in rs) / n,
                    "max_budget": max(r["budget_used"] for r in rs)}
    check("world count", all(c["n"] == rd["design"]["worlds_per_cell"] for c in cells.values()))
    mism = [k for k, v in cells.items() if k not in rep["cells"] or any(abs(v[f] - rep["cells"][k][f]) > 1e-9 for f in v)]
    check("every cell recomputes", not mism, mism[:4])
    def m(rg, p, s, key="mean_true"): return cells[f"{s}|{rg}|{p}"][key]
    sparse = [r for r in regs if r.startswith("sparse")]; nulls = [r for r in regs if r.startswith("null")]
    shock = sparse + nulls + [r for r in regs if r.startswith("dense")]
    nosh = [r for r in regs if r.startswith("noshock")]
    dense = [r for r in regs if r.startswith("dense")][0]
    avg = lambda p, s, rr=sparse: sum(m(r, p, s) for r in rr) / len(rr)
    def pr(s, rr):
        xs = [r["paired"] for r in rows if r["salt"] == s and r["policy"] == "adapt" and r["regime"] in rr]
        return sum(xs) / len(xs)
    thr = rd["design"]["ratio_threshold"]
    check("paired flag matches ratio", all((r["ratio"] >= thr) == r["paired"] for r in rows if r["policy"] == "adapt"))
    s1, s2 = salts
    h2 = lambda s: avg("adapt", s) - avg("halving", s) >= 0.25
    h3 = lambda s: all(m(r, "adapt", s, "mean_false") <= 0.10 for r in nulls)
    h5 = lambda s: avg("adapt", s) - avg("block_raw", s) >= 0.15
    h8 = lambda s: pr(s, shock) >= 0.95 and pr(s, nosh) <= 0.05
    hy = {
        "H1_dominates_halving_in_sparse_cells": all(m(r, "adapt", s1) >= m(r, "halving", s1) for r in sparse)
            and sum(m(r, "adapt", s1) > m(r, "halving", s1) for r in sparse) >= 6,
        "H2_mean_gain_over_halving": h2(s1), "H3_false_discoveries_bounded_on_null_worlds": h3(s1),
        "H4_precision": all(m(r, "adapt", s1, "precision") >= 0.90 for r in sparse),
        "H5_attribution_pairing_not_scheduling": h5(s1),
        "H6_dense_regime_holds": m(dense, "adapt", s1) >= m(dense, "halving", s1),
        "H7_no_harm_without_shared_shock": all(m(r, "adapt", s1) >= m(r, "halving", s1) - 0.30 for r in nosh),
        "H8_regime_diagnosis": h8(s1),
        "H9_budget_respected": all(cells[k]["max_budget"] <= budgets[k.split("|", 1)[1].rsplit("|", 1)[0]]
                                   for k in cells if not k.endswith("|oracle")),
        "H10_replication": h2(s2) and h3(s2) and h5(s2) and h8(s2)}
    for k, v in hy.items(): check(k, rep["hypotheses"][k]["supported"] == v, v)
    allok = all(hy.values())
    check("verdict", rep["verdict"] == ("ADAPTIVE_DISCOVERY_METHOD_SUPPORTED" if allok else "NOT_SUPPORTED"))
    def paired(s, a, b, rr):
        idx = {(r["regime"], r["world"], r["policy"]): r["true_found"] for r in rows if r["salt"] == s}
        d = [idx[(rg, w, a)] - idx[(rg, w, b)] for (rg, w, p) in idx if p == a and rg in rr]
        n = len(d); mu = sum(d) / n; sd = math.sqrt(sum((x - mu) ** 2 for x in d) / (n - 1)); se = sd / math.sqrt(n)
        return n, mu, (1.959964 + 0.841621) * se
    dm = []
    for s in salts:
        for name, a, b, rr in (("adapt_vs_halving_sparse", "adapt", "halving", sparse),
                               ("adapt_vs_block_raw_sparse", "adapt", "block_raw", sparse),
                               ("adapt_vs_halving_noshock", "adapt", "halving", nosh)):
            n, mu, mde = paired(s, a, b, rr); w = rep["decidability"][f"{s}|{name}"]
            if w["n"] != n or abs(w["mean"] - mu) > 1e-9 or abs(w["mde80"] - mde) > 1e-9: dm.append(name)
    check("decidability recomputes", not dm, dm)
    check("status", rep["status"] == STATUS and pre["status"] == STATUS)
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
                      "verdict": rep["verdict"]}, indent=1))
    return 0 if not fail else 1

if __name__ == "__main__":
    raise SystemExit(main())
