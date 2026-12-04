#!/usr/bin/env python3
"""SIA-7F standalone verifier (record-level; imports no CAIN code)."""
from __future__ import annotations
import hashlib, json, math, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

POL = ("halving", "rank1_sia6", "rank1", "fixed2", "mv", "oracle")
STATUS = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"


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

    rd = json.loads((root / "SIA7F_ROWS.json").read_text())
    rep = json.loads((root / "SIA7F_RUN_REPORT.json").read_text())
    pre = json.loads((root / "SIA7F_PREREGISTRATION.json").read_text())
    frz = json.loads((root / "SIA7F_ENGINE_FREEZE.json").read_text())
    rev = json.loads((root / "SALTS.revealed.json").read_text())
    man = json.loads((root / "MANIFEST.json").read_text())
    body = {k: v for k, v in pre.items() if k != "prereg_sha256"}
    check("prereg hash", sha(canon(body)) == pre["prereg_sha256"])
    check("freeze binds prereg", frz["prereg_sha256"] == pre["prereg_sha256"])
    check("report/rows bind prereg", rep["prereg_sha256"] == pre["prereg_sha256"] == rd["prereg_sha256"])
    check("report/rows bind engine", rep["engine_sha256"] == frz["files"] == rd["engine_sha256"] == pre["engine_files"])
    check("sealed", rep.get("sealed") is True and rd.get("sealed") is True and not rep.get("pilot"))
    salts = rev["salts"]
    check("salt commitment", sha(json.dumps(salts).encode()) == pre["salt_commitment"])
    check("salts used", rd["design"]["salts"] == salts == rep["design"]["salts"])
    check("gate constant", pre["design"]["z_bonf"] == 2.2414 and pre["design"]["mp_margin"] == 1.60
          and pre["design"]["gate_bonferroni_over"] == 8 and pre["design"]["selection_share"] == 0.60)
    if fail:
        print(json.dumps({"checks": len(ck), "passed": sum(x["ok"] for x in ck), "failed": fail}, indent=1))
        return 1
    rows = rd["rows"]
    regs = rd["design"]["regimes"]
    cells = {}
    for s in salts:
        for rg in regs:
            for p in POL:
                rs = [r for r in rows if r["salt"] == s and r["regime"] == rg and r["policy"] == p]
                n = len(rs)
                tf = sum(r["true_found"] for r in rs)
                ff = sum(r["false_found"] for r in rs)
                sn = sum(r["selected_n"] for r in rs)
                rk = [r["rank"] for r in rs if r["rank"] is not None]
                cells[f"{s}|{rg}|{p}"] = {
                    "n": n, "mean_true": tf / n, "mean_false": ff / n,
                    "precision": (tf / sn) if sn else 1.0, "max_budget": max(r["budget_used"] for r in rs),
                    "mean_rank": (sum(rk) / len(rk)) if rk else None,
                    "rank_hist": {int(v): rk.count(v) for v in sorted(set(rk))} if rk else {}}
    check("world count", all(c["n"] == rd["design"]["worlds_per_cell"] for c in cells.values()))
    mism = []
    for k, v in cells.items():
        if k not in rep["cells"]:
            mism.append(k)
            continue
        w = rep["cells"][k]
        if any(abs(v[f] - w[f]) > 1e-9 for f in ("mean_true", "mean_false", "precision")):
            mism.append(k)
        rh = {int(a): b for a, b in (w.get("rank_hist") or {}).items()}
        if w.get("max_budget") != v["max_budget"] or rh != v["rank_hist"]:
            mism.append(k)
    check("every cell recomputes", not mism, mism[:4])

    def m(rg, p, s, key="mean_true"):
        return cells[f"{s}|{rg}|{p}"][key]

    def sparse(F, d=None, B=None):
        return [r for r in regs if r.startswith(f"sparse|F{F}|")
                and (d is None or r.split("|")[2] == f"{d:.2f}") and (B is None or r.endswith(f"|{B}"))]

    def nulls(F):
        return [r for r in regs if r.startswith(f"null|F{F}|")]

    def avg(F, p, s, d=None, B=None):
        rs = sparse(F, d, B)
        return sum(m(r, p, s) for r in rs) / len(rs)

    def rank_acc(s, F):
        c = cells[f"{s}|sparse|F{F}|0.20|4800|mv"]
        return c["rank_hist"].get(F, 0) / c["n"]

    def h_set(s):
        return {
            "H1_retain_F1": avg(1, "mv", s) >= avg(1, "rank1", s) - 0.10,
            "H2_F2_beats_rank1": avg(2, "mv", s) >= avg(2, "rank1", s) + 0.15,
            "H3_F3_beats_rank1": avg(3, "mv", s) >= avg(3, "rank1", s) + 0.20,
            "H4_rank_recovered": all(rank_acc(s, F) >= 0.80 for F in (1, 2, 3)),
            "H5_no_false": all(m(r, "mv", s, "mean_false") <= 0.10 for F in (0, 1, 2, 3) for r in nulls(F)),
            "H9_beats_halving": all(avg(F, "mv", s) > avg(F, "halving", s) for F in (1, 2, 3)),
            "H7_no_shock_no_harm": avg(0, "mv", s) >= avg(0, "rank1", s) - 0.10,
        }

    g1, g2 = h_set(salts[0]), h_set(salts[1])
    hy = dict(g1)
    hy["H6_replication"] = all(g2.values())
    hy["H8_budget_respected"] = all(c["max_budget"] <= regs[k.split("|", 1)[1].rsplit("|", 1)[0]][3]
                                    for k, c in cells.items() if not k.endswith("|oracle"))
    for k, v in hy.items():
        check(k, rep["hypotheses"][k]["supported"] == v, v)
    ok = sum(1 for v in hy.values() if v)
    verdict = ("MULTIFACTOR_METHOD_SUPPORTED" if ok == len(hy)
               else "MULTIFACTOR_METHOD_PARTIAL" if ok >= len(hy) - 2 else "NOT_SUPPORTED")
    check("verdict", rep["verdict"] == verdict, verdict)

    def paired(s, a, b, rs, sesoi=0.20):
        idx = {(r["regime"], r["world"], r["policy"]): r["true_found"] for r in rows if r["salt"] == s}
        d = [idx[(rg, w, a)] - idx[(rg, w, b)] for (rg, w, p) in idx if p == a and rg in rs]
        n = len(d)
        mu = sum(d) / n
        sd = math.sqrt(sum((x - mu) ** 2 for x in d) / (n - 1))
        se = sd / math.sqrt(n)
        mde = 2.801585 * se
        lo, hi = mu - 1.959964 * se, mu + 1.959964 * se
        out = ("CONFIRMED" if lo > 0 and mu >= sesoi else "NEGATIVE" if hi < 0 else
               "INFORMATIVE_NULL" if hi < sesoi else "UNDERPOWERED" if mde > sesoi else "SIGNIFICANT_BELOW_SESOI")
        return {"n": n, "mean": mu, "sd": sd, "ci95": [lo, hi], "mde80": mde, "sesoi": sesoi,
                "n_for_80pct": math.ceil((2.801585 * sd / sesoi) ** 2) if sd > 0 else 1, "outcome": out}

    dm = []
    for s in salts:
        for F in (1, 2, 3):
            for a, b in (("mv", "rank1"), ("mv", "halving"), ("mv", "fixed2")):
                key = f"{s}|{a}_vs_{b}_F{F}"
                v = paired(s, a, b, sparse(F))
                w = rep["decidability"][key]
                if (w["n"] != v["n"] or abs(w["mean"] - v["mean"]) > 1e-9
                        or abs(w["mde80"] - v["mde80"]) > 1e-9 or w["outcome"] != v["outcome"]):
                    dm.append(key)
        for F in (2, 3):
            key = f"{s}|mv_vs_rank1_sia6_F{F}"
            v = paired(s, "mv", "rank1_sia6", sparse(F))
            w = rep["decidability"][key]
            if (w["n"] != v["n"] or abs(w["mean"] - v["mean"]) > 1e-9 or w["outcome"] != v["outcome"]):
                dm.append(key)
    check("decidability recomputes", not dm, dm[:4])
    d2 = rep["diagnostic"]["vs_sia6_F2"]
    d3 = rep["diagnostic"]["vs_sia6_F3"]
    v2 = paired(salts[0], "mv", "rank1_sia6", sparse(2))
    v3 = paired(salts[0], "mv", "rank1_sia6", sparse(3))
    check("diagnostic recomputes", abs(d2["mean"] - v2["mean"]) < 1e-9 and abs(d3["mean"] - v3["mean"]) < 1e-9
          and d2["outcome"] == v2["outcome"] and d3["outcome"] == v3["outcome"])
    check("diagnostic is not gated", rep["diagnostic"]["note"].startswith("descriptive")
          or "NOT a gated claim" in rep["diagnostic"]["note"])
    check("status", rep["status"] == STATUS == pre["status"])
    check("no model calls", rep.get("model_calls") == 0 and man.get("model_calls") == 0)
    check("external review not claimed", rep.get("external_review") == "NOT_OBTAINED")
    files = sorted(p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts
                   and p.name not in ("MANIFEST.json", "MERKLE_ROOT.txt", "VERIFICATION_RESULTS.json", "TAMPER_RESULTS.json"))
    mb = {k: man[k] for k in ("schema", "study", "status", "name", "created_at", "verifier", "pubkey_ed25519",
                              "files", "merkle_root", "engine_withheld", "external_review", "model_calls")}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(man["pubkey_ed25519"])).verify(bytes.fromhex(man["signature"]), canon(mb))
        check("manifest signature", True)
    except Exception:
        check("manifest signature", False)
    check("file hashes", all(man["files"].get(str(p.relative_to(root))) == sha(p.read_bytes()) for p in files))
    check("manifest set", sorted(man["files"]) == sorted(str(p.relative_to(root)) for p in files))
    check("merkle", man["merkle_root"] == merkle(files))
    check("source withheld", man.get("engine_withheld") is True and not any(p.suffix == ".py" and "verify" not in p.name for p in files))
    print(json.dumps({"checks": len(ck), "passed": sum(x["ok"] for x in ck), "failed": fail, "verdict": rep["verdict"]}, indent=1))
    return 0 if not fail else 1


if __name__ == "__main__":
    raise SystemExit(main())
