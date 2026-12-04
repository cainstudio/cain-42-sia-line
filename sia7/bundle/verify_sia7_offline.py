#!/usr/bin/env python3
"""SIA-7 standalone verifier. Record-level and self-contained: imports no CAIN code.

It re-derives Part A from the revealed salts (every one of the 6,400 world samples),
re-derives Part B by re-drawing every subsample from the salts inside the shipped rows,
recomputes every cell, hypothesis and the verdict, and checks the signed manifest.
"""
from __future__ import annotations

import hashlib
import json
import math
import sys
from pathlib import Path

import numpy as np
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

STATUS = "AGI: NOT ESTABLISHED \u00b7 RSI: EXPERIMENTAL"
SESOI = 0.03
SESOI_RSD = 0.05
SIGMA_D = 0.16
SIGMA_B = 0.35
TERCILES = (-0.4307273, 0.4307273)
Z_ALPHA = 1.959964
Z_MDE = 2.801585
SCENARIOS = {"hetero": (0.03, 0.15), "homog": (0.03, 0.0), "null_hetero": (0.0, 0.15), "null_homog": (0.0, 0.0)}
ESTIMATORS = ("plain", "ancova", "strat")


def canon(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def merkle(fs):
    l = sorted(sha(p.read_bytes()) for p in fs)
    while len(l) > 1:
        if len(l) % 2:
            l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")


def _seed(salt, scenario, n, rep):
    return int.from_bytes(hashlib.sha256(f"{salt}|{scenario}|{n}|{rep}".encode()).digest()[:8], "big")


def simulate(salt, scenario, n, rep):
    rng = np.random.default_rng(_seed(salt, scenario, n, rep))
    delta, g = SCENARIOS[scenario]
    z = rng.standard_normal(n)
    u = rng.standard_normal(n) * SIGMA_B
    e = rng.standard_normal(n) * SIGMA_D
    d = delta + g * z + u + e - u
    return z, d


def est_plain(z, d):
    n = len(d)
    return float(d.mean()), float(d.std(ddof=1) / math.sqrt(n))


def est_ancova(z, d):
    n = len(d)
    zb = float(z.mean()); db = float(d.mean())
    sxx = float(((z - zb) ** 2).sum())
    g = float(((z - zb) * (d - db)).sum()) / sxx if sxx > 0 else 0.0
    v = db - g * zb
    r = d - db - g * (z - zb)
    s2 = float((r * r).sum()) / (n - 2)
    return v, math.sqrt(s2 * (1.0 / n + zb * zb / sxx))


def est_strat(z, d):
    w = (1 / 3, 1 / 3, 1 / 3)
    v = 0.0; var = 0.0
    for k in range(3):
        lo = -math.inf if k == 0 else TERCILES[k - 1]
        hi = math.inf if k == 2 else TERCILES[k]
        m = (z >= lo) & (z < hi)
        nk = int(m.sum())
        if nk < 2:
            return est_plain(z, d)
        v += w[k] * float(d[m].mean())
        var += (w[k] ** 2) * (float(d[m].std(ddof=1)) ** 2 / nk)
    return v, math.sqrt(var)


def sample_stats(e, base, idx, weights):
    sub = e[idx]; sb = base[idx]; n = len(sub)
    plain = float(sub.mean()); pse = float(sub.std(ddof=1) / math.sqrt(n))
    v = 0.0; var = 0.0; observed = 0.0
    for k in (0, 1):
        m = sb == k
        nk = int(m.sum())
        if nk < 2:
            continue
        v += weights[k] * float(sub[m].mean())
        var += (weights[k] ** 2) * (float(sub[m].std(ddof=1)) ** 2 / nk)
        observed += weights[k]
    if observed <= 0 or (1.0 - observed) > 0.05:
        return plain, pse, plain, pse
    if abs(observed - 1.0) > 1e-9:
        sc = 1.0 / observed; v *= sc; var *= sc * sc
    return plain, pse, v, math.sqrt(var)


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    ck, fail = [], []

    def check(name, ok, detail=""):
        ck.append({"check": name, "ok": bool(ok), "detail": str(detail)[:240]})
        if not ok:
            fail.append(name)

    pre = json.loads((root / "SIA7_PREREGISTRATION.json").read_text())
    frz = json.loads((root / "SIA7_ENGINE_FREEZE.json").read_text())
    rd = json.loads((root / "SIA7_ROWS.json").read_text())
    rep = json.loads((root / "SIA7_RUN_REPORT.json").read_text())
    rev = json.loads((root / "SALTS.revealed.json").read_text())
    man = json.loads((root / "MANIFEST.json").read_text())

    body = {k: v for k, v in pre.items() if k != "prereg_sha256"}
    check("prereg hash", sha(canon(body)) == pre["prereg_sha256"])
    check("freeze binds prereg", frz["prereg_sha256"] == pre["prereg_sha256"])
    check("report/rows bind prereg", rep["prereg_sha256"] == pre["prereg_sha256"] == rd["prereg_sha256"])
    check("report/rows bind engine", rep["engine_sha256"] == frz["files"] == rd["engine_sha256"] == pre["engine_files"])
    check("sealed", rep.get("sealed") is True and rd.get("sealed") is True)
    salts = rev["salts"]
    check("salt commitment", sha(json.dumps(salts).encode()) == pre["salt_commitment"])
    check("salts used", rd["design"]["salts"] == salts == rep["design"]["salts"])
    if fail:
        print(json.dumps({"checks": len(ck), "passed": sum(x["ok"] for x in ck), "failed": fail}, indent=1))
        return 1

    # ---- Part A: re-simulate every row from the salts and recompute the cells
    rows = rd["rows"]
    check("row count", len(rows) == len(salts) * len(SCENARIOS) * 2 * 400)
    bad = 0
    for r in rows:
        z, d = simulate(r["salt"], r["scenario"], r["n"], r["rep"])
        for kind, fn in (("plain", est_plain), ("ancova", est_ancova), ("strat", est_strat)):
            v, se = fn(z, d)
            if abs(round(v, 9) - r[f"{kind}_est"]) > 1e-8 or abs(round(se, 9) - r[f"{kind}_se"]) > 1e-8:
                bad += 1
                break
    check("every world sample re-simulates", bad == 0, bad)

    cells = {}
    for s in salts:
        for scen in SCENARIOS:
            for n in (128, 256):
                rs = [r for r in rows if r["salt"] == s and r["scenario"] == scen and r["n"] == n]
                for kind in ESTIMATORS:
                    est = [r[f"{kind}_est"] for r in rs]
                    se = [r[f"{kind}_se"] for r in rs]
                    cells[f"{s}|{scen}|{n}|{kind}"] = {
                        "reps": len(rs),
                        "mean_est": round(float(np.mean(est)), 9),
                        "bias": round(float(np.mean(est)) - SCENARIOS[scen][0], 9),
                        "mean_se": round(float(np.mean(se)), 9),
                        "mde": round(float(np.mean([Z_MDE * x for x in se])), 9),
                        "rate": round(sum(1 for r in rs if r[f"{kind}_declared"]) / len(rs), 6),
                    }
    mism = [k for k, v in cells.items() if k not in rep["part_a"]["cells"] or any(
        abs(v[f] - rep["part_a"]["cells"][k][f]) > 1e-9 for f in v)]
    check("every Part A cell recomputes", not mism, mism[:4])

    # ---- Part B: re-draw every subsample and recompute
    real = rd["real"]
    e = np.array([r["e"] for r in real], dtype=float)
    base = np.array([r["base"] for r in real], dtype=int)
    check("real row count", len(real) == 10560)
    check("effect is full minus base", all(r["e"] == r["full"] - r["base"] for r in real))
    n_real = len(e)
    pop = {"n": n_real, "mean": round(float(e.mean()), 9)}
    strata = {}
    between = 0.0
    tv = float(e.var(ddof=0))
    for k in (0, 1):
        m = base == k
        w = float(m.sum()) / n_real
        mk = float(e[m].mean())
        strata[str(k)] = {"n": int(m.sum()), "weight": round(w, 6), "mean": round(mk, 6),
                          "sd": round(float(e[m].std(ddof=1)), 6)}
        between += w * (mk - float(e.mean())) ** 2
    def eta2(groups):
        if tv <= 0:
            return 0.0
        b = 0.0
        for g in sorted(set(groups), key=str):
            m = np.array([x == g for x in groups])
            b += float(m.mean()) * (float(e[m].mean()) - float(e.mean())) ** 2
        return b / tv
    oracle = float(base.mean()) + float((1 - base).mean()) * float(e[base == 0].mean())
    pop = {**pop, "sd": round(float(e.std(ddof=1)), 9), "eta2_base": round(between / tv, 6),
           "eta2_meta": {"rung_eta2": round(eta2([r["rung"] for r in real]), 6),
                         "qtype_eta2": round(eta2([r["qtype"] for r in real]), 6)},
           "strata": strata, "oracle_router_upper_bound": round(oracle, 6)}
    check("population recomputes", pop == rep["part_b"]["population"], "population mismatch")
    weights = {k: strata[str(k)]["weight"] for k in (0, 1)}

    sampled = rd["part_b_sampled"]
    badb = 0
    for r in sampled:
        rng = np.random.default_rng(int.from_bytes(
            hashlib.sha256(f"{r['salt']}|real|{r['n']}|{r['rep']}".encode()).digest()[:8], "big"))
        idx = rng.choice(n_real, size=r["n"], replace=False)
        p, pse, s, sse = sample_stats(e, base, idx, weights)
        if any(abs(round(x, 9) - r[k]) > 1e-8 for x, k in ((p, "plain_est"), (pse, "plain_se"), (s, "strat_est"), (sse, "strat_se"))):
            badb += 1
    check("every real subsample re-draws", badb == 0, badb)
    bcells = {}
    for salt in salts:
        for n in (200, 500, 1000):
            rs = [r for r in sampled if r["salt"] == salt and r["n"] == n]
            for kind in ("plain", "strat"):
                se = float(np.mean([r[f"{kind}_se"] for r in rs]))
                bcells[f"{salt}|{n}|{kind}"] = {
                    "mean_est": round(float(np.mean([r[f"{kind}_est"] for r in rs])), 9),
                    "mean_se": round(se, 9),
                    "mde": round(Z_MDE * se, 9),
                    "n_required_3pt": int(math.ceil(n * ((Z_MDE * se) / SESOI) ** 2)),
                }
    mismb = [k for k, v in bcells.items() if k not in rep["part_b"]["cells"] or any(
        abs(v[f] - rep["part_b"]["cells"][k][f]) > 1e-9 for f in v)]
    check("every Part B cell recomputes", not mismb, mismb[:4])

    # ---- hypotheses
    s1, s2 = salts

    def rate(s, scen, n, kind):
        return cells[f"{s}|{scen}|{n}|{kind}"]["rate"]

    def mde(s, scen, n, kind):
        return cells[f"{s}|{scen}|{n}|{kind}"]["mde"]

    def bias(s, scen, n, kind):
        return abs(cells[f"{s}|{scen}|{n}|{kind}"]["bias"])

    hy = {}
    hy["H1_ancova_power_gain_hetero"] = rate(s1, "hetero", 256, "ancova") - rate(s1, "hetero", 256, "plain") >= 0.20
    hy["H2_ancova_mde_cut_hetero"] = mde(s1, "hetero", 256, "ancova") <= 0.75 * mde(s1, "hetero", 256, "plain")
    hy["H3_no_harm_homog"] = mde(s1, "homog", 256, "ancova") <= 1.10 * mde(s1, "homog", 256, "plain")
    hy["H4_null_typeI_controlled"] = all(rate(s1, s, 256, "ancova") <= 0.05 for s in ("null_hetero", "null_homog"))
    hy["H5_strat_not_worse_than_plain"] = rate(s1, "hetero", 256, "strat") >= rate(s1, "hetero", 256, "plain")
    hy["H6_replicated_on_salt2"] = (
        rate(s2, "hetero", 256, "ancova") - rate(s2, "hetero", 256, "plain") >= 0.20
        and mde(s2, "hetero", 256, "ancova") <= 0.75 * mde(s2, "hetero", 256, "plain")
        and mde(s2, "homog", 256, "ancova") <= 1.10 * mde(s2, "homog", 256, "plain")
        and all(rate(s2, s, 256, "ancova") <= 0.05 for s in ("null_hetero", "null_homog")))
    hy["H7_uncorrelated_covariate_is_unbiased"] = bias(s1, "hetero", 256, "ancova") <= 0.005
    hy["H8_averaging_hides_a_real_effect_at_128"] = (
        mde(s1, "hetero", 128, "plain") > SESOI_RSD and mde(s1, "hetero", 128, "ancova") <= SESOI_RSD)
    hy["H9_baseline_explains_real_effect_variance"] = pop["eta2_base"] >= 0.20
    hy["H10_real_strat_se_cut_at_500"] = bcells[f"{s1}|500|strat"]["mean_se"] <= 0.75 * bcells[f"{s1}|500|plain"]["mean_se"]
    hy["H11_real_required_n_cut"] = bcells[f"{s1}|500|strat"]["n_required_3pt"] <= 0.60 * bcells[f"{s1}|500|plain"]["n_required_3pt"]
    hy["H12_average_hides_a_conditional_regression"] = strata["1"]["mean"] < 0.0 < pop["mean"]
    halves = {0: {0: [], 1: []}, 1: {0: [], 1: []}}
    for r in real:
        h = int.from_bytes(hashlib.sha256(r["story"].encode()).digest()[:1], "big") % 2
        halves[h][int(r["base"])].append(r["e"])
    cm = lambda h, k: (sum(halves[h][k]) / len(halves[h][k])) if halves[h][k] else float("nan")
    hy["H13_conditional_sign_stable_across_story_splits"] = all(cm(h, 0) > 0 and cm(h, 1) < 0 for h in (0, 1))
    hy["H14_real_strat_agrees_with_full_data"] = (
        abs(bcells[f"{s1}|1000|strat"]["mean_est"] - pop["mean"]) <= 2 * bcells[f"{s1}|1000|strat"]["mean_se"])
    for k, v in hy.items():
        check(k, rep["hypotheses"][k]["supported"] == bool(v), v)
    verdict = "COVARIATE_ADJUSTED_META_DISCOVERY_SUPPORTED" if all(hy.values()) else "NOT_SUPPORTED"
    check("verdict", rep["verdict"] == verdict == rd.get("verdict", verdict))
    check("counts", rep["hypotheses_supported"] == sum(hy.values()) and rep["hypotheses_total"] == len(hy))
    check("status", rep["status"] == STATUS == pre["status"])
    check("no model calls", rep.get("model_calls") == 0 and man.get("model_calls") == 0)
    check("external review not claimed", rep.get("external_review") == "NOT_OBTAINED")

    # ---- manifest
    files = sorted(p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts
                   and p.name not in ("MANIFEST.json", "MERKLE_ROOT.txt", "VERIFICATION_RESULTS.json", "TAMPER_RESULTS.json"))
    mb = {k: man[k] for k in ("schema", "study", "status", "name", "created_at", "verifier", "pubkey_ed25519",
                              "files", "merkle_root", "engine_withheld", "external_review", "model_calls")}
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
