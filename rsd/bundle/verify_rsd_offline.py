#!/usr/bin/env python3
"""RSD-1 standalone verifier (record-level).

Imports only the standard library and `cryptography`. It does not import CAIN code and it
does not re-run any audited study: it recomputes the audit from the published paired rows,
checks every derived number, and verifies the signed manifest and Merkle root.

Usage: python3 verify_rsd_offline.py <bundle-dir>
"""
from __future__ import annotations

import hashlib
import json
import math
import statistics
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ALPHA, POWER, SESOI = 0.05, 0.80, 0.05
FIRST_ORDER = {"I1_vs_I0_inheritance", "G2_vs_G1_pipeline", "ADAPT_vs_FROZEN"}
SECOND_ORDER = {"I2_vs_I1_abstraction", "I3_vs_I2_measured_order", "I4_vs_I3_meta_selection",
                "G3_vs_G2_conditional", "G4_vs_G3_ordered"}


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


# --- statistics, duplicated from cain/decidability/stats.py (no import) -------------------
def _betacf(a, b, x):
    MAXIT, EPS, FPMIN = 200, 3.0e-12, 1.0e-300
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c, d = 1.0, 1.0 - qab * x / qap
    if abs(d) < FPMIN:
        d = FPMIN
    d = 1.0 / d
    h = d
    for m in range(1, MAXIT + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < FPMIN:
            d = FPMIN
        c = 1.0 + aa / c
        if abs(c) < FPMIN:
            c = FPMIN
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < FPMIN:
            d = FPMIN
        c = 1.0 + aa / c
        if abs(c) < FPMIN:
            c = FPMIN
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < EPS:
            break
    return h


def _betai(a, b, x):
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    lbeta = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
    front = math.exp(lbeta + a * math.log(x) + b * math.log(1.0 - x))
    if x < (a + 1.0) / (a + b + 2.0):
        return front * _betacf(a, b, x) / a
    return 1.0 - front * _betacf(b, a, 1.0 - x) / b


def t_cdf(t, df):
    x = df / (df + t * t)
    p = 0.5 * _betai(df / 2.0, 0.5, x)
    return 1.0 - p if t > 0 else p


def t_ppf(q, df):
    lo, hi = -1.0e4, 1.0e4
    for _ in range(120):
        mid = 0.5 * (lo + hi)
        if t_cdf(mid, df) < q:
            lo = mid
        else:
            hi = mid
    return 0.5 * (lo + hi)


def paired(xs, ys):
    n = len(xs)
    diffs = [float(a) - float(b) for a, b in zip(xs, ys)]
    mean = sum(diffs) / n
    var = sum((d - mean) ** 2 for d in diffs) / (n - 1) if n > 1 else 0.0
    sd = math.sqrt(var)
    se = sd / math.sqrt(n) if n else 0.0
    df = n - 1
    if se > 0 and df > 0:
        t = mean / se
        p = 2.0 * (1.0 - t_cdf(abs(t), df))
        half = t_ppf(0.975, df) * se
    else:
        t, p, half = 0.0, (1.0 if mean == 0 else 0.0), 0.0
    mde = (t_ppf(0.975, df) + t_ppf(POWER, df)) * se if df > 0 else float("inf")
    z = 1.959963984540054 + 0.8416212335729143
    n_req = math.ceil((z * sd / SESOI) ** 2) if sd > 0 else 1
    return {"n": n, "mean_diff": mean, "sd_diff": sd, "se": se, "t": t, "df": df, "p": p,
            "ci95": [mean - half, mean + half], "mde80": mde, "n_required_sesoi": n_req}


def classify(s):
    p, d, mde, sd = s["p"], s["mean_diff"], s["mde80"], s["sd_diff"]
    if sd == 0.0 and d == 0.0:
        return "IDENTICAL_BY_CONSTRUCTION"
    if p < ALPHA and abs(d) >= SESOI:
        return "CONFIRMED"
    if p < ALPHA:
        return "SIGNIFICANT_BELOW_SESOI"
    if mde <= SESOI:
        return "INFORMATIVE_NULL"
    return "UNDERPOWERED"


def direction(d):
    return "positive" if d > 0 else ("negative" if d < 0 else "zero")


def compute(rows_doc):
    rows = []
    for c in rows_doc["contrasts"]:
        s = paired([p[1] for p in c["pairs"]], [p[2] for p in c["pairs"]])
        rows.append({"id": c["id"], "study": c["study"], "contrast": c["contrast"],
                     "salt": c["salt"], "metric": c["metric"], "unit": c["unit"],
                     "declared_gate": c["declared_gate"], "n": s["n"],
                     "mean_diff": s["mean_diff"], "sd_diff": s["sd_diff"], "p": s["p"],
                     "ci95": s["ci95"], "mde80": s["mde80"],
                     "n_required_sesoi": s["n_required_sesoi"],
                     "direction": direction(s["mean_diff"]), "class": classify(s)})
    by_class, by_study = {}, {}
    for r in rows:
        by_class[r["class"]] = by_class.get(r["class"], 0) + 1
        by_study.setdefault(r["study"], {})
        by_study[r["study"]][r["class"]] = by_study[r["study"]].get(r["class"], 0) + 1
    mdes = [r["mde80"] for r in rows]
    under = [r["mde80"] > SESOI for r in rows]
    strong = [r for r in rows if r["class"] == "CONFIRMED"
              and (r["ci95"][0] > SESOI or r["ci95"][1] < -SESOI)]
    groups = {}
    for r in rows:
        if r["salt"].startswith("pooled"):
            continue
        groups.setdefault((r["study"], r["contrast"]), []).append(r)
    replication = {}
    for (study, contrast), rs in sorted(groups.items()):
        if len(rs) < 2:
            continue
        cls = {r["class"] for r in rs}
        dirs = {r["direction"] for r in rs}
        replication[f"{study}/{contrast}"] = {
            "salts": len(rs),
            "status": ("REPLICATED_CONFIRMED" if cls == {"CONFIRMED"} and len(dirs) == 1
                       else "REPLICATED_INFORMATIVE_NULL" if cls == {"INFORMATIVE_NULL"}
                       else "UNDERPOWERED" if "UNDERPOWERED" in cls else "MIXED_OR_FRAGILE"),
            "classes": sorted(cls), "directions": sorted(dirs),
        }
    first = [r["mde80"] for r in rows if r["contrast"] in FIRST_ORDER
             and r["class"] != "IDENTICAL_BY_CONSTRUCTION"]
    second = [r["mde80"] for r in rows if r["contrast"] in SECOND_ORDER
              and r["class"] != "IDENTICAL_BY_CONSTRUCTION"]
    hyps = {
        "H1_majority_underpowered": {"value": sum(under) / len(under),
                                     "supported": sum(under) / len(under) > 0.5},
        "H2_second_order_harder": {"first_order_mean_mde": statistics.mean(first) if first else None,
                                   "second_order_mean_mde": statistics.mean(second) if second else None,
                                   "identical_by_construction": sum(1 for r in rows if r["class"] == "IDENTICAL_BY_CONSTRUCTION"),
                                   "supported": bool(first and second and statistics.mean(second) > statistics.mean(first))},
        "H3_positive_below_sesoi": {"count": by_class.get("SIGNIFICANT_BELOW_SESOI", 0),
                                    "supported": by_class.get("SIGNIFICANT_BELOW_SESOI", 0) >= 1},
        "H4_informative_nulls_exist": {"count": by_class.get("INFORMATIVE_NULL", 0),
                                       "supported": by_class.get("INFORMATIVE_NULL", 0) >= 1},
        "H5_first_order_replicates": {
            "replication": {k: v for k, v in replication.items() if k.split("/")[1] in FIRST_ORDER},
            "supported": bool(replication) and all(
                len(v["directions"]) == 1 for k, v in replication.items()
                if k.split("/")[1] in FIRST_ORDER) and any(
                v["status"] == "REPLICATED_CONFIRMED" for k, v in replication.items()
                if k.split("/")[1] in FIRST_ORDER)},
        "H6_decision_grade_exists": {"count": len(strong), "ids": [r["id"] for r in strong],
                                     "supported": len(strong) >= 1},
    }
    agg = {"n_contrasts": len(rows), "n_rows": sum(r["n"] for r in rows),
           "by_class": by_class, "by_study": by_study,
           "mde80": {"mean": statistics.mean(mdes), "median": statistics.median(mdes),
                     "min": min(mdes), "max": max(mdes)},
           "share_underpowered": sum(under) / len(under), "decision_grade": len(strong),
           "replication": replication, "sesoi": SESOI, "alpha": ALPHA, "power": POWER,
           "hypotheses": hyps}
    return rows, agg


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    ck, fail = [], []

    def check(name, ok, detail=""):
        ck.append({"check": name, "ok": bool(ok), "detail": str(detail)[:300]})
        if not ok:
            fail.append(name)

    rows_doc = json.loads((root / "RSD_ROWS.json").read_text())
    report = json.loads((root / "RSD_RUN_REPORT.json").read_text())
    prereg = json.loads((root / "RSD_PREREGISTRATION.json").read_text())
    freeze = json.loads((root / "RSD_ENGINE_FREEZE.json").read_text())
    man = json.loads((root / "MANIFEST.json").read_text())

    # prereg and engine binding
    body = {k: v for k, v in prereg.items() if k != "prereg_sha256"}
    check("preregistration body matches its committed hash",
          hashlib.sha256(canon(body)).hexdigest() == prereg["prereg_sha256"])
    check("freeze records the same preregistration hash",
          freeze["prereg_sha256"] == prereg["prereg_sha256"])
    check("report binds the preregistration",
          report["prereg_sha256"] == prereg["prereg_sha256"]
          and rows_doc["prereg_sha256"] == prereg["prereg_sha256"])
    check("report binds the frozen engine hashes",
          report["engine_sha256"] == freeze["files"] and rows_doc["engine_sha256"] == freeze["files"])
    check("sealed run", report.get("sealed") is True and rows_doc.get("sealed") is True)

    # recompute
    rows, agg = compute(rows_doc)
    check("contrast count", len(rows) == len(report["rows"]) == len(rows_doc["contrasts"]))
    mism = []
    for got, want in zip(rows, report["rows"]):
        for k in ("id", "study", "contrast", "salt", "metric", "unit", "declared_gate",
                  "n", "direction", "class", "n_required_sesoi"):
            if got[k] != want[k]:
                mism.append(f"{got['id']}.{k}")
        for k in ("mean_diff", "sd_diff", "p", "mde80"):
            if abs(float(got[k]) - float(want[k])) > 1e-9:
                mism.append(f"{got['id']}.{k}")
        for a, b in zip(got["ci95"], want["ci95"]):
            if abs(a - b) > 1e-9:
                mism.append(f"{got['id']}.ci95")
    check("every contrast recomputes", not mism, mism[:6])

    check("class counts recompute", agg["by_class"] == report["aggregates"]["by_class"])
    check("per-study counts recompute", agg["by_study"] == report["aggregates"]["by_study"])
    check("share underpowered recomputes",
          abs(agg["share_underpowered"] - report["aggregates"]["share_underpowered"]) <= 1e-12)
    check("median MDE recomputes",
          abs(agg["mde80"]["median"] - report["aggregates"]["mde80"]["median"]) <= 1e-12)
    check("decision-grade count recomputes",
          agg["decision_grade"] == report["aggregates"]["decision_grade"])
    check("replication table recomputes", agg["replication"] == report["aggregates"]["replication"])

    hyps = agg["hypotheses"]
    for k, v in hyps.items():
        check(f"{k} recomputes", report["hypotheses"][k].get("supported") == v["supported"])
    check("supported count recomputes",
          report["hypotheses_supported"] == sum(1 for v in hyps.values() if v["supported"]))

    check("verdict", report["verdict"] == "RSI_DECIDABILITY_AUDITED")
    check("headline finding matches H1",
          (report["headline"]["finding"].startswith("A majority") == hyps["H1_majority_underpowered"]["supported"]))
    check("status line", report["status"] == "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL")
    check("no relabelling: audited verdicts are not restated",
          all("verdict" not in r for r in report["rows"]))
    check("scope names the excluded aggregate-only studies",
          len(report["scope"]["excluded"]) >= 5 and "SYNTH-2" in
          [e["id"] for e in report["scope"]["excluded"]])
    check("model calls zero", report.get("model_calls") == 0 and man.get("model_calls") == 0)
    check("external review not claimed",
          report.get("external_review") == "NOT_OBTAINED" and man.get("external_review") == "NOT_OBTAINED")

    # manifest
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
