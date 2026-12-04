#!/usr/bin/env python3
"""SIA-2 standalone verifier (record-level)."""
from __future__ import annotations

import hashlib, json, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

POLICIES = ("fixed", "halving", "screen", "oracle")
DELTAS = (0.15, 0.20, 0.25)
TRUE_N = 3


def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
def sha(b): return hashlib.sha256(b).hexdigest()


def merkle(files):
    l = sorted(sha(p.read_bytes()) for p in files)
    while len(l) > 1:
        if len(l) % 2: l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")


def cells(rows_doc):
    rows = rows_doc["rows"]; out = {}
    for salt in rows_doc["design"]["salts"]:
        for delta in DELTAS:
            for p in POLICIES:
                rs = [r for r in rows if r["salt"] == salt and abs(r["delta"] - delta) < 1e-12
                      and r["policy"] == p]
                n = len(rs); tf = sum(r["true_found"] for r in rs); ff = sum(r["false_found"] for r in rs)
                sn = sum(r["selected_n"] for r in rs)
                out[f"{salt}|{delta:.2f}|{p}"] = {
                    "n": n, "mean_true": tf / n, "mean_false": ff / n,
                    "recall": tf / (n * TRUE_N), "precision": (tf / sn) if sn else 0.0,
                    "mean_selected": sn / n,
                    "mean_budget": sum(r["budget_used"] for r in rs) / n,
                }
    return out


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    ck, fail = [], []
    def check(n, ok, d=""):
        ck.append({"check": n, "ok": bool(ok), "detail": str(d)[:300]})
        if not ok: fail.append(n)

    rd = json.loads((root / "SIA2_ROWS.json").read_text())
    rep = json.loads((root / "SIA2_RUN_REPORT.json").read_text())
    pre = json.loads((root / "SIA2_PREREGISTRATION.json").read_text())
    frz = json.loads((root / "SIA2_ENGINE_FREEZE.json").read_text())
    man = json.loads((root / "MANIFEST.json").read_text())

    body = {k: v for k, v in pre.items() if k != "prereg_sha256"}
    check("preregistration hash", hashlib.sha256(canon(body)).hexdigest() == pre["prereg_sha256"])
    check("freeze binds prereg", frz["prereg_sha256"] == pre["prereg_sha256"])
    check("report/rows bind prereg", rep["prereg_sha256"] == pre["prereg_sha256"]
          and rd["prereg_sha256"] == pre["prereg_sha256"])
    check("report/rows bind engine", rep["engine_sha256"] == frz["files"]
          and rd["engine_sha256"] == frz["files"])
    check("sealed", rep.get("sealed") is True and rd.get("sealed") is True)

    c = cells(rd)
    mism = []
    for k, v in c.items():
        w = rep["cells"].get(k)
        if not w: mism.append(k + ".missing"); continue
        for f in ("n",):
            if v[f] != w[f]: mism.append(f"{k}.{f}")
        for f in ("mean_true", "mean_false", "recall", "precision", "mean_selected", "mean_budget"):
            if abs(v[f] - w[f]) > 1e-12: mism.append(f"{k}.{f}")
    check("every cell recomputes", not mism, mism[:6])

    def m(p, d, salt=rd["design"]["salts"][0], key="mean_true"):
        return c[f"{salt}|{d:.2f}|{p}"][key]
    hy = {
        "H1_halving_beats_fixed_at_020": m("halving", 0.20) - m("fixed", 0.20) >= 0.5,
        "H2_false_discoveries_bounded": all(m("halving", d, key="mean_false") <= 0.25 for d in DELTAS),
        "H3_halving_beats_screen": m("halving", 0.20) - m("screen", 0.20) >= 0.5,
        "H4_sparse_frontier": m("halving", 0.25) >= 2.0,
        "H5_replication": m("halving", 0.20, rd["design"]["salts"][1]) - m("fixed", 0.20, rd["design"]["salts"][1]) >= 0.5,
        "H6_oracle_sanity": m("oracle", 0.20) == 3.0,
    }
    for k, v in hy.items():
        check(f"{k}", rep["hypotheses"][k]["supported"] == v)
    check("verdict", rep["verdict"] == "SPARSE_DISCOVERY_FRONTIER_SUPPORTED")
    check("status", rep["status"] == "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL")
    check("no model calls", rep.get("model_calls") == 0 and man.get("model_calls") == 0)
    check("external review not claimed", rep.get("external_review") == "NOT_OBTAINED")

    files = sorted(p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts
                   and p.name not in ("MANIFEST.json", "MERKLE_ROOT.txt", "VERIFICATION_RESULTS.json", "TAMPER_RESULTS.json"))
    mb = {k: man[k] for k in ("schema", "study", "status", "name", "created_at", "verifier", "pubkey_ed25519",
                              "files", "merkle_root", "engine_withheld", "external_review", "model_calls")}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(man["pubkey_ed25519"])).verify(
            bytes.fromhex(man["signature"]), canon(mb)); check("manifest signature", True)
    except Exception: check("manifest signature", False)
    check("file hashes", all(man["files"].get(str(p.relative_to(root))) == sha(p.read_bytes()) for p in files))
    check("manifest file set", sorted(man["files"]) == sorted(str(p.relative_to(root)) for p in files))
    check("merkle", man["merkle_root"] == merkle(files))
    check("source withheld", man.get("engine_withheld") is True
          and not any(p.suffix == ".py" and "verify" not in p.name for p in files))
    print(json.dumps({"checks": len(ck), "passed": sum(1 for x in ck if x["ok"]), "failed": fail,
                      "verdict": rep["verdict"], "headline": rep["headline"]}, indent=1))
    return 0 if not fail else 1


if __name__ == "__main__":
    raise SystemExit(main())
