#!/usr/bin/env python3
"""CSP-2 standalone verifier (record-level; imports no CAIN code)."""
from __future__ import annotations
import hashlib, json, math, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
STATUS = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"
POL = ("sia6", "split", "ctd", "oracle")
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
def sha(b): return hashlib.sha256(b).hexdigest()
def merkle(fs):
    l = sorted(sha(p.read_bytes()) for p in fs)
    while len(l) > 1:
        if len(l) % 2: l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")
def mean(xs): return sum(xs) / len(xs) if xs else 0.0
def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve(); ck, fail = [], []
    def check(n, ok, d=""):
        ck.append({"check": n, "ok": bool(ok), "detail": str(d)[:220]})
        if not ok: fail.append(n)
    rd = json.loads((root / "CSP2_ROWS.json").read_text()); rep = json.loads((root / "CSP2_RUN_REPORT.json").read_text())
    pre = json.loads((root / "CSP2_PREREGISTRATION.json").read_text()); frz = json.loads((root / "CSP2_ENGINE_FREEZE.json").read_text())
    rev = json.loads((root / "SALTS.revealed.json").read_text()); man = json.loads((root / "MANIFEST.json").read_text())
    body = {k: v for k, v in pre.items() if k != "prereg_sha256"}
    check("prereg hash", sha(canon(body)) == pre["prereg_sha256"])
    check("freeze binds prereg", frz["prereg_sha256"] == pre["prereg_sha256"] == rep["prereg_sha256"])
    check("engine freeze", frz["files"] == pre["engine_files"])
    salts = rev["salts"]
    check("salt commitment", sha(json.dumps(salts).encode()) == pre["salt_commitment"])
    check("salts used", rd["design"]["salts"] == salts == rep["design"]["salts"])
    check("sealed", rep.get("sealed") is True and rd.get("sealed") is True and not rep.get("pilot"))
    if fail:
        print(json.dumps({"checks": len(ck), "passed": sum(x["ok"] for x in ck), "failed": fail}, indent=1)); return 1
    regs = rd["design"]["regimes"]; rows = rd["rows"]; s1, s2 = salts
    cells = {}
    for s in salts:
        for rg in regs:
            for p in POL:
                rs = [r for r in rows if r["salt"] == s and r["regime"] == rg and r["policy"] == p]
                cells[f"{s}|{rg}|{p}"] = {"n": len(rs), "mean_true": mean([r["true_found"] for r in rs]),
                                          "mean_false": mean([r["false_found"] for r in rs]),
                                          "mean_budget": mean([r["budget_used"] for r in rs]),
                                          "max_budget": max(r["budget_used"] for r in rs)}
    check("world count", all(c["n"] == rd["design"]["worlds_per_cell"] for c in cells.values()))
    mism = [k for k, v in cells.items() if k not in rep["cells"] or any(abs(v[f] - rep["cells"][k][f]) > 1e-9 for f in v)]
    check("every cell recomputes", not mism, mism[:4])
    m = lambda rg, p, s, k="mean_true": cells[f"{s}|{rg}|{p}"][k]
    ld = {d: [r for r in regs if r.startswith(f"contrast|d{d:.2f}")] for d in (0.15, 0.25)}
    common = [r for r in regs if r.startswith("common")]
    nulls = [r for r in regs if r.startswith("null")]; avg = lambda p, s, rs: mean([m(r, p, s) for r in rs])
    def paired(s, a, b, rs_, sesoi=0.15):
        idx = {(r["regime"], r["world"], r["policy"]): r["true_found"] for r in rows if r["salt"] == s}
        d = [idx[(rg, w, a)] - idx[(rg, w, b)] for (rg, w, p) in list(idx) if p == a and rg in rs_]
        n = len(d); mu = mean(d); sd = math.sqrt(sum((x - mu) ** 2 for x in d) / (n - 1)); se = sd / math.sqrt(n)
        lo, hi = mu - 1.959964 * se, mu + 1.959964 * se; mde = 2.801585 * se
        out = ("CONFIRMED" if lo > 0 and mu >= sesoi else "NEGATIVE" if hi < 0 else
               "INFORMATIVE_NULL" if hi < sesoi else "UNDERPOWERED" if mde > sesoi else "SIGNIFICANT_BELOW_SESOI")
        return {"n": n, "mean": mu, "sd": sd, "ci95": [lo, hi], "mde80": mde, "outcome": out}
    def hyps(s, tag):
        ds15 = paired(s, "ctd", "split", ld[0.15]); ds25 = paired(s, "ctd", "split", ld[0.25])
        d615 = paired(s, "ctd", "sia6", ld[0.15]); d625 = paired(s, "ctd", "sia6", ld[0.25])
        return {
            f"H1_ctd_beats_split_at_0.15{tag}": ds15["outcome"] == "CONFIRMED",
            f"H2_ctd_no_harm_at_ceiling_0.25{tag}": avg("ctd", s, ld[0.25]) >= avg("split", s, ld[0.25]) - 0.05,
            f"H3_ctd_beats_sia6_at_0.15{tag}": d615["outcome"] == "CONFIRMED",
            f"H4_ctd_no_harm_vs_sia6_at_0.25{tag}": avg("ctd", s, ld[0.25]) >= avg("sia6", s, ld[0.25]) - 0.05,
            f"H5_gain_is_larger_when_harder{tag}": ds15["mean"] >= ds25["mean"] - 0.05,
            f"H6_common_mode_no_harm{tag}": avg("ctd", s, common) >= avg("split", s, common) - 0.05,
            f"H7_false_discoveries_bounded{tag}": all(m(r, "ctd", s, "mean_false") <= 0.05 for r in nulls),
            f"H8_budget_respected{tag}": all(c["max_budget"] <= rd["design"]["cap"] for k, c in cells.items() if not k.endswith("|oracle")),
        }, {"ds15": ds15, "ds25": ds25, "d615": d615, "d625": d625}
    h1, d1 = hyps(s1, ""); h2, d2 = hyps(s2, " (salt 2)"); hy = {**h1, **h2}
    hm = [k for k in hy if rep["hypotheses"][k]["supported"] != hy[k]]
    check("every hypothesis recomputes", not hm, hm[:3])
    check("hypothesis count", rep["hypotheses_supported"] == sum(hy.values()) and rep["hypotheses_total"] == len(hy))
    base = ["H1_ctd_beats_split_at_0.15", "H2_ctd_no_harm_at_ceiling_0.25", "H3_ctd_beats_sia6_at_0.15", "H4_ctd_no_harm_vs_sia6_at_0.25"]
    primary = all(hy[b] and hy[b + " (salt 2)"] for b in base)
    check("primary claim", rep.get("primary_claim_supported") == primary)
    check("verdict", rep["verdict"] == ("PROTOCOL_GAIN_REPLICATES" if primary else "NOT_SUPPORTED"))
    check("hard regime confirmed", hy["H1_ctd_beats_split_at_0.15"] and hy["H1_ctd_beats_split_at_0.15 (salt 2)"])
    dm = []
    for s, dd in ((s1, d1), (s2, d2)):
        k = "H1_ctd_beats_split_at_0.15" + ("" if s == s1 else " (salt 2)")
        if abs(rep["hypotheses"][k]["decidability"]["mean"] - dd["ds15"]["mean"]) > 1e-9: dm.append(k)
    check("decidability recomputes", not dm, dm)
    check("status", rep["status"] == STATUS == pre["status"])
    check("no model calls", rep.get("model_calls") == 0 and man.get("model_calls") == 0)
    check("external review not claimed", rep.get("external_review") == "NOT_OBTAINED")
    files = sorted(p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts and p.name not in
                   ("MANIFEST.json", "MERKLE_ROOT.txt", "VERIFICATION_RESULTS.json", "TAMPER_RESULTS.json"))
    mb = {k: man[k] for k in ("schema", "study", "status", "name", "created_at", "verifier", "pubkey_ed25519", "files", "merkle_root", "engine_withheld", "external_review", "model_calls")}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(man["pubkey_ed25519"])).verify(bytes.fromhex(man["signature"]), canon(mb)); check("manifest signature", True)
    except Exception: check("manifest signature", False)
    check("file hashes", all(man["files"].get(str(p.relative_to(root))) == sha(p.read_bytes()) for p in files))
    check("manifest set", sorted(man["files"]) == sorted(str(p.relative_to(root)) for p in files))
    check("merkle", man["merkle_root"] == merkle(files))
    check("source withheld", man.get("engine_withheld") is True and not any(p.suffix == ".py" and "verify" not in p.name for p in files))
    print(json.dumps({"checks": len(ck), "passed": sum(x["ok"] for x in ck), "failed": fail, "verdict": rep["verdict"], "primary": primary}, indent=1))
    return 0 if not fail else 1
if __name__ == "__main__":
    raise SystemExit(main())
