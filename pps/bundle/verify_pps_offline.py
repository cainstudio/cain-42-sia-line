#!/usr/bin/env python3
"""PPS-1 standalone verifier (record-level; imports no CAIN code)."""
from __future__ import annotations
import hashlib, json, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
STATUS = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"
POL = ("uniform", "pilot", "verify")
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
        ck.append({"check": n, "ok": bool(ok), "detail": str(d)[:200]})
        if not ok: fail.append(n)
    rd = json.loads((root / "PPS_ROWS.json").read_text()); rep = json.loads((root / "PPS_RUN_REPORT.json").read_text())
    pre = json.loads((root / "PPS_PREREGISTRATION.json").read_text()); frz = json.loads((root / "PPS_ENGINE_FREEZE.json").read_text())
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
    conds = list(rd["design"]["conditions"]); rows = rd["rows"]; s1, s2 = salts
    cells = {}
    for s in salts:
        for cond in conds:
            for p in POL:
                rs = [r for r in rows if r["salt"] == s and r["cond"] == cond and r["policy"] == p]
                cells[f"{s}|{cond}|{p}"] = {"n": len(rs), "mean_true": mean([r["true_found"] for r in rs]),
                                            "mean_false": mean([r["false_found"] for r in rs]),
                                            "max_budget": max(r["budget"] for r in rs)}
    check("world count", all(c["n"] == rd["design"]["worlds"] for c in cells.values()))
    mism = [k for k, v in cells.items() if k not in rep["cells"] or any(abs(v[f] - rep["cells"][k][f]) > 1e-9 for f in v)]
    check("every cell recomputes", not mism, mism[:4])
    c = lambda cond, pol, s, k="mean_false": cells[f"{s}|{cond}|{pol}"][k]
    hy = {}
    for s, tag in ((s1, ""), (s2, " (salt 2)")):
        hy[f"H1_transient_breaks_pilot{tag}"] = c("transient", "pilot", s) >= c("clean", "pilot", s) + 1.0
        hy[f"H2_verification_restores_transient{tag}"] = c("transient", "verify", s) <= 0.5
        hy[f"H3_verification_keeps_recall{tag}"] = c("transient", "verify", s, "mean_true") >= 5.0
        hy[f"H4_persistent_is_not_repaired{tag}"] = c("persistent", "verify", s) >= 2.0
        hy[f"H5_budget_respected{tag}"] = all(v["max_budget"] <= rd["design"]["budget"] for v in cells.values())
        hy[f"H6_persistent_beats_uniform{tag}"] = c("persistent", "verify", s) <= c("persistent", "uniform", s) + 0.5
    hm = [k for k in hy if rep["hypotheses"][k]["supported"] != hy[k]]
    check("every hypothesis recomputes", not hm, hm[:3])
    check("hypothesis count", rep["hypotheses_supported"] == sum(hy.values()) and rep["hypotheses_total"] == len(hy))
    base = ["H1_transient_breaks_pilot", "H2_verification_restores_transient", "H3_verification_keeps_recall",
            "H4_persistent_is_not_repaired", "H6_persistent_beats_uniform"]
    primary = all(hy[b] and hy[b + " (salt 2)"] for b in base)
    check("primary claim", rep.get("primary_claim_supported") == primary)
    check("verdict", rep["verdict"] == ("TRANSIENT_REPAIR_PERSISTENT_LIMIT" if primary else "NOT_SUPPORTED"))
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
