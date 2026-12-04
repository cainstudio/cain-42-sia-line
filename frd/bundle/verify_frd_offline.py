#!/usr/bin/env python3
"""FRD-1 standalone verifier (record-level; imports no CAIN code)."""
from __future__ import annotations
import hashlib, json, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
STATUS = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
def sha(b): return hashlib.sha256(b).hexdigest()
def merkle(fs):
    l = sorted(sha(p.read_bytes()) for p in fs)
    while len(l) > 1:
        if len(l) % 2: l.append(l[-1])
        l = [sha((l[i]+l[i+1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")
def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve(); ck, fail = [], []
    def check(n, ok, d=""):
        ck.append({"check": n, "ok": bool(ok), "detail": str(d)[:200]})
        if not ok: fail.append(n)
    rep = json.loads((root/"FRD_RUN_REPORT.json").read_text()); rd = json.loads((root/"FRD_ROWS.json").read_text())
    seals = json.loads((root/"SEALS.json").read_text())["seals"]; man = json.loads((root/"MANIFEST.json").read_text())
    check("verdict", rep["verdict"] == "FRONTIER_DOCKET_VERIFIED")
    check("all seals allowed", rep["all_seals_allowed"] is True)
    okrows = True
    for r in rep["rows"]:
        src = json.loads((root/"sources"/(r["bundle"]+".json")).read_text())
        s = seals.get(r["bundle"], {})
        good = (src.get("seal_number") == r["seal_number"] and src.get("verdict") == r["verdict"]
                and src.get("merkle_root") == r["merkle_root"] == s.get("merkle_root")
                and s.get("verdict") == "ALLOWED" and r["root_matches"])
        okrows = okrows and good
    check("every row matches its snapshot and seal", okrows)
    counts = {c: sum(1 for r in rep["rows"] if r["class"] == c) for c in ("POSITIVE","REPLICATION","BOUNDARY","NEGATIVE","REPRODUCTION")}
    check("counts", counts == rep["counts"] == rd["counts"])
    check("plateau statement", rep["plateau"]["measured_capability_gain_beyond_CSP2"] is False and len(rep["plateau"]["gates_for_next_cycle"]) >= 4)
    check("status", rep["status"] == STATUS)
    check("no model calls", rep.get("model_calls") == 0 and man.get("model_calls") == 0)
    check("external review not claimed", rep.get("external_review") == "NOT_OBTAINED")
    files = sorted(p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts and p.name not in
                   ("MANIFEST.json","MERKLE_ROOT.txt","VERIFICATION_RESULTS.json","TAMPER_RESULTS.json"))
    mb = {k: man[k] for k in ("schema","study","status","name","created_at","verifier","pubkey_ed25519","files","merkle_root","engine_withheld","external_review","model_calls")}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(man["pubkey_ed25519"])).verify(bytes.fromhex(man["signature"]), canon(mb)); check("manifest signature", True)
    except Exception: check("manifest signature", False)
    check("file hashes", all(man["files"].get(str(p.relative_to(root))) == sha(p.read_bytes()) for p in files))
    check("merkle", man["merkle_root"] == merkle(files))
    print(json.dumps({"checks": len(ck), "passed": sum(x["ok"] for x in ck), "failed": fail, "verdict": rep["verdict"]}, indent=1))
    return 0 if not fail else 1
if __name__ == "__main__":
    raise SystemExit(main())
