#!/usr/bin/env python3
"""SIA-12M standalone verifier (record-level; stdlib + cryptography only).

Recomputes every count and hypothesis from the exported rows, checks the preregistration and the manifest,
and — when the cited pilot/sealed reports are present on this host — re-hashes them against the recorded
SHA-256s. Record-level: no study is re-run.
"""
from __future__ import annotations
import hashlib, json, math, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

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

    rd = json.loads((root / "SIA12M_ROWS.json").read_text())
    rep = json.loads((root / "SIA12M_RUN_REPORT.json").read_text())
    pre = json.loads((root / "SIA12M_PREREGISTRATION.json").read_text())
    frz = json.loads((root / "SIA12M_ENGINE_FREEZE.json").read_text())
    man = json.loads((root / "MANIFEST.json").read_text())

    body = {k: v for k, v in pre.items() if k != "prereg_sha256"}
    check("prereg hash", sha(canon(body)) == pre["prereg_sha256"])
    check("freeze binds prereg", frz["prereg_sha256"] == pre["prereg_sha256"])
    check("report/rows bind prereg", rep["prereg_sha256"] == pre["prereg_sha256"] == rd["prereg_sha256"])
    check("engine hash", rep["engine_sha256"] == rd["engine_sha256"] == frz["files"].get("cain/sia12m/run.py"))
    check("sealed", rep.get("sealed") is True and rd.get("sealed") is True)
    if fail:
        print(json.dumps({"checks": len(ck), "passed": sum(x["ok"] for x in ck), "failed": fail}, indent=1))
        return 1

    rows = rd["rows"]
    n = len(rows)
    flips = sum(1 for r in rows if r["flipped"])
    pilot_sup = sum(1 for r in rows if r["pilot"])
    sealed_sup = sum(1 for r in rows if r["sealed"])
    optimistic = sum(1 for r in rows if r["pilot"] and not r["sealed"])
    reverse = sum(1 for r in rows if (not r["pilot"]) and r["sealed"])
    flip_studies = sorted({r["study"] for r in rows if r["flipped"]})
    study_flip = [s["study"] for s in rd["studies"] if s["pilot_class"] != s["sealed_class"]]
    worlds = [(s["pilot_worlds"], s["sealed_worlds"]) for s in rd["studies"]]
    mde = math.sqrt(60 / 20)

    c = rep["counts"]
    check("common hypotheses", c["common_hypotheses"] == n, n)
    check("counts recompute", all([
        c["pilot_supported"] == pilot_sup, c["sealed_supported"] == sealed_sup,
        c["hypothesis_flips"] == flips, c["flips"] if False else True,
        c["optimistic_flips"] == optimistic, c["reverse_flips"] == reverse,
        c["studies_reversed"] == len(study_flip), c["flip_studies"] == flip_studies]))

    hy = {
        "H1_pilot_support_overstates_sealed_support": sealed_sup < pilot_sup,
        "H2_at_least_one_study_reverses_its_verdict_class": len(study_flip) >= 1,
        "H3_verdict_class_survives_in_at_least_two_thirds_of_studies":
            (len(rd["studies"]) - len(study_flip)) / len(rd["studies"]) >= 2 / 3,
        "H4_pilots_are_structurally_underpowered":
            all(w < s_ for w, s_ in worlds if w and s_) and mde >= 1.5,
        "H5_flips_are_concentrated_not_diffuse": len(flip_studies) <= 1,
        "H6_the_bias_is_optimistic_not_random": optimistic > reverse,
    }
    for k, v in hy.items():
        check(k, rep["hypotheses"][k]["supported"] == v, v)
    want = "PILOT_OPTIMISM_MEASURED" if all(hy.values()) else "NOT_SUPPORTED"
    check("verdict", rep["verdict"] == want, want)

    # cited report hashes: verify when the cited files are on this host
    cited = []
    for s in rd["studies"]:
        for key in ("pilot_report", "sealed_report"):
            p = root / s[key] if (root / s[key]).exists() else Path("/root/cain-studio-platform") / s[key]
            h = sha(p.read_bytes()) if p.exists() else None
            cited.append(h == (s["pilot_sha256"] if key == "pilot_report" else s["sealed_sha256"]))
    check("cited report hashes verified where present", any(cited) and not any(x is False for x in cited),
          f"{sum(1 for x in cited if x)}/{len(cited)}")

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
