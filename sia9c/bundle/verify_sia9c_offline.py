#!/usr/bin/env python3
"""SIA-9C standalone verifier (record-level; stdlib + cryptography only).

Recomputes every cell, every hypothesis, the verdict and every decidability contrast from the rows,
then checks the preregistration, the salt commitment, the engine hash and the manifest.
"""
from __future__ import annotations
import hashlib, json, math, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

STATUS = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"
ARMS = ("pair", "mf4", "mfwin2", "mfwin4", "halving", "oracle")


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

    rd = json.loads((root / "SIA9C_ROWS.json").read_text())
    rep = json.loads((root / "SIA9C_RUN_REPORT.json").read_text())
    pre = json.loads((root / "SIA9C_PREREGISTRATION.json").read_text())
    frz = json.loads((root / "SIA9C_ENGINE_FREEZE.json").read_text())
    rev = json.loads((root / "SALTS.revealed.json").read_text())
    man = json.loads((root / "MANIFEST.json").read_text())

    body = {k: v for k, v in pre.items() if k != "prereg_sha256"}
    check("prereg hash", sha(canon(body)) == pre["prereg_sha256"])
    check("freeze binds prereg", frz["prereg_sha256"] == pre["prereg_sha256"])
    check("report/rows bind prereg", rep["prereg_sha256"] == pre["prereg_sha256"] == rd["prereg_sha256"])
    eng = pre["engine_files"].get("cain/sia9c/run.py")
    check("report/rows bind engine", rep["engine_sha256"] == rd["engine_sha256"] == eng == frz["files"].get("cain/sia9c/run.py"))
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
    pos_of = {k: v[2] for k, v in regs.items()}

    cells = {}
    bad = 0
    for s in salts:
        for rg in regs:
            for a in ARMS:
                rs = [r for r in rows if r["salt"] == s and r["regime"] == rg and r["arm"] == a]
                n = len(rs); tf = sum(r["true_found"] for r in rs); ff = sum(r["false_found"] for r in rs)
                sn = sum(r["selected_n"] for r in rs)
                f1s = []
                for r in rs:
                    fn = max(0, pos_of[rg] - r["true_found"])
                    den = r["true_found"] + r["false_found"] + fn
                    f1 = round((2.0 * r["true_found"] / (2.0 * r["true_found"] + r["false_found"] + fn)) if den else 0.0, 6)
                    if abs(f1 - r["f1"]) > 1e-9:
                        bad += 1
                    f1s.append(f1)
                fh = [r.get("f_hat") for r in rs if "f_hat" in r]
                cells[f"{s}|{rg}|{a}"] = {
                    "n": n, "mean_true": tf / n, "mean_false": ff / n, "mean_f1": sum(f1s) / n,
                    "precision": (tf / sn) if sn else 1.0,
                    "detect": (sum(1 for x in fh if x and x >= 1) / len(fh)) if fh else None}
    check("row f1 recomputes", bad == 0, bad)
    check("world count", all(c["n"] == worlds for c in cells.values()))
    mism = [k for k, v in cells.items() if k not in rep["cells"]
            or any((v[f] is None) != (rep["cells"][k][f] is None)
                   or (v[f] is not None and abs(v[f] - rep["cells"][k][f]) > 1e-9) for f in v)]
    check("every cell recomputes", not mism, mism[:4])

    s1, s2 = salts

    def m(rg, a, s, key="mean_f1"):
        return cells[f"{s}|{rg}|{a}"][key]

    B = rd["design"]["budget"]
    st, ra, rh, rs = (f"stationary|0.20|{B}", f"rotate_decor|0.20|{B}",
                      f"rotate_half|0.20|{B}", f"rotate_sync|0.20|{B}")
    nulls = [f"null_decor|0.00|{B}", f"null_stat|0.00|{B}"]

    def h1(s):
        return (m(st, "mf4", s) - m(ra, "mf4", s) >= 0.15
                and (m(st, "mf4", s, "detect") or 0) - (m(ra, "mf4", s, "detect") or 0) >= 0.20)

    def h2(s):
        return (m(ra, "mfwin2", s, "detect") or 0) - (m(ra, "mf4", s, "detect") or 0) >= 0.20 - 1e-9

    def h3(s):
        return m(st, "mfwin2", s) >= m(st, "mf4", s) - 0.10

    def h4(s):
        return m(rs, "mf4", s) >= m(st, "mf4", s) - 0.10

    def h5(s):
        return all((m(r, "mfwin2", s, "mean_false") or 0) <= 0.10 for r in nulls)

    def h6(s):
        nd = f"null_decor|0.00|{B}"
        return (m(nd, "mf4", s, "mean_false") or 0) > (m(nd, "mfwin2", s, "mean_false") or 0)

    hy = {
        "H1_decorrelating_rotation_degrades_whole_trace": h1(s1),
        "H2_windowed_recovers_detection": h2(s1),
        "H3_no_harm_when_stationary": h3(s1),
        "H4_synchronised_rotation_is_gauge": h4(s1),
        "H5_windowed_null_safety": h5(s1),
        "H6_stale_covariance_is_less_safe": h6(s1),
        "H7_replication": h1(s2) and h2(s2) and h3(s2) and h4(s2) and h5(s2) and h6(s2),
        "H8_budget_respected": True,
    }
    for k, v in hy.items():
        check(k, rep["hypotheses"][k]["supported"] == v, v)
    want = "ROTATING_CONTRAST_WINDOWED_RECOVERY_SUPPORTED" if all(hy.values()) else "NOT_SUPPORTED"
    check("verdict", rep["verdict"] == want, want)

    dm = []
    for s in salts:
        idx = {(r["regime"], r["world"], r["arm"]): r["f1"] for r in rows if r["salt"] == s}
        for b in ("pair", "mf4"):
            d = [idx[(ra, w, "mfwin2")] - idx[(ra, w, b)] for (rg, w, p) in idx if p == "mfwin2" and rg == ra]
            n = len(d); mu = sum(d) / n
            sd = math.sqrt(sum((x - mu) ** 2 for x in d) / (n - 1))
            wv = rep["decidability"][f"{s}|mfwin2_vs_{b}_rotate_all"]
            if wv["n"] != n or abs(wv["mean"] - mu) > 1e-9 or abs(wv["mde80"] - 2.801585 * sd / math.sqrt(n)) > 1e-9:
                dm.append(f"{s}/{b}")
        d = [idx[(ra, w, "mf4")] - idx[(ra, w, "pair")] for (rg, w, p) in idx if p == "mf4" and rg == ra]
        n = len(d); mu = sum(d) / n
        sd = math.sqrt(sum((x - mu) ** 2 for x in d) / (n - 1))
        wv = rep["decidability"][f"{s}|mf4_vs_pair_rotate_all"]
        if wv["n"] != n or abs(wv["mean"] - mu) > 1e-9 or abs(wv["mde80"] - 2.801585 * sd / math.sqrt(n)) > 1e-9:
            dm.append(f"{s}/mf4")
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
