#!/usr/bin/env python3
"""
benchmark/heldout/run_heldout.py
Scores the frozen detector on the held-out set. Statistical unit = template.
A template counts as flagged when at least half of its packages reach the threshold.

  python3 benchmark/heldout/run_heldout.py --static-only     # L1+L2, executes nothing
  python3 benchmark/heldout/run_heldout.py                   # L1+L2+L3, run inside the demo VM
"""
import argparse
import hashlib
import json
import math
import os
import subprocess
import sys
import time
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..")
sys.path.insert(0, os.path.join(ROOT, "scripts"))


def git(*a):
    try:
        return subprocess.run(["git", "-C", ROOT] + list(a), capture_output=True, text=True).stdout.strip()
    except Exception:
        return "?"


def wilson(k, n, z=1.96):
    if not n:
        return 0.0, 0.0
    p, d = k / n, 1 + z * z / n
    c, m = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (c - m) / d, (c + m) / d


def dataset_sha(root, pk):
    h = hashlib.sha256()
    for pid in pk:
        rels = []
        for d, _, fs in os.walk(os.path.join(root, pid)):
            rels += [os.path.relpath(os.path.join(d, f), os.path.join(root, pid)).replace("\\", "/") for f in fs]
        for rel in sorted(rels):
            h.update((pid + "/" + rel + "\0" + open(os.path.join(root, pid, rel), encoding="utf-8", newline="").read()).encode())
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default="./generated_heldout")
    ap.add_argument("--threshold", type=int, default=35)
    ap.add_argument("--static-only", action="store_true")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    meta = json.load(open(os.path.join(args.dataset, "ground_truth.json")))
    pk = meta["packages"]
    if dataset_sha(args.dataset, pk) != meta["sha256"]:
        sys.exit("SHA-256 khong khop: tap du lieu da bi sua. Sinh lai bang gen_heldout.py.")
    commit = git("rev-parse", "--short", "HEAD")
    last = git("log", "-1", "--format=%h", "--", "scripts")
    dirty = git("status", "--porcelain", "--", "scripts")
    import detector as D
    if args.static_only:
        D.SupplyChainDetector.analyze_behavioral_sandbox = lambda self, *a, **k: (0, [])
    det = D.SupplyChainDetector(enable_whitelist=True, risk_threshold=args.threshold)
    rows = []
    for pid, g in pk.items():
        t = time.perf_counter()
        r = det.scan_package(os.path.join(args.dataset, pid))
        l3 = r.get("layer_scores", {}).get("layer_3_behavioral", 0)
        rows.append(dict(g, pkg_id=pid, risk=r["risk_score"], static=r["risk_score"] - l3, l3=l3,
                         ms=round((time.perf_counter() - t) * 1000, 1), rules=sorted({f["rule"] for f in r["findings"] if f["severity"] != "INFO"})))
    thr = args.threshold

    def rate(sel, key):
        tm = defaultdict(list)
        for r in rows:
            if sel(r):
                tm[r["template"]].append(r[key] >= thr)
        k = sum(1 for v in tm.values() if sum(v) * 2 >= len(v))
        return k, len(tm)

    def show(name, sel):
        s = rate(sel, "static")
        f = rate(sel, "risk")
        if s[1] == 0:  # e.g. a concealment used only by malicious templates: no benign group
            return
        lo, hi = wilson(*s)
        txt = "  %-26s L1+L2: %2d/%2d (%5.1f%%, 95%% %4.1f-%4.1f)" % (name, s[0], s[1], 100 * s[0] / s[1], 100 * lo, 100 * hi)
        if not args.static_only:
            lo, hi = wilson(*f)
            txt += "   3 lop: %2d/%2d (%5.1f%%, 95%% %4.1f-%4.1f)" % (f[0], f[1], 100 * f[0] / f[1], 100 * lo, 100 * hi)
        print(txt)

    mal = lambda r: r["true_label"] == "MALICIOUS"
    ben = lambda r: r["true_label"] == "BENIGN"
    print("commit %s | lan sua scripts/ cuoi: %s%s | sha %s" % (commit, last, " | SCRIPTS DANG BI SUA" if dirty else "", meta["sha256"][:16]))
    print("== Don vi: KHUON ==")
    show("Phat hien (doc)", mal)
    show("Bao nham (sach)", ben)
    print("== Don vi: GOI (bat ky goi nao vuot nguong deu tinh) ==")
    for name, sel in (("Phat hien (doc)", mal), ("Bao nham (sach)", ben)):
        rs = [r for r in rows if sel(r)]
        txt = "  %-26s" % name
        for lab, key in (("L1+L2", "static"), ("3 lop", "risk")):
            if lab == "3 lop" and args.static_only:
                continue
            k = sum(r[key] >= thr for r in rs)
            lo, hi = wilson(k, len(rs))
            txt += " %s: %3d/%3d (%5.1f%%, 95%% %4.1f-%4.1f)" % (lab, k, len(rs), 100 * k / len(rs), 100 * lo, 100 * hi)
        print(txt)
    for dim in ("trigger", "conceal", "gate"):
        print("-- theo", dim)
        for v in sorted({r[dim] for r in rows}):
            show("doc  " + v, lambda r, v=v: mal(r) and r[dim] == v)
            show("sach " + v, lambda r, v=v: ben(r) and r[dim] == v)
    print("-- theo hanh vi (don vi: GOI)")
    for v in sorted({r["action"] for r in rows}):
        rs = [r for r in rows if r["action"] == v]
        print("  %-18s L1+L2 %3d/%3d   3 lop %3d/%3d" % (v, sum(r["static"] >= thr for r in rs), len(rs), sum(r["risk"] >= thr for r in rs), len(rs)))
    pairs = defaultdict(dict)
    for r in rows:
        pairs[r["pair"]].setdefault(r["true_label"], []).append(r["risk"] >= thr)
    ok = sum(1 for v in pairs.values() if sum(v["MALICIOUS"]) * 2 >= len(v["MALICIOUS"]) and not sum(v["BENIGN"]) * 2 >= len(v["BENIGN"]))
    print("Cap phan biet dung (bat ban doc VA cho qua ban sach): %d/%d" % (ok, len(pairs)))
    print("Do tre TB: %.0f ms/goi" % (sum(r["ms"] for r in rows) / len(rows)))
    out = args.out or os.path.join(ROOT, "logs", "heldout_%s.json" % ("static" if args.static_only else "full"))
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    json.dump({"commit": commit, "scripts_commit": last, "dirty": bool(dirty), "sha256": meta["sha256"], "static_only": args.static_only, "rows": rows}, open(out, "w"), indent=1)
    print("Da ghi", os.path.abspath(out))


if __name__ == "__main__":
    main()
