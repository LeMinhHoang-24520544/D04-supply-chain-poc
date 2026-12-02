#!/usr/bin/env python3
"""
benchmark/bench_benign_l3.py
False-positive rate of the full detector (L1+L2+L3) on REAL benign npm packages.

Layer 3 executes package code inside the sandbox harness, so:
  * run only in a dedicated VM that contains NO malware samples;
  * fetch while online, then cut the network, then run;
  * take a snapshot first and roll back afterwards.
The script refuses to run when these conditions are not met. There is no override flag.

  # online, inside the clean VM
  python3 benchmark/bench_benign_l3.py fetch --map ben_map.csv --split split.json
  python3 benchmark/bench_benign_l3.py fetch --records hook_benign_stress.json --tag hook
  # offline
  python3 benchmark/bench_benign_l3.py run --tag popular                       # Layer 3 in Docker (default)
  python3 benchmark/bench_benign_l3.py run --tag popular --sandbox inprocess   # legacy, for latency comparison
  python3 benchmark/bench_benign_l3.py run --tag hook

Container mode needs the image pulled once while online: docker pull node:22-alpine

ben_map.csv (pkg_id,name,version) and split.json contain names only, no package contents.
Measurement only: do not tune rules on the TEST half.
"""
import argparse
import csv
import hashlib
import io
import json
import math
import os
import platform
import shutil
import socket
import statistics
import subprocess
import sys
import tarfile
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
MAXB = 25 * 1024 * 1024
ALLOWED_VM = {"oracle", "vmware", "kvm", "qemu"}


def die(msg):
    sys.exit("TU CHOI CHAY: " + msg)


def virt():
    try:
        return subprocess.run(["systemd-detect-virt", "--vm"], capture_output=True, text=True).stdout.strip()
    except Exception:
        return ""


def online():
    for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53), ("registry.npmjs.org", 443)):
        try:
            socket.create_connection((host, port), timeout=3).close()
            return True
        except OSError:
            continue
    return False


def check_clean_vm():
    if platform.system() != "Linux":
        die("chi chay trong VM Linux, khong chay tren may that.")
    v = virt()
    if v not in ALLOWED_VM:
        die("khong nhan ra may ao (systemd-detect-virt --vm = %r)." % v)
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        die("khong chay bang root.")
    home = os.path.expanduser("~")
    for p in ("d04_real/real_dataset", "d04_real/combined", "d04_real/malicious-software-packages-dataset"):
        if os.path.exists(os.path.join(home, p)):
            die("thay ~/%s. Dung VM khac, khong chua mau doc." % p)
    try:
        mounts = open("/proc/mounts").read()
        if "vboxsf" in mounts or "hgfs" in mounts:
            die("dang gan thu muc chia se voi may that.")
    except OSError:
        pass


# ---------------- fetch ----------------
def get(url, tries=3):
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "npm-research-client"})
            with urllib.request.urlopen(req, timeout=40) as r:
                return r.read(MAXB + 1)
        except Exception:
            time.sleep(2 * (i + 1))
    return None


def fetch_one(item):
    pid, name, ver, out = item
    url = "https://registry.npmjs.org/%s/-/%s-%s.tgz" % (urllib.parse.quote(name, safe="@"), name.split("/")[-1], ver)
    data = get(url)
    if not data or len(data) > MAXB:
        return pid, None
    dest = os.path.join(out, pid)
    tmp = dest + ".tmp"
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as t:
            ms = [m for m in t.getmembers() if (m.isfile() or m.isdir()) and not m.name.startswith("/") and ".." not in m.name.split("/")]
            t.extractall(tmp, members=ms)
        tops = [d for d in os.listdir(tmp) if os.path.isfile(os.path.join(tmp, d, "package.json"))]
        src = "package" if "package" in tops else (tops[0] if tops else None)
        if not src:
            return pid, None
        shutil.move(os.path.join(tmp, src), dest)
        return pid, "sha512-" + hashlib.sha512(data).hexdigest()
    except Exception:
        return pid, None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def cmd_fetch(a):
    check_clean_vm()
    items = []
    if a.records:
        recs = json.load(open(a.records, encoding="utf-8"))["records"]
        items = [("%s-%04d" % (a.tag, i), r["name"], r["version"]) for i, r in enumerate(recs)]
    elif a.map:
        items = [(r["pkg_id"], r["name"], r["version"]) for r in csv.DictReader(open(a.map, encoding="utf-8"))]
        if not all(i[0].startswith("ben") for i in items):
            die("ben_map.csv co pkg_id khong bat dau bang 'ben': chi nhan goi sach.")
    else:
        die("can --map hoac --records.")
    split = json.load(open(a.split)) if a.split else {}
    out = os.path.join(a.data, a.tag)
    if os.path.exists(out):
        die("%s da ton tai, tu xoa neu muon tai lai." % out)
    os.makedirs(out)
    meta, miss = {}, []
    info = {p: (n, v) for p, n, v in items}
    with ThreadPoolExecutor(4) as ex:
        for pid, sha in ex.map(fetch_one, [(p, n, v, out) for p, n, v in items]):
            if sha:
                meta[pid] = {"name": info[pid][0], "version": info[pid][1], "sha512": sha, "split": split.get(pid, a.tag)}
            else:
                miss.append("%s@%s" % info[pid])
    json.dump({"label": "BENIGN (assumed)", "packages": meta, "missing": miss}, open(os.path.join(out, "manifest.json"), "w"), indent=1)
    print("Tai duoc %d/%d goi vao %s; thieu: %s" % (len(meta), len(items), out, miss[:10]))
    print("Bay gio NGAT MANG roi chay lenh run.")


# ---------------- run ----------------
def wilson(k, n, z=1.96):
    if not n:
        return 0.0, 0.0
    p, d = k / n, 1 + z * z / n
    c, m = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (c - m) / d * 100, (c + m) / d * 100


def cmd_run(a):
    check_clean_vm()
    if online():
        die("may ao con Internet. Ngat mang truoc.")
    os.environ["D04_SANDBOX_MODE"] = a.sandbox
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    from detector_core import layer3_sandbox as L3
    if a.sandbox == "container":
        if not L3.container_available():
            die("thieu Docker hoac image %s (docker pull khi con mang)." % L3.container_image())
        node = subprocess.run(["docker", "run", "--rm", "--network", "none", L3.container_image(), "node", "-v"],
                              capture_output=True, text=True).stdout.strip()
        node = "%s in %s (runtime %s)" % (node, L3.container_image(), os.environ.get("D04_SANDBOX_RUNTIME") or "runc")
    else:
        node = subprocess.run(["node", "-v"], capture_output=True, text=True).stdout.strip()
        if not node or int(node.lstrip("v").split(".")[0]) < 22:
            die("can Node >= 22 (dang co %r)." % node)
    out = os.path.join(a.data, a.tag)
    man = json.load(open(os.path.join(out, "manifest.json")))
    pk = man["packages"]
    commit = subprocess.run(["git", "-C", ROOT, "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    frozen = subprocess.run(["git", "-C", ROOT, "log", "-1", "--format=%h", "--", "scripts"], capture_output=True, text=True).stdout.strip()
    if subprocess.run(["git", "-C", ROOT, "status", "--porcelain", "--", "scripts"], capture_output=True, text=True).stdout.strip():
        die("thu muc scripts/ dang co thay doi chua commit.")

    import detector as D
    stat = {"spawned": 0, "timeout": 0, "nonzero": 0, "no_telemetry": 0}
    cur = {}
    real_run = subprocess.run

    def counted(cmd, *x, **k):
        is_l3 = isinstance(cmd, list) and any("sandbox_runner" in str(c) for c in cmd)
        if is_l3:
            stat["spawned"] += 1
            cur["spawned"] = True
            if a.sandbox == "inprocess":  # container: the docker CLI needs its env; isolation is inside
                k.setdefault("env", {"PATH": os.environ.get("PATH", ""), "HOME": "/nonexistent", "LANG": "C.UTF-8"})
        try:
            r = real_run(cmd, *x, **k)
        except subprocess.TimeoutExpired:
            if is_l3:
                stat["timeout"] += 1
                cur["timeout"] = True
            raise
        if is_l3 and r.returncode == 137:  # container killed by the inner timeout
            stat["timeout"] += 1
            cur["timeout"] = True
        elif is_l3:
            if r.returncode != 0:
                stat["nonzero"] += 1
            if D.TELEMETRY_PREFIX not in (r.stdout or ""):
                stat["no_telemetry"] += 1
                cur["no_telemetry"] = True
        return r

    subprocess.run = counted
    det = D.SupplyChainDetector(enable_whitelist=True, risk_threshold=a.threshold)

    # sanity: the sandbox must fire on the project's own harmless PoC
    cur.clear()
    chk = det.scan_package(os.path.join(ROOT, "packages", "uit-core-auth"))
    if chk.get("layer_scores", {}).get("layer_3_behavioral", 0) <= 0:
        die("Layer 3 khong ghi nhan hanh vi nao tren PoC uit-core-auth: moi truong chua chay dung Layer 3.")
    print("Kiem tra: Layer 3 hoat dong (uit-core-auth L3=%d)." % chk["layer_scores"]["layer_3_behavioral"])
    for k in stat:
        stat[k] = 0

    recs, t0 = [], time.perf_counter()
    ids = sorted(pk)[: a.limit or None]
    for i, pid in enumerate(ids, 1):
        cur.clear()
        t = time.perf_counter()
        try:
            r = det.scan_package(os.path.join(out, pid))
        except Exception as e:
            r = {"verdict": "ERROR", "risk_score": 0, "findings": [], "layer_scores": {}, "error": str(e)}
        l3 = r.get("layer_scores", {}).get("layer_3_behavioral", 0)
        recs.append({"pkg_id": pid, "name": pk[pid]["name"], "version": pk[pid]["version"], "split": pk[pid]["split"],
                     "verdict": r.get("verdict"), "risk": r.get("risk_score", 0), "static": r.get("risk_score", 0) - l3, "l3": l3,
                     "l3_spawned": bool(cur.get("spawned")), "l3_timeout": bool(cur.get("timeout")),
                     "ms": round((time.perf_counter() - t) * 1000, 1),
                     "rules": sorted({f["layer"] + ": " + f["rule"] for f in r.get("findings", []) if f["severity"] != "INFO"})})
        if i % 50 == 0 or i == len(ids):
            print("  %d/%d (%.0fs)" % (i, len(ids), time.perf_counter() - t0), flush=True)

    print("\ncommit %s, scripts/ khoa o %s, sandbox %s, node %s, VM %s, nguong %d" % (commit, frozen, a.sandbox, node, virt(), a.threshold))
    for grp in sorted({r["split"] for r in recs}) + (["TAT CA"] if len({r["split"] for r in recs}) > 1 else []):
        rs = [r for r in recs if grp in ("TAT CA", r["split"])]
        n = len(rs)
        for label, key in (("L1+L2", "static"), ("L1+L2+L3", "risk")):
            k = sum(r[key] >= a.threshold for r in rs)
            lo, hi = wilson(k, n)
            print("  %-8s %-9s FP %3d/%3d  FPR %5.2f%%  (95%%: %.2f-%.2f)" % (grp, label, k, n, 100 * k / n, lo, hi))
        new = [r for r in rs if r["risk"] >= a.threshold > r["static"]]
        print("           bao nham THEM do Layer 3: %d; goi co L3>0: %d" % (len(new), sum(r["l3"] > 0 for r in rs)))
    lat = sorted(r["ms"] for r in recs)
    print("  Hop cat duoc khoi chay: %d, het gio: %d, thoat khac 0: %d, khong co telemetry: %d" % (stat["spawned"], stat["timeout"], stat["nonzero"], stat["no_telemetry"]))
    print("  ERROR: %d" % sum(r["verdict"] == "ERROR" for r in recs))
    print("  Do tre TB %.0f, trung vi %.0f, p95 %.0f ms/goi" % (statistics.mean(lat), statistics.median(lat), lat[int(.95 * (len(lat) - 1))]))
    res = os.path.join(ROOT, "logs", "benign_l3_%s_%s.json" % (a.tag, a.sandbox))
    os.makedirs(os.path.dirname(res), exist_ok=True)
    json.dump({"commit": commit, "scripts_commit": frozen, "node": node, "sandbox_mode": a.sandbox, "threshold": a.threshold, "sandbox": stat, "records": recs}, open(res, "w"), indent=1)
    print("Da ghi", os.path.abspath(res))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("--map")
    f.add_argument("--records")
    f.add_argument("--split")
    f.add_argument("--tag", default="popular")
    r = sub.add_parser("run")
    r.add_argument("--tag", default="popular")
    r.add_argument("--threshold", type=int, default=35)
    r.add_argument("--limit", type=int, default=0)
    r.add_argument("--sandbox", choices=("container", "inprocess"), default="container")
    for p in (f, r):
        p.add_argument("--data", default=os.path.join(ROOT, "benign_l3_data"))
    a = ap.parse_args()
    (cmd_fetch if a.cmd == "fetch" else cmd_run)(a)


if __name__ == "__main__":
    main()
