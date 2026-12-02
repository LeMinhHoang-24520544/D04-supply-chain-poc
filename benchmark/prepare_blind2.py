#!/usr/bin/env python3
"""
benchmark/prepare_blind2.py
Builds BLIND SET 2: new DataDog malicious samples + new benign npm packages, disjoint
from the first 1000-package corpus. It only downloads, unzips and moves files; it NEVER
executes package code. Run inside the isolated analysis VM (see benchmark/README.md).

  # online
  python3 benchmark/prepare_blind2.py pick-mal --n 300 --seed <so tu chon>
  cd ~/d04_real/malicious-software-packages-dataset && \
      git sparse-checkout add --no-cone --stdin < ~/d04_blind2/pick2.txt
  python3 benchmark/prepare_blind2.py extract-mal
  python3 benchmark/prepare_blind2.py get-ben --n 300 --seed <so tu chon>
  python3 benchmark/prepare_blind2.py make-gt
  # offline, after the detector is frozen (static only, measured once)
  python3 benchmark/bench_real.py --dataset ~/d04_blind2/combined --split ~/d04_blind2/split.json \
      --out-dir ~/d04_blind2/logs --part test --final --tag blind2

Everything is labelled split=test. Do not look at errors and then re-tune and re-run.
"""
import argparse
import csv
import json
import os
import random
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request

OLD = os.path.expanduser("~/d04_real")
NEW = os.path.expanduser("~/d04_blind2")
DD = OLD + "/malicious-software-packages-dataset"
MAXB = 20 * 1024 * 1024
WORDS = ["array", "string", "color", "stream", "config", "format", "path", "json", "cache", "event", "queue", "time",
         "image", "markdown", "schema", "router", "server", "client", "token", "hash", "env", "file", "glob", "lint",
         "style", "icon", "chart", "table", "form", "input", "test", "mock", "debug", "log", "promise", "retry", "uuid",
         "number", "math", "url", "query", "cookie", "session", "socket", "worker", "plugin", "loader", "babel",
         "webpack", "vite", "react", "vue", "svelte", "angular", "express", "koa", "cli", "prompt", "terminal", "diff"]


def die(m):
    sys.exit("[DUNG] " + m)


def zip_name(z):  # samples/npm/<category>/<name...>/<version>/<file>.zip
    parts = z.strip("/").split("/")
    return "/".join(parts[3:-2]) if len(parts) > 5 else parts[-2]


def old_names():
    names = set()
    gt = OLD + "/combined/ground_truth.json"
    if os.path.exists(gt):
        names |= {p["name"] for p in json.load(open(gt))["packages"].values()}
    for f in (OLD + "/ben_map.csv",):
        if os.path.exists(f):
            names |= {r["name"] for r in csv.DictReader(open(f, encoding="utf-8")) if r.get("name")}
    return names


def cmd_pick_mal(a):
    allz = [l.strip() for l in open(OLD + "/all_zips.txt") if l.strip()]
    used = {l.strip().lstrip("/") for l in open(OLD + "/pick.txt") if l.strip()}
    seen = old_names() | {zip_name(z) for z in used}
    pool = sorted({z for z in allz if z.lstrip("/") not in used and zip_name(z) not in seen})
    by_name = {}
    for z in pool:  # one zip per package name, so near-duplicates do not inflate recall
        by_name.setdefault(zip_name(z), z)
    rng = random.Random(a.seed)
    pick = rng.sample(sorted(by_name.values()), min(a.n, len(by_name)))
    os.makedirs(NEW, exist_ok=True)
    with open(NEW + "/pick2.txt", "w") as f:
        f.writelines("/" + z.lstrip("/") + "\n" for z in sorted(pick))
    print("Kho %d zip, con %d ten moi; da chon %d -> %s/pick2.txt" % (len(allz), len(by_name), len(pick), NEW))


def cmd_extract_mal(a):
    out = NEW + "/real_dataset"
    if os.path.exists(out):
        die(out + " da ton tai.")
    os.makedirs(out)
    rows = []
    for i, z in enumerate((l.strip().lstrip("/") for l in open(NEW + "/pick2.txt") if l.strip()), 1):
        pid = "mal2-%05d" % i
        t = tempfile.mkdtemp()
        try:
            r = subprocess.run(["unzip", "-q", "-o", "-P", "infected", os.path.join(DD, z), "-d", t], capture_output=True)
            if r.returncode != 0:
                print("unzip loi:", z)
                continue
            cands = []
            for d, _, fs in os.walk(t):
                if "package.json" in fs and os.path.basename(d) == "package":
                    cands.append(d)
            if not cands:
                print("khong co package.json:", z)
                continue
            shutil.move(min(cands, key=len), os.path.join(out, pid))
            rows.append((pid, z.split("/")[2], z))
        finally:
            shutil.rmtree(t, ignore_errors=True)
    with open(NEW + "/mal2_map.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["pkg_id", "category", "zip"])
        w.writerows(rows)
    print("Giai nen %d goi vao %s" % (len(rows), out))


def get(url, tries=3):
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "nt230-lab"})
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.read(MAXB + 1)
        except Exception:
            time.sleep(2 * (i + 1))
    return None


def cmd_get_ben(a):
    out = NEW + "/benign_dataset"
    if os.path.exists(out):
        die(out + " da ton tai.")
    rng = random.Random(a.seed)
    bad = old_names()
    if os.path.exists(OLD + "/all_zips.txt"):  # never take a name that appears in the malware corpus
        bad |= {zip_name(z) for z in open(OLD + "/all_zips.txt") if z.strip()}
    cands = {}
    words = WORDS[:]
    rng.shuffle(words)
    for w in words:
        q = urllib.parse.urlencode({"text": "keywords:" + w, "popularity": "1.0", "quality": "0", "maintenance": "0",
                                    "size": 250, "from": rng.randrange(0, 750)})
        raw = get("https://registry.npmjs.org/-/v1/search?" + q)
        if raw:
            for o in json.loads(raw).get("objects", []):
                p = o["package"]
                if p["name"] not in bad and "deprecated" not in json.dumps(o.get("flags", {})):
                    cands[p["name"]] = p["version"]
        time.sleep(1.5)
        if len(cands) >= 4 * a.n:
            break
    items = sorted(cands.items())
    rng.shuffle(items)
    os.makedirs(out)
    rows = []
    for name, ver in items:
        if len(rows) >= a.n:
            break
        data = get("https://registry.npmjs.org/%s/-/%s-%s.tgz" % (name.replace("/", "%2f"), name.split("/")[-1], ver))
        if not data or len(data) > MAXB:
            continue
        t = tempfile.mkdtemp()
        try:
            open(t + "/a.tgz", "wb").write(data)
            with tarfile.open(t + "/a.tgz") as tf:
                ok = [m for m in tf.getmembers() if (m.isfile() or m.isdir()) and not m.name.startswith("/")
                      and ".." not in m.name.split("/")]
                tf.extractall(t + "/x", members=ok)
            if not os.path.exists(t + "/x/package/package.json"):
                continue
            pid = "ben2-%05d" % (len(rows) + 1)
            shutil.move(t + "/x/package", os.path.join(out, pid))
            rows.append((pid, name, ver))
        except Exception:
            continue
        finally:
            shutil.rmtree(t, ignore_errors=True)
    with open(NEW + "/ben2_map.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["pkg_id", "name", "version"])
        w.writerows(rows)
    print("Tai %d goi sach vao %s (ung vien %d)" % (len(rows), out, len(items)))


def cmd_make_gt(a):
    comb = NEW + "/combined"
    os.makedirs(comb, exist_ok=True)
    cats = {r["pkg_id"]: r["category"] for r in csv.DictReader(open(NEW + "/mal2_map.csv"))}
    gt, split = {"metadata": {"source": "blind set 2", "distribution": {}}, "packages": {}}, {}
    for src, label in ((NEW + "/real_dataset", "MALICIOUS"), (NEW + "/benign_dataset", "BENIGN")):
        for pid in sorted(os.listdir(src)):
            link = os.path.join(comb, pid)
            if not os.path.islink(link):
                os.symlink(os.path.join(src, pid), link)
            name, ver = pid, "unknown"
            try:
                d = json.load(open(link + "/package.json", encoding="utf-8"))
                name, ver = str(d.get("name", pid)), str(d.get("version", "unknown"))
            except Exception:
                pass
            cat = cats.get(pid, "malicious_intent") if label == "MALICIOUS" else "benign"
            gt["packages"][pid] = {"name": name, "category": cat, "true_label": label, "version": ver}
            gt["metadata"]["distribution"][cat] = gt["metadata"]["distribution"].get(cat, 0) + 1
            split[pid] = "test"
    json.dump(gt, open(comb + "/ground_truth.json", "w"), indent=2)
    json.dump(split, open(NEW + "/split.json", "w"), indent=1)
    os.makedirs(NEW + "/logs", exist_ok=True)
    print("Tong %d goi: %s" % (len(gt["packages"]), gt["metadata"]["distribution"]))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pick-mal")
    p.add_argument("--n", type=int, default=300)
    p.add_argument("--seed", type=int, required=True)
    sub.add_parser("extract-mal")
    b = sub.add_parser("get-ben")
    b.add_argument("--n", type=int, default=300)
    b.add_argument("--seed", type=int, required=True)
    sub.add_parser("make-gt")
    a = ap.parse_args()
    {"pick-mal": cmd_pick_mal, "extract-mal": cmd_extract_mal, "get-ben": cmd_get_ben, "make-gt": cmd_make_gt}[a.cmd](a)


if __name__ == "__main__":
    main()
