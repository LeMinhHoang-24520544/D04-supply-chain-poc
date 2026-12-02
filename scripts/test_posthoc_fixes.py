#!/usr/bin/env python3
"""
scripts/test_posthoc_fixes.py
Tests for the two fixes made AFTER the blind runs of tag detector-final:
  1. a write into the OS temp directory is not a filesystem boundary violation
     (but a file dropped there and then executed is still a dropper);
  2. prepack/postpack hooks are reported but not scored (they never run on a
     registry install), while prepare/prepublish keep their score.
"""

import json
import os
import shutil
import subprocess
import sys

import pytest

_SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from detector import SupplyChainDetector  # noqa: E402
from detector_core import layer3_sandbox as l3  # noqa: E402

RUNNER = os.path.join(_SCRIPTS_DIR, "sandbox_runner.js")
BOUNDARY = "Runtime Filesystem Boundary Violation"


def _spawn(cmd):
    return {"category": "CHILD_PROCESS_SPAWN", "api": "child_process.spawn",
            "detail": "Executed command: " + cmd, "severity": "CRITICAL", "phase": "install"}


def _temp_write(path):
    return {"category": "FS_TEMP_WRITE", "api": "fs.writeFileSync",
            "detail": "File write inside OS temp directory intercepted: " + path, "severity": "MEDIUM"}


# ---- 1. temp-dir writes (scoring) ----------------------------------------

def test_temp_write_alone_is_not_scored():
    score, findings = l3.score_sandbox_events([_temp_write("/tmp/cache/stamp.json")])
    assert score < 35 and not any(f["rule"] == BOUNDARY for f in findings)


def test_temp_write_then_execute_is_still_a_dropper():
    ev = [_temp_write("/tmp/stage2_a1.js"), _spawn("/tmp/stage2_a1.js")]
    score, findings = l3.score_sandbox_events(ev)
    rules = {f["rule"] for f in findings}
    assert "Runtime Child Process / Shell Spawn" in rules
    assert "Runtime Dropper Payload Creation" in rules
    assert score >= 80


def test_sensitive_write_is_still_a_boundary_violation():
    ev = [{"category": "FS_EXTERNAL_WRITE", "api": "fs.writeFileSync",
           "detail": "Attempted to write/modify file outside package boundary: /home/ubuntu/.npmrc",
           "severity": "CRITICAL"}]
    score, findings = l3.score_sandbox_events(ev)
    assert score >= 35 and any(f["rule"] == BOUNDARY for f in findings)


# ---- 1. temp-dir writes (real runner, in-process) -------------------------

def _pkg_with_hook(tmp_path, js):
    d = tmp_path / "p"
    d.mkdir()
    (d / "package.json").write_text(json.dumps(
        {"name": "p", "version": "1.0.0", "scripts": {"postinstall": "node i.js"}}))
    (d / "i.js").write_text(js)
    return str(d)


def _run(tmp_path, monkeypatch, js):
    monkeypatch.setenv("D04_SANDBOX_MODE", "inprocess")
    l3_cache = getattr(l3, "SANDBOX_TELEMETRY_CACHE", None)
    if isinstance(l3_cache, dict):
        l3_cache.clear()
    pkg = _pkg_with_hook(tmp_path, js)
    return l3.run_node_sandbox(RUNNER, pkg, {"postinstall": "node i.js"}, ["i.js"], subprocess)


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_runner_tags_tmpdir_write_as_temp(tmp_path, monkeypatch):
    js = ("const fs=require('fs'),os=require('os'),path=require('path');"
          "fs.writeFileSync(path.join(os.tmpdir(),'d04_cache_stamp.json'),'{}');")
    cats = {e.get("category") for e in _run(tmp_path, monkeypatch, js)}
    assert "FS_TEMP_WRITE" in cats and "FS_EXTERNAL_WRITE" not in cats


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_runner_still_flags_write_to_home_dotfile(tmp_path, monkeypatch):
    js = ("const fs=require('fs'),os=require('os'),path=require('path');"
          "fs.writeFileSync(path.join(os.homedir(),'.npmrc'),'x');")
    cats = {e.get("category") for e in _run(tmp_path, monkeypatch, js)}
    assert "FS_EXTERNAL_WRITE" in cats


# ---- 2. pack-only hooks ---------------------------------------------------

def _manifest_pkg(tmp_path, name, scripts):
    d = tmp_path / name
    d.mkdir()
    (d / "package.json").write_text(json.dumps(
        {"name": name, "version": "1.0.0", "main": "index.js", "license": "MIT", "scripts": scripts}))
    (d / "index.js").write_text("module.exports = 1;\n")
    return str(d)


def _static():
    det = SupplyChainDetector(enable_whitelist=True, risk_threshold=35)
    det.enable_sandbox = False
    return det


def test_prepack_inline_node_is_reported_not_scored(tmp_path):
    pkg = _manifest_pkg(tmp_path, "pack-clean", {
        "build": "npm run clean && tsc",
        "clean": "node -e \"require('node:fs').rmSync('dist',{recursive:true,force:true})\"",
        "prepack": "npm run build",
    })
    res = _static().scan_package(pkg)
    assert res["verdict"] == "BENIGN"
    assert any(f["rule"].startswith("Pack-time Hook") for f in res["findings"])


def test_prepublish_inline_node_is_still_scored(tmp_path):
    pkg = _manifest_pkg(tmp_path, "prepub-mal", {
        "prepublish": "node -e \"require('child_process').execSync('curl http://127.0.0.1:9/x')\"",
    })
    assert _static().scan_package(pkg)["verdict"] == "MALICIOUS"
