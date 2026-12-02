#!/usr/bin/env python3
"""
scripts/test_container_sandbox.py
Unit tests for the Layer 3 isolation backends (D04_SANDBOX_MODE). No Docker needed:
subprocess is faked, so these check the command we build and how results are handled.
"""

import json
import os
import subprocess
import sys

import pytest

_SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from detector_core import layer3_sandbox as l3  # noqa: E402

RUNNER = os.path.join(_SCRIPTS_DIR, "sandbox_runner.js")


class FakeProc:
    def __init__(self, returncode=0, stdout=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = ""


class FakeSubprocess:
    """Records calls; the first `docker run` / `node` call behaves as configured."""
    TimeoutExpired = subprocess.TimeoutExpired

    def __init__(self, behaviour="ok", events=None):
        self.behaviour = behaviour
        self.events = events or []
        self.calls = []

    def run(self, cmd, **kw):
        self.calls.append(cmd)
        if self.behaviour == "timeout":
            raise subprocess.TimeoutExpired(cmd, kw.get("timeout", 0))
        if self.behaviour == "killed":
            return FakeProc(137, "")
        if self.behaviour == "interrupt":
            raise KeyboardInterrupt
        return FakeProc(0, l3.TELEMETRY_PREFIX + json.dumps({"events": self.events}))


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    l3.SANDBOX_TELEMETRY_CACHE.clear()
    l3.SANDBOX_RUN_INFO.clear()
    for k in ("D04_SANDBOX_MODE", "D04_SANDBOX_RUNTIME", "D04_SANDBOX_TIMEOUT", "D04_SANDBOX_IMAGE"):
        monkeypatch.delenv(k, raising=False)
    # docker rm -f issued from `finally` goes through the real subprocess module: capture it.
    removed = []
    monkeypatch.setattr(l3._std_subproc, "run", lambda cmd, **kw: removed.append(cmd) or FakeProc())
    monkeypatch.setattr(l3, "should_spawn_sandbox", lambda *a, **k: True)
    yield removed


def _pkg(tmp_path):
    d = tmp_path / "p"
    d.mkdir()
    (d / "package.json").write_text('{"name":"p","version":"1.0.0","scripts":{"postinstall":"node i.js"}}')
    (d / "i.js").write_text("// harmless\n")
    return str(d)


def test_default_mode_is_inprocess_and_unknown_falls_back(monkeypatch):
    assert l3.sandbox_mode() == "inprocess"
    monkeypatch.setenv("D04_SANDBOX_MODE", "bogus")
    assert l3.sandbox_mode() == "inprocess"
    monkeypatch.setenv("D04_SANDBOX_MODE", "Container")
    assert l3.sandbox_mode() == "container"


def test_container_cmd_is_hardened(monkeypatch, tmp_path):
    monkeypatch.setenv("D04_SANDBOX_RUNTIME", "runsc")
    cmd = l3.build_container_cmd(RUNNER, _pkg(tmp_path), "{}", "d04sbx-test")
    joined = " ".join(cmd)
    for flag in ("--rm", "--network none", "--read-only", "--cap-drop ALL",
                 "--security-opt no-new-privileges", "--pids-limit", "--memory", "--cpus",
                 "--user 1000:1000", "--runtime runsc", "dst=/pkg,readonly", "dst=/sandbox,readonly"):
        assert flag in joined, flag
    # Inside the container only Linux paths are used, never the host path.
    assert "--allow-fs-read=/pkg" in joined and "--allow-fs-read=/sandbox" in joined
    assert "/sandbox/sandbox_runner.js /pkg" in joined
    assert cmd[cmd.index("--name") + 1] == "d04sbx-test"


def test_container_mode_runs_docker_and_parses_events(monkeypatch, tmp_path, _clean):
    monkeypatch.setenv("D04_SANDBOX_MODE", "container")
    ev = [{"category": "CHILD_PROCESS_SPAWN", "api": "child_process.exec", "detail": "x", "severity": "HIGH"}]
    fake = FakeSubprocess("ok", ev)
    out = l3.run_node_sandbox(RUNNER, _pkg(tmp_path), {"postinstall": "node i.js"}, ["i.js"], fake)
    assert out == ev
    assert fake.calls[0][:3] == ["docker", "run", "--rm"]
    assert _clean == []  # exited on its own: --rm already removed it
    info = next(iter(l3.SANDBOX_RUN_INFO.values()))
    assert info["backend"] == "container" and info["image"] == "node:22-alpine"


@pytest.mark.parametrize("behaviour", ["timeout", "killed"])
def test_timeout_is_recorded_not_scored_and_container_removed(monkeypatch, tmp_path, _clean, behaviour):
    monkeypatch.setenv("D04_SANDBOX_MODE", "container")
    fake = FakeSubprocess(behaviour)
    out = l3.run_node_sandbox(RUNNER, _pkg(tmp_path), {"postinstall": "node i.js"}, ["i.js"], fake)
    assert [e["category"] for e in out] == ["SANDBOX_TIMEOUT"]
    score, findings = l3.score_sandbox_events(out)
    assert score == 0
    assert any(f["rule"] == "Sandbox Timeout" and f["severity"] == "INFO" for f in findings)
    name = fake.calls[0][fake.calls[0].index("--name") + 1]
    assert ["docker", "rm", "-f", name] in _clean


def test_ctrl_c_still_removes_container(monkeypatch, tmp_path, _clean):
    monkeypatch.setenv("D04_SANDBOX_MODE", "container")
    fake = FakeSubprocess("interrupt")
    with pytest.raises(KeyboardInterrupt):
        l3.run_node_sandbox(RUNNER, _pkg(tmp_path), {"postinstall": "node i.js"}, ["i.js"], fake)
    name = fake.calls[0][fake.calls[0].index("--name") + 1]
    assert ["docker", "rm", "-f", name] in _clean


def test_inprocess_timeout_also_not_scored(tmp_path):
    fake = FakeSubprocess("timeout")
    out = l3.run_node_sandbox(RUNNER, _pkg(tmp_path), {"postinstall": "node i.js"}, ["i.js"], fake)
    assert l3.score_sandbox_events(out)[0] == 0


def test_off_mode_runs_nothing(monkeypatch, tmp_path):
    monkeypatch.setenv("D04_SANDBOX_MODE", "off")

    def boom(*a, **k):
        raise AssertionError("sandbox must not run in off mode")

    score, findings = l3.analyze_behavioral_sandbox(RUNNER, _pkg(tmp_path), {}, run_sandbox_fn=boom)
    assert score == 0 and findings[0]["rule"] == "Sandbox Disabled"
