"""
scripts/detector_core/layer3_sandbox.py
Layer 3: Dynamic Behavioral Sandbox Analysis via Node.js API Hooking (`scripts/sandbox_runner.js`).
"""

import json
import os
import re
import subprocess as _std_subproc
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .constants import (
    AUTHOR_PUBLISH_HOOKS,
    DANGEROUS_SHELL_ARG_REGEX,
    IGNORED_TEST_DOC_SEG_RE,
    RUNTIME_CAPABLE_JS_TOKENS,
    SENSITIVE_ENV_KEY_NAMES,
    SUSPICIOUS_LIFECYCLE_HOOKS,
    TELEMETRY_PREFIX,
)
from .layer1_graph_integrity import inspect_bundled_node_modules
from .layer2_source import detect_heavy_obfuscation, resolve_pkg_script_candidate
from .shell_analyzer import (
    deobfuscate_shell_cmd,
    extract_node_targets_from_cmd,
    is_benign_local_node_script,
    is_whitelisted_command,
    match_suspicious_hook_patterns,
    resolve_script_chain,
)

SANDBOX_TELEMETRY_CACHE: Dict[str, List[Dict[str, Any]]] = {}
# Per-run metadata (backend, image, runtime, wall time) for latency / provenance reporting.
SANDBOX_RUN_INFO: Dict[str, Dict[str, Any]] = {}
_NODE_PERMISSION_FLAGS: Optional[List[str]] = None

# Sandbox isolation mode (environment variables, so benchmarks need no code change):
#   D04_SANDBOX_MODE    = inprocess (default, legacy) | container | off
#   D04_SANDBOX_IMAGE   = Docker image with Node >= 22 (default node:22-alpine)
#   D04_SANDBOX_RUNTIME = optional OCI runtime, e.g. runsc for gVisor
#   D04_SANDBOX_TIMEOUT = seconds the harness may run (default 2.0)
SANDBOX_MODES = ("inprocess", "container", "off")


def sandbox_mode() -> str:
    m = os.environ.get("D04_SANDBOX_MODE", "inprocess").strip().lower()
    return m if m in SANDBOX_MODES else "inprocess"


def sandbox_timeout() -> float:
    try:
        return max(0.5, float(os.environ.get("D04_SANDBOX_TIMEOUT", "2.0")))
    except ValueError:
        return 2.0


def container_image() -> str:
    return os.environ.get("D04_SANDBOX_IMAGE", "node:22-alpine")


def container_available(subprocess_mod=None) -> bool:
    """True when Docker answers and the sandbox image is present locally (never pulls)."""
    sp = subprocess_mod or _std_subproc
    try:
        r = sp.run(["docker", "image", "inspect", container_image()], capture_output=True, timeout=20)
        return r.returncode == 0
    except Exception:
        return False


def build_container_cmd(runner_path: str, pkg_dir: str, payload_json: str, name: str) -> List[str]:
    """Disposable, network-less, read-only container; the harness runs inside it."""
    runner_dir = os.path.dirname(os.path.abspath(runner_path))
    inner = int(sandbox_timeout() + 0.999)
    cmd = [
        "docker", "run", "--rm", "--name", name,
        "--network", "none",
        "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
        "--tmpfs", "/home/sbx:rw,noexec,nosuid,size=8m",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--pids-limit", "128",
        "--memory", "512m",
        "--cpus", "1",
        "--user", "1000:1000",
        "-e", "HOME=/home/sbx",
        "-e", "D04_PAYLOAD=" + payload_json,
        "--mount", "type=bind,src=%s,dst=/sandbox,readonly" % runner_dir,
        "--mount", "type=bind,src=%s,dst=/pkg,readonly" % os.path.abspath(pkg_dir),
        "-w", "/pkg",
    ]
    runtime = os.environ.get("D04_SANDBOX_RUNTIME", "").strip()
    if runtime:
        cmd += ["--runtime", runtime]
    decoys = ("mkdir -p $HOME/.ssh $HOME/.aws && "
              "echo '//registry.npmjs.org/:_authToken=npm_D04DECOYTOKEN' > $HOME/.npmrc && "
              "echo 'D04 DECOY KEY' > $HOME/.ssh/id_rsa && "
              "printf '[default]\naws_access_key_id=AKIAD04DECOY\n' > $HOME/.aws/credentials && ")
    cmd += [container_image(), "sh", "-c",
            decoys + "exec timeout -s KILL %d node --no-warnings --permission "
            "--allow-fs-read=/sandbox --allow-fs-read=/pkg /sandbox/%s /pkg \"$D04_PAYLOAD\""
            % (inner, os.path.basename(runner_path))]
    return cmd


def _normalize_perm_paths(raw_paths: List[str]) -> List[str]:
    """Normalizes and deduplicates paths (with uppercase Windows drive letters for Node --permission)."""
    seen: set = set()
    out: List[str] = []
    for rp in raw_paths:
        if not rp:
            continue
        for cand in (os.path.abspath(rp), os.path.realpath(rp)):
            norm_v = os.path.normpath(cand)
            if len(norm_v) >= 2 and norm_v[1] == ":" and norm_v[0].isalpha():
                norm_v = norm_v[0].upper() + norm_v[1:]
            if norm_v not in seen:
                seen.add(norm_v)
                out.append(norm_v)
    return out


def get_node_permission_flags(
    subprocess_mod,
    allowed_read_paths: Optional[List[str]] = None,
) -> List[str]:
    """Detects once whether Node.js supports `--permission` (22+) or `--experimental-permission` (20/21)."""
    global _NODE_PERMISSION_FLAGS
    if _NODE_PERMISSION_FLAGS is None:
        detected = ["--no-warnings"]
        for flag in ("--permission", "--experimental-permission"):
            try:
                res = subprocess_mod.run(
                    ["node", "--no-warnings", flag, "--allow-fs-read=*", "-e", ""],
                    capture_output=True,
                    timeout=3,
                )
                if res.returncode == 0:
                    detected = ["--no-warnings", flag, "--allow-fs-read=*"]
                    break
            except Exception:
                continue
        _NODE_PERMISSION_FLAGS = detected

    if allowed_read_paths and len(_NODE_PERMISSION_FLAGS) >= 2 and _NODE_PERMISSION_FLAGS[1] in (
        "--permission",
        "--experimental-permission",
    ):
        scoped = _normalize_perm_paths(allowed_read_paths)
        if scoped:
            return [_NODE_PERMISSION_FLAGS[0], _NODE_PERMISSION_FLAGS[1]] + [
                f"--allow-fs-read={p}" for p in scoped
            ]
    return list(_NODE_PERMISSION_FLAGS)


def collect_sandbox_targets(
    pkg_dir: str,
    manifest: Dict[str, Any],
    is_tarball: bool = False,
    enable_whitelist: bool = True,
    nm_cache: Optional[Dict[Tuple[str, bool, int], Dict[str, Any]]] = None,
) -> Tuple[Dict[str, str], List[str]]:
    """Identifies active lifecycle hooks and entrypoint JS files for Layer 3 sandbox execution."""
    active_hooks: Dict[str, str] = {}
    target_files: List[str] = []

    def add_file_if_valid(rel_or_abs: str, from_hook: bool = False):
        if not from_hook and len(target_files) >= 5:
            return
        clean_rel = rel_or_abs.strip().strip("'\"")
        if not clean_rel:
            return
        full_p = os.path.normpath(os.path.join(pkg_dir, clean_rel))
        rel_norm: Optional[str] = None
        if os.path.isfile(full_p):
            rel_norm = os.path.relpath(full_p, pkg_dir).replace("\\", "/")
        elif from_hook:
            rel_norm = resolve_pkg_script_candidate(pkg_dir, clean_rel)
            if rel_norm:
                full_p = os.path.normpath(os.path.join(pkg_dir, rel_norm))
        if not rel_norm or not os.path.isfile(full_p):
            return
        if not from_hook:
            if IGNORED_TEST_DOC_SEG_RE.search(rel_norm):
                return
            if re.search(r"\.(test|spec|mock)\.(js|cjs|mjs)$", rel_norm, re.IGNORECASE):
                return
            try:
                if os.path.getsize(full_p) > 256 * 1024:
                    return
            except OSError:
                return
        if rel_norm not in target_files:
            target_files.append(rel_norm)

    scripts = manifest.get("scripts", {})
    if isinstance(scripts, dict):
        for hook in SUSPICIOUS_LIFECYCLE_HOOKS:
            if hook not in scripts:
                continue
            cmd = str(scripts[hook]).strip()
            if not cmd:
                continue
            bridged_bad = False
            for sub_name, sub_cmd in resolve_script_chain(cmd, scripts):
                deobf_sub = deobfuscate_shell_cmd(sub_cmd)
                if match_suspicious_hook_patterns(sub_cmd, deobf_sub, is_author_hook=False):
                    bridged_bad = True
                    active_hooks[f"{hook}->{sub_name}"] = sub_cmd
                    for tgt in extract_node_targets_from_cmd(sub_cmd) + extract_node_targets_from_cmd(deobf_sub):
                        add_file_if_valid(tgt, from_hook=True)
            if not bridged_bad and (
                is_whitelisted_command(cmd, scripts=scripts, pkg_dir=pkg_dir, enable_whitelist=enable_whitelist)
                or is_benign_local_node_script(hook, cmd, pkg_dir, SENSITIVE_ENV_KEY_NAMES, detect_heavy_obfuscation)
            ):
                continue
            active_hooks[hook] = cmd
            deobf_cmd = deobfuscate_shell_cmd(cmd)
            for tgt in extract_node_targets_from_cmd(cmd) + extract_node_targets_from_cmd(deobf_cmd):
                add_file_if_valid(tgt, from_hook=True)

        for hook in AUTHOR_PUBLISH_HOOKS:
            if hook not in scripts:
                continue
            cmd = str(scripts[hook]).strip()
            if not cmd:
                continue
            deobf_cmd = deobfuscate_shell_cmd(cmd)
            bridged_bad = False
            for sub_name, sub_cmd in resolve_script_chain(cmd, scripts):
                deobf_sub = deobfuscate_shell_cmd(sub_cmd)
                if match_suspicious_hook_patterns(sub_cmd, deobf_sub, is_author_hook=True):
                    bridged_bad = True
                    active_hooks[f"{hook}->{sub_name}"] = sub_cmd
                    for tgt in extract_node_targets_from_cmd(sub_cmd) + extract_node_targets_from_cmd(deobf_sub):
                        add_file_if_valid(tgt, from_hook=True)
            if bridged_bad or match_suspicious_hook_patterns(cmd, deobf_cmd, is_author_hook=True):
                active_hooks[hook] = cmd
                for tgt in extract_node_targets_from_cmd(cmd) + extract_node_targets_from_cmd(deobf_cmd):
                    add_file_if_valid(tgt, from_hook=True)

    main_entry = manifest.get("main")
    if isinstance(main_entry, str) and main_entry.strip():
        resolved_main = resolve_pkg_script_candidate(pkg_dir, main_entry)
        if resolved_main:
            add_file_if_valid(resolved_main)

    add_file_if_valid("index.js")
    add_file_if_valid("index.cjs")
    add_file_if_valid("index.mjs")

    bin_field = manifest.get("bin")
    if isinstance(bin_field, str) and bin_field.strip():
        resolved_bin = resolve_pkg_script_candidate(pkg_dir, bin_field)
        if resolved_bin:
            add_file_if_valid(resolved_bin)
    elif isinstance(bin_field, dict):
        added_bins = 0
        for v in bin_field.values():
            if added_bins >= 2 or len(target_files) >= 5:
                break
            if isinstance(v, str) and v.strip():
                resolved_bin = resolve_pkg_script_candidate(pkg_dir, v)
                if resolved_bin:
                    add_file_if_valid(resolved_bin)
                    added_bins += 1

    if not target_files:
        for root, dirs, files in os.walk(pkg_dir):
            dirs[:] = [d for d in dirs if d not in (".git", "node_modules")]
            rel_parts = os.path.relpath(root, pkg_dir).replace("\\", "/").split("/")
            if ".git" in rel_parts or "node_modules" in rel_parts:
                continue
            for f in sorted(files):
                if f.endswith((".js", ".cjs", ".mjs")):
                    add_file_if_valid(os.path.join(root, f))
                    if len(target_files) >= 3:
                        break
            if len(target_files) >= 3:
                break

    nm_info = inspect_bundled_node_modules(pkg_dir, manifest=manifest, is_tarball=is_tarball, cache=nm_cache)
    if nm_info.get("needs_l2_scan"):
        added_nm = 0
        for full_p in nm_info.get("budget_code_files", []):
            if added_nm >= 3 or len(target_files) >= 5:
                break
            if full_p.lower().endswith((".js", ".cjs", ".mjs")):
                rel_nm = os.path.relpath(full_p, pkg_dir).replace("\\", "/")
                add_file_if_valid(rel_nm)
                added_nm += 1

    return active_hooks, target_files


def should_spawn_sandbox(pkg_dir: str, active_hooks: Dict[str, str], target_files: List[str]) -> bool:
    """Checks whether the package has active hooks or JS files capable of runtime API calls."""
    if active_hooks:
        return True
    for rel_file in target_files:
        full_p = os.path.join(pkg_dir, rel_file)
        try:
            with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            if RUNTIME_CAPABLE_JS_TOKENS.search(content):
                return True
        except Exception:
            continue
    return False


def run_node_sandbox(
    sandbox_runner_path: str,
    pkg_dir: str,
    active_hooks: Dict[str, str],
    target_files: List[str],
    subprocess_mod,
) -> List[Dict[str, Any]]:
    """Executes `scripts/sandbox_runner.js` in an isolated Node.js process."""
    cache_key = json.dumps(
        {
            "pkg": os.path.abspath(pkg_dir),
            "hooks": active_hooks,
            "files": target_files,
        },
        sort_keys=True,
    )

    if cache_key in SANDBOX_TELEMETRY_CACHE:
        return SANDBOX_TELEMETRY_CACHE[cache_key]

    if not os.path.exists(sandbox_runner_path) or not should_spawn_sandbox(pkg_dir, active_hooks, target_files):
        SANDBOX_TELEMETRY_CACHE[cache_key] = []
        return []

    mode = sandbox_mode()
    runner_abs = _normalize_perm_paths([sandbox_runner_path])[0]
    pkg_abs = _normalize_perm_paths([pkg_dir])[0]
    payload_json = json.dumps({"hooks": active_hooks, "files": target_files})
    container_name = None
    if mode == "container":
        import uuid
        container_name = "d04sbx-" + uuid.uuid4().hex[:12]
        cmd = build_container_cmd(runner_abs, pkg_abs, payload_json, container_name)
        run_timeout = sandbox_timeout() + 20.0  # container start-up; the harness itself is killed inside
    else:
        perm_flags = get_node_permission_flags(
            subprocess_mod,
            allowed_read_paths=[os.path.dirname(runner_abs), pkg_abs],
        )
        cmd = ["node"] + perm_flags + [
            runner_abs,
            pkg_abs,
            payload_json,
        ]
        run_timeout = sandbox_timeout()

    events: List[Dict[str, Any]] = []
    exited_cleanly = False
    t0 = time.monotonic()
    try:
        run_kwargs: Dict[str, Any] = {
            "capture_output": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "ignore",
            "timeout": run_timeout,
        }
        if os.path.isdir(pkg_abs) and mode != "container":
            run_kwargs["cwd"] = pkg_abs
        proc = subprocess_mod.run(cmd, **run_kwargs)
        if mode == "container" and proc.returncode == 137:
            raise _std_subproc.TimeoutExpired(cmd, run_timeout)
        exited_cleanly = True
        stdout_lines = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
        telemetry_line = None
        for line in reversed(stdout_lines):
            if line.startswith(TELEMETRY_PREFIX):
                telemetry_line = line[len(TELEMETRY_PREFIX):]
                break
        if telemetry_line is None and stdout_lines:
            telemetry_line = stdout_lines[-1]
        if telemetry_line:
            data = json.loads(telemetry_line)
            events = data.get("events", [])
    except (getattr(subprocess_mod, "TimeoutExpired", _std_subproc.TimeoutExpired), _std_subproc.TimeoutExpired):
        is_small_target = False
        if target_files and len(target_files) <= 2:
            try:
                is_small_target = all(
                    os.path.getsize(os.path.join(pkg_dir, rf)) < 64 * 1024
                    for rf in target_files
                )
            except OSError:
                is_small_target = False
        if active_hooks or is_small_target:
            # Recorded, NOT scored: a timeout depends on machine speed, so scoring it caused
            # machine-dependent false positives on large legitimate packages.
            events = [{
                "category": "SANDBOX_TIMEOUT",
                "api": "sandbox.timeout",
                "detail": "Package execution exceeded %.1fs in the behavioural sandbox (recorded only, not scored)." % sandbox_timeout(),
                "severity": "INFO",
            }]
    except Exception:
        events = []
    finally:
        # Killing the docker CLI on timeout / Ctrl+C does not stop the container in the
        # daemon, so remove it explicitly unless it exited on its own (--rm handled it).
        if container_name and not exited_cleanly:
            try:
                _std_subproc.run(["docker", "rm", "-f", container_name], capture_output=True, timeout=30)
            except Exception:
                pass
        SANDBOX_RUN_INFO[cache_key] = {
            "backend": mode,
            "image": container_image() if mode == "container" else None,
            "runtime": (os.environ.get("D04_SANDBOX_RUNTIME", "").strip() or "runc") if mode == "container" else None,
            "duration_ms": int((time.monotonic() - t0) * 1000),
        }

    SANDBOX_TELEMETRY_CACHE[cache_key] = events
    return events


def score_sandbox_events(events: List[Dict[str, Any]]) -> Tuple[int, List[Dict[str, Any]]]:
    """Correlates sandbox telemetry events into risk score and findings."""
    if not events:
        return 0, []

    score = 0
    findings: List[Dict[str, Any]] = []
    by_cat: Dict[str, List[Dict[str, Any]]] = {}
    for ev in events:
        cat = ev.get("category", "UNKNOWN")
        by_cat.setdefault(cat, []).append(ev)

    net_events = (
        by_cat.get("NETWORK_EGRESS", [])
        + by_cat.get("DNS_EXFILTRATION", [])
        + by_cat.get("RAW_SOCKET_CONNECT", [])
    )
    if net_events:
        score += 45
        sample_details = "; ".join([f"{e['api']}: {e['detail']}" for e in net_events[:2]])
        findings.append({
            "layer": "Layer 3 - Behavioral Sandbox",
            "rule": "Runtime Network / DNS Exfiltration",
            "severity": "CRITICAL",
            "detail": f"Intercepted {len(net_events)} outbound network/DNS operation(s) in sandbox ({sample_details})",
        })

    # A single low-value host query (os.homedir for a cache path, os.hostname) is common in
    # legitimate code; only identity-grade or multi-API host recon counts as context.
    _os_ev = by_cat.get("OS_FINGERPRINTING", [])
    _strong_os = any(
        e.get("api") in ("os.userInfo", "os.networkInterfaces")
        or str(e.get("api", "")).endswith(".getServers")
        or str(e.get("api", "")).startswith("shell:")
        for e in _os_ev
    ) or len({e.get("api") for e in _os_ev}) >= 2
    has_recon_ctx = bool(
        by_cat.get("ENV_HARVESTING")
        or by_cat.get("ENV_ENUMERATION")
        or by_cat.get("FS_SENSITIVE_READ")
        or _strong_os
    )
    # A plain spawn (git --version, node-gyp, uname-less tool calls) is common in legitimate
    # packages, so it is only a capability (+10). It becomes CRITICAL (+45) when the command
    # looks dangerous, comes with reconnaissance, or executes a file the package just wrote.
    written_names = set()
    for e in by_cat.get("FS_INTERNAL_WRITE", []) + by_cat.get("FS_EXTERNAL_WRITE", []) + by_cat.get("FS_TEMP_WRITE", []):
        path = str(e.get("detail", "")).rsplit(": ", 1)[-1].strip()
        base = re.split(r"[\\/]", path)[-1]
        if len(base) >= 3:
            written_names.add(base)

    def _runs_dropped_file(e: Dict[str, Any]) -> bool:
        d = str(e.get("detail", ""))
        return any(n in d for n in written_names)

    # Spawns seen while fuzzing exports are kept only with recon, dangerous arguments, or
    # when they execute a file the package just wrote (a dropper in any phase).
    proc_events = [
        e for e in by_cat.get("CHILD_PROCESS_SPAWN", [])
        if e.get("phase") != "export_fuzz"
        or has_recon_ctx
        or DANGEROUS_SHELL_ARG_REGEX.search(str(e.get("detail", "")))
        or _runs_dropped_file(e)
    ]
    dangerous_procs = [
        e for e in proc_events
        if has_recon_ctx
        or DANGEROUS_SHELL_ARG_REGEX.search(str(e.get("detail", "")))
        or _runs_dropped_file(e)
    ]
    if dangerous_procs:
        score += 45
        sample_details = "; ".join([f"{e['api']}: {e['detail']}" for e in dangerous_procs[:2]])
        findings.append({
            "layer": "Layer 3 - Behavioral Sandbox",
            "rule": "Runtime Child Process / Shell Spawn",
            "severity": "CRITICAL",
            "detail": f"Intercepted {len(dangerous_procs)} suspicious OS child process spawn(s) in sandbox ({sample_details})",
        })
    elif proc_events:
        score += 10
        sample_details = "; ".join([f"{e['api']}: {e['detail']}" for e in proc_events[:2]])
        findings.append({
            "layer": "Layer 3 - Behavioral Sandbox",
            "rule": "Runtime Child Process (benign-looking command)",
            "severity": "LOW",
            "detail": f"Intercepted {len(proc_events)} OS child process spawn(s) without dangerous arguments ({sample_details})",
        })

    fs_events = by_cat.get("FS_EXTERNAL_WRITE", []) + by_cat.get("FS_SENSITIVE_READ", [])
    if fs_events:
        score += 40
        sample_details = "; ".join([f"{e['api']}: {e['detail']}" for e in fs_events[:2]])
        findings.append({
            "layer": "Layer 3 - Behavioral Sandbox",
            "rule": "Runtime Filesystem Boundary Violation",
            "severity": "CRITICAL",
            "detail": f"Intercepted {len(fs_events)} sensitive/external file operation(s) in sandbox ({sample_details})",
        })

    # Temp-dir writes are not a boundary violation, but a file dropped in /tmp
    # and then executed or eval'd is still a dropper.
    internal_write_events = by_cat.get("FS_INTERNAL_WRITE", []) + by_cat.get("FS_TEMP_WRITE", [])
    eval_events = by_cat.get("RUNTIME_DYNAMIC_EVAL", [])
    if internal_write_events and (eval_events or dangerous_procs):
        score += 35
        sample_details = "; ".join([f"{e['api']}: {e['detail']}" for e in internal_write_events[:2]])
        findings.append({
            "layer": "Layer 3 - Behavioral Sandbox",
            "rule": "Runtime Dropper Payload Creation",
            "severity": "CRITICAL",
            "detail": f"Intercepted internal file write dropped alongside dynamic eval or process spawn ({sample_details})",
        })

    # eval/new Function (template engines, polyfills) and reading config env vars (SDKs)
    # are common in legitimate code. They are evidence only together with an action.
    has_action = bool(net_events or dangerous_procs or fs_events)
    if eval_events:
        score += 40 if has_action else 10
        sample_details = "; ".join([e["detail"] for e in eval_events[:2]])
        findings.append({
            "layer": "Layer 3 - Behavioral Sandbox",
            "rule": "Runtime Dynamic Code Evaluation" if has_action else "Runtime Dynamic Code Evaluation (no harmful follow-up)",
            "severity": "HIGH" if has_action else "LOW",
            "detail": f"Intercepted runtime dynamic code execution ({sample_details})",
        })

    env_events = by_cat.get("ENV_HARVESTING", [])
    if env_events:
        score += 35 if has_action else 10
        sample_details = "; ".join([f"{e['api']}: {e['detail']}" for e in env_events[:2]])
        findings.append({
            "layer": "Layer 3 - Behavioral Sandbox",
            "rule": "Runtime Credential / Environment Harvesting" if has_action else "Runtime Sensitive Env Read (no harmful follow-up)",
            "severity": "HIGH" if has_action else "LOW",
            "detail": f"Package read sensitive environment variables in sandbox ({sample_details})",
        })

    env_enum_events = by_cat.get("ENV_ENUMERATION", [])
    if env_enum_events:
        score += 15
        sample_details = "; ".join([f"{e['api']}: {e['detail']}" for e in env_enum_events[:2]])
        findings.append({
            "layer": "Layer 3 - Behavioral Sandbox",
            "rule": "Runtime Environment Enumeration",
            "severity": "MEDIUM",
            "detail": f"Package enumerated environment keys in sandbox ({sample_details})",
        })

    os_events = by_cat.get("OS_FINGERPRINTING", [])
    if os_events:
        high_risk_os = any(
            e.get("api") in ("os.userInfo", "os.networkInterfaces", "dns.getServers")
            or str(e.get("api", "")).startswith("shell:")
            for e in os_events
        )
        distinct_os_apis = {e.get("api") for e in os_events}
        if high_risk_os or len(distinct_os_apis) >= 2:
            score += 25
            apis_str = ", ".join(sorted(distinct_os_apis))
            findings.append({
                "layer": "Layer 3 - Behavioral Sandbox",
                "rule": "Runtime Host Identity Fingerprinting",
                "severity": "HIGH",
                "detail": f"Package collected host identity telemetry via [{apis_str}]",
            })
        else:
            score += 10
            apis_str = ", ".join(sorted(distinct_os_apis))
            findings.append({
                "layer": "Layer 3 - Behavioral Sandbox",
                "rule": "Runtime Host Recon Query",
                "severity": "LOW",
                "detail": f"Package queried host property via [{apis_str}]",
            })

    if by_cat.get("SANDBOX_TIMEOUT"):
        findings.append({
            "layer": "Layer 3 - Behavioral Sandbox",
            "rule": "Sandbox Timeout",
            "severity": "INFO",
            "detail": by_cat["SANDBOX_TIMEOUT"][0].get("detail", ""),
        })
    evasion_events = by_cat.get("SANDBOX_EVASION", [])
    if evasion_events:
        # The harness time-warps timers, so whatever a delayed payload does is still observed
        # and scored by the rules above. A long timer alone is common in legitimate code
        # (polling, cache expiry), so it only escalates when paired with harmful behaviour.
        harmful = bool(has_action)
        score += 35 if harmful else 10
        sample_details = "; ".join([f"{e['api']}: {e['detail']}" for e in evasion_events[:2]])
        findings.append({
            "layer": "Layer 3 - Behavioral Sandbox",
            "rule": "Sleep / Delay / Sandbox Evasion Detected" if harmful else "Long Timer (time-warped, no harmful follow-up)",
            "severity": "HIGH" if harmful else "LOW",
            "detail": f"Intercepted sandbox evasion behavior ({sample_details})",
        })

    stealth_events = by_cat.get("STEALTH_EXECUTION", [])
    if stealth_events:
        score += 15
        findings.append({
            "layer": "Layer 3 - Behavioral Sandbox",
            "rule": "Output Redirection / Stealth Execution",
            "severity": "MEDIUM",
            "detail": stealth_events[0]["detail"],
        })

    has_recon = bool(os_events or env_events or env_enum_events or by_cat.get("FS_SENSITIVE_READ"))
    has_exfil = bool(net_events or dangerous_procs or by_cat.get("FS_EXTERNAL_WRITE"))
    if has_recon and has_exfil:
        score += 30
        findings.append({
            "layer": "Layer 3 - Behavioral Sandbox",
            "rule": "Behavioral Exfiltration Kill-Chain",
            "severity": "CRITICAL",
            "detail": "Correlated multi-stage behavior: Host/Credential Reconnaissance followed by External Exfiltration/Execution.",
        })

    # Capability-only behaviour (every scored finding LOW: plain spawn, long timer, single
    # host query) must not add up to a verdict on its own; cap Layer 3 at one capability.
    scored = [f for f in findings if f.get("severity") != "INFO"]
    if scored and all(f.get("severity") == "LOW" for f in scored):
        score = min(score, 10)

    return score, findings


def summarize_sandbox_events(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Builds a structured OSSF-style 4-axis summary (`commands`, `files`, `network`, `env`) plus phase counts."""
    phases = {"install": 0, "import": 0, "export_fuzz": 0}
    axes: Dict[str, Any] = {
        "commands": [],
        "files": {"read": [], "write": [], "sensitive": []},
        "network": [],
        "env": [],
    }

    def _push(target_list: List[str], val: str) -> None:
        if len(target_list) < 50 and val not in target_list:
            target_list.append(val)

    for ev in events or []:
        raw_ph = str(ev.get("phase") or "")
        ph = raw_ph if raw_ph in phases else ("export_fuzz" if raw_ph == "export_fuzz" else "import")
        phases[ph] += 1
        cat = ev.get("category", "")
        entry = f"{ev.get('api', '')}: {ev.get('detail', '')}"
        if cat == "CHILD_PROCESS_SPAWN":
            _push(axes["commands"], entry)
        elif cat == "FS_SENSITIVE_READ":
            _push(axes["files"]["sensitive"], entry)
            _push(axes["files"]["read"], entry)
        elif cat in ("FS_EXTERNAL_WRITE", "FS_INTERNAL_WRITE", "FS_TEMP_WRITE"):
            _push(axes["files"]["write"], entry)
        elif cat in ("NETWORK_EGRESS", "DNS_EXFILTRATION", "RAW_SOCKET_CONNECT"):
            _push(axes["network"], entry)
        elif cat in ("ENV_HARVESTING", "ENV_ENUMERATION"):
            _push(axes["env"], entry)

    return {
        "events_count": len(events or []),
        "phases": phases,
        "axes": axes,
    }


def analyze_behavioral_sandbox(
    sandbox_runner_path: str,
    pkg_dir: str,
    manifest: Dict[str, Any],
    is_tarball: bool = False,
    enable_whitelist: bool = True,
    nm_cache: Optional[Dict[Tuple[str, bool, int], Dict[str, Any]]] = None,
    run_sandbox_fn: Optional[Callable[[str, Dict[str, str], List[str]], List[Dict[str, Any]]]] = None,
    subprocess_mod=None,
    events_out: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[int, List[Dict[str, Any]]]:
    """Layer 3 orchestration calling `run_sandbox_fn` (preserves `_run_node_sandbox` monkeypatching)."""
    if sandbox_mode() == "off":
        return 0, [{
            "layer": "Layer 3 - Behavioral Sandbox",
            "rule": "Sandbox Disabled",
            "severity": "INFO",
            "detail": "Layer 3 not executed (D04_SANDBOX_MODE=off): static layers only.",
        }]
    active_hooks, target_files = collect_sandbox_targets(
        pkg_dir,
        manifest,
        is_tarball=is_tarball,
        enable_whitelist=enable_whitelist,
        nm_cache=nm_cache,
    )
    if run_sandbox_fn is not None:
        events = run_sandbox_fn(pkg_dir, active_hooks, target_files)
    else:
        import subprocess as _std_subproc
        events = run_node_sandbox(
            sandbox_runner_path,
            pkg_dir,
            active_hooks,
            target_files,
            subprocess_mod or _std_subproc,
        )
    if events_out is not None and events:
        events_out.extend(events)
    return score_sandbox_events(events)
