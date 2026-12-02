#!/usr/bin/env python3
"""
scripts/supply_chain_gate.py
Automated Supply Chain Security Gate for CI/CD Pipelines & Developer Pre-commit Hooks.
Course: NT230 - Topic D04: Supply Chain Compromise

Acts as an admission controller / policy enforcer:
- Audits root project dependencies, staging package directories, or .tgz tarballs before 'npm install'.
- Intercepts Dependency Confusion (untrusted namespace version bumps & dependency graph anomalies).
- Intercepts untrusted lifecycle script hooks & runtime sandbox violations.
- Verifies SHA-512 artifact hash integrity against tampering.
- Halts pipeline execution (Exit Code 1) if high-risk indicators are identified.
"""

import os
import sys
import argparse
from typing import Optional

# The sandbox mode is read from D04_SANDBOX_MODE by detector_core.layer3_sandbox,
# so it must be resolved before the detector does any scanning.
from detector_core.layer3_sandbox import container_available, container_image  # noqa: E402
from detector import SupplyChainDetector  # noqa: E402

SANDBOX_CHOICES = ("auto", "container", "inprocess", "off")


def resolve_sandbox(choice: str) -> str:
    """Pick how Layer 3 runs on this machine. Returns container | inprocess | off.

    auto      -> container when Docker and the sandbox image are available, otherwise
                 static layers only (never silently runs untrusted code on the CI runner).
    container -> required; abort if Docker / image missing.
    inprocess -> legacy Node process on the host (JS-level hooks only; lab use).
    off       -> Layer 1 + Layer 2 only.
    """
    if choice == "auto":
        if container_available():
            return "container"
        print(f"[WARN] Docker or image '{container_image()}' unavailable: Layer 3 disabled, static layers only.")
        return "off"
    if choice == "container" and not container_available():
        print(f"[ERROR] --sandbox container requested but Docker or image '{container_image()}' is unavailable.")
        print(f"        Pull it once (online): docker pull {container_image()}")
        sys.exit(2)
    return choice


def run_gate(
    target_dir: str,
    threshold: int = 35,
    tarball_path: Optional[str] = None,
    expected_hash: Optional[str] = None,
    sandbox: Optional[str] = None,
) -> int:
    if sandbox is not None:
        os.environ["D04_SANDBOX_MODE"] = resolve_sandbox(sandbox)
    mode = os.environ.get("D04_SANDBOX_MODE", "inprocess")
    print("=" * 70)
    print(" [CI/CD GATE] SUPPLY CHAIN PRE-INSTALL POLICY ENFORCER")
    print(f" Target Path          : {target_dir}")
    print(f" Policy Risk Threshold: {threshold}")
    print(f" Layer 3 Sandbox      : {mode}" + (f" ({container_image()}, runtime {os.environ.get('D04_SANDBOX_RUNTIME') or 'runc'})" if mode == "container" else ""))
    if tarball_path:
        print(f" Artifact Tarball     : {tarball_path}")
    print("=" * 70)

    detector = SupplyChainDetector(enable_whitelist=True, risk_threshold=threshold)
    result = detector.scan_package(target_dir, tarball_path=tarball_path, expected_sha512=expected_hash)

    graph_info = result.get("dependency_graph", {})
    integrity_info = result.get("integrity_check")

    print(f"Package Scanned : {result.get('package_name', 'Unknown')}")
    print(f"Version         : {result.get('version', 'Unknown')}")
    print(f"Dep Graph Nodes : {graph_info.get('total_nodes', 1)} (Direct: {graph_info.get('direct_dependencies_count', 0)}, Transitive: {graph_info.get('transitive_dependencies_count', 0)})")
    if integrity_info:
        print(f"Integrity Check : {integrity_info.get('status')} (Matched: {integrity_info.get('matched')})")
    print(f"Evaluated Risk  : {result.get('risk_score', 0)} / {threshold}")
    print(f"Gate Decision   : {result.get('verdict', 'UNKNOWN')}")
    print("-" * 70)

    if result.get("findings"):
        print("Audit Findings:")
        for f in result["findings"]:
            print(f" [!] {f['severity']:<8} | {f['layer']:<28} | {f['rule']}")
            print(f"     Details: {f['detail']}")
        print("-" * 70)

    if result.get("verdict") == "MALICIOUS" or result.get("verdict") == "ERROR":
        print("\n[GATE FAILED] BLOCKED: Supply chain compromise indicators detected!")
        print("Policy action: ABORTING build to prevent untrusted code execution on runner.")
        print("=" * 70)
        return 1
    else:
        print("\n[GATE PASSED] Package verified safe. Proceeding with dependency resolution.")
        print("=" * 70)
        return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Supply Chain Pre-Install CI/CD Gate")
    parser.add_argument("target", help="Directory or .tgz tarball of package to audit before install")
    parser.add_argument("--threshold", type=int, default=35, help="Policy risk threshold (default: 35)")
    parser.add_argument("--tarball", type=str, default=None, help="Optional path to .tgz artifact for SHA-512 integrity check")
    parser.add_argument("--expected-hash", type=str, default=None, help="Expected sha512-... integrity hash for verification")
    parser.add_argument("--sandbox", choices=SANDBOX_CHOICES, default="auto",
                        help="How Layer 3 executes package code (default: auto = Docker container if available, else static only)")
    args = parser.parse_args()

    sys.exit(run_gate(args.target, args.threshold, args.tarball, args.expected_hash, sandbox=args.sandbox))
