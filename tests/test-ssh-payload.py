#!/usr/bin/env python3
"""Exercise the PowerShell remote command templates using an isolated mock router.

Does not execute PowerShell or SSH. Requires the verified local original.
"""
from pathlib import Path
import hashlib
import re
import subprocess
import sys
import tempfile
import uuid

root = Path(__file__).resolve().parents[1]
ps = (root / "scripts/install-watchdog.ps1").read_text()
installer = (root / "scripts/install-watchdog.sh").read_text()
wrapper, rollback_body, install_body, dns_body, auto_wan_body, diagnose_body = re.findall(
    r"@'\n(.*?)\n'@", ps, re.DOTALL
)
original_hash = re.search(r"\$originalHash = '([0-9a-f]+)'", ps)[1]
patched_hash = re.search(r"\$patchedHash = '([0-9a-f]+)'", ps)[1]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def command(body, ident, files):
    marker = f"JETON_FIX_OK_{ident}"
    prefix = f"/tmp/jeton-fix-{ident}"
    paths = [Path(f"{prefix}-{name}") for name in sorted(files)]
    checks = [
        f"test $(sha256sum {path} | cut -d ' ' -f1) = '{hashlib.sha256(files[name]).hexdigest()}'"
        for name, path in zip(sorted(files), paths)
    ]
    raw = (wrapper.replace("__ID__", ident)
           .replace("__FILES__", " ".join(map(str, paths)))
           .replace("__CHECKS__", "\n".join(checks))
           .replace("__COMMANDS__", body).replace("__MARKER__", marker))
    payload = "; ".join(line.strip() for line in raw.splitlines() if line.strip())
    assert '"' not in payload
    assert len(payload) < 1500
    return payload, marker, paths


def run(body, files, success, tamper=None):
    ident = uuid.uuid4().hex
    payload, marker, paths = command(body, ident, files)
    try:
        # Simulate SCP, preserving exact bytes, without touching router.
        for name, path in zip(sorted(files), paths):
            path.write_bytes(files[name] + (b"tampered" if name == tamper else b""))
        result = subprocess.run(["sh", "-c", payload], capture_output=True, text=True)
        assert (result.returncode == 0) == success, result.stdout + result.stderr
        assert (marker in result.stdout.splitlines()) == success, result.stdout
        assert not any(path.exists() for path in paths)
    finally:
        for path in paths:
            path.unlink(missing_ok=True)
    return len(payload)


if len(sys.argv) != 2:
    raise SystemExit(f"Usage: {sys.argv[0]} ORIGINAL")

original = Path(sys.argv[1]).resolve()
assert digest(original) == original_hash
with tempfile.TemporaryDirectory() as temp:
    tmp = Path(temp)
    patched = tmp / "patched"
    subprocess.run(["sh", str(root / "scripts/prepare-watchdog.sh"), str(original), str(patched)], check=True)
    assert digest(patched) == patched_hash
    target, backup, service = (tmp / name for name in ("target", "backup", "service"))
    target.write_bytes(original.read_bytes())
    target.chmod(0o755)
    service.write_text("#!/bin/sh\nexit 0\n")
    service.chmod(0o755)
    mock_installer = installer.replace("/usr/bin/wg_endpoint_guard", str(target))
    mock_installer = mock_installer.replace("/root/wg_endpoint_guard.jetfix.orig", str(backup))
    mock_installer = mock_installer.replace("/etc/init.d/wg_endpoint_guard", str(service))
    mock_installer = mock_installer.replace("$(id -u)", "0")
    rollback_files = {"installer.sh": mock_installer.encode()}
    install_files = {**rollback_files, "wg_endpoint_guard.patched": patched.read_bytes()}

    def install(expected):
        return install_body.replace("__EXPECTED__", expected).replace("/usr/bin/wg_endpoint_guard", str(target))

    def rollback():
        return rollback_body.replace("__EXPECTED__", original_hash).replace("/usr/bin/wg_endpoint_guard", str(target))

    real_command, _, _ = command(install_body.replace("__EXPECTED__", patched_hash),
                                 uuid.uuid4().hex, {**install_files, "installer.sh": installer.encode()})
    print(f"PASS: actual install command is {len(real_command)} chars, without double quotes")
    run(install(patched_hash), install_files, False, tamper="installer.sh")
    assert digest(target) == original_hash and not backup.exists()
    print("PASS: corrupted upload rejected before installer execution")
    run(install(patched_hash), install_files, True)
    assert digest(target) == patched_hash and digest(backup) == original_hash
    print("PASS: SCP-staged install, exact hash, completion marker, cleanup")
    run(rollback(), rollback_files, True)
    assert digest(target) == original_hash
    print("PASS: SCP-staged rollback and exact hash")
    run(install("0" * 64), install_files, False)
    assert digest(target) == patched_hash
    print("PASS: wrong final hash does not report completion")
    run(rollback(), rollback_files, True)
    run(rollback(), rollback_files, False)
    assert digest(target) == original_hash
    print("PASS: installer failure does not report completion")

    run(dns_body.replace("__OPTION__", "--apply"),
        {"fix-dns.sh": b'#!/bin/sh\ntest "$1" = --apply\n'}, True)
    run(dns_body.replace("__OPTION__", "--rollback"),
        {"fix-dns.sh": b'#!/bin/sh\ntest "$1" = --rollback\n'}, True)
    run(diagnose_body.replace("__DOMAIN_ARG__", "'example.com'"),
        {"diagnose.sh": b'#!/bin/sh\ntest "$1" = example.com\n'}, True)
    print("PASS: DNS and diagnostic SCP command templates")

    for option in ("--status", "--apply", "--rollback"):
        run(auto_wan_body.replace("__OPTION__", option),
            {"fix-auto-wan.sh": f'#!/bin/sh\ntest "$1" = {option}\n'.encode()}, True)
    print("PASS: Auto WAN SCP command templates")
