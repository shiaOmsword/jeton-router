#!/usr/bin/env python3
"""Exercise the PowerShell remote command templates using an isolated mock router.

Does not execute PowerShell or SSH. Requires the verified local original.
"""
from pathlib import Path
import base64
import hashlib
import re
import subprocess
import sys
import tempfile
import uuid

root = Path(__file__).resolve().parents[1]
ps = (root / "scripts/install-watchdog.ps1").read_text()
installer = (root / "scripts/install-watchdog.sh").read_text()
wrapper, rollback_body, install_body, dns_body, diagnose_body = re.findall(
    r"@'\n(.*?)\n'@", ps, re.DOTALL
)
original_hash = re.search(r"\$originalHash = '([0-9a-f]+)'", ps)[1]
patched_hash = re.search(r"\$patchedHash = '([0-9a-f]+)'", ps)[1]


def encode(data):
    return base64.b64encode(data).decode("ascii")


def command(body, ident):
    marker = f"JETON_FIX_OK_{ident}"
    raw = wrapper.replace("__ID__", ident).replace("__COMMANDS__", body).replace("__MARKER__", marker)
    payload = "; ".join(line.strip() for line in raw.splitlines() if line.strip())
    assert '"' not in payload
    assert len(payload) <= 30000
    return payload, marker


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(body, success):
    ident = uuid.uuid4().hex
    payload, marker = command(body, ident)
    result = subprocess.run(["sh", "-c", payload], capture_output=True, text=True)
    assert (result.returncode == 0) == success, result.stdout + result.stderr
    assert (marker in result.stdout.splitlines()) == success, result.stdout
    assert not Path(f"/tmp/jeton-fix-{ident}").exists()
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
    encoded_installer = encode(mock_installer.encode())
    encoded_patched = encode(patched.read_bytes())
    def install(expected):
        return install_body.replace("__INSTALLER__", encoded_installer).replace("__PATCHED__", encoded_patched).replace("__EXPECTED__", expected).replace("/usr/bin/wg_endpoint_guard", str(target))
    def rollback():
        return rollback_body.replace("__INSTALLER__", encoded_installer).replace("__EXPECTED__", original_hash).replace("/usr/bin/wg_endpoint_guard", str(target))
    # Verify the maximum real command length too, with unmodified installer.
    real_command, _ = command(install_body.replace("__INSTALLER__", encode(installer.encode())).replace("__PATCHED__", encoded_patched).replace("__EXPECTED__", patched_hash), uuid.uuid4().hex)
    print(f"PASS: actual install command is {len(real_command)} chars, without double quotes")
    run(install(patched_hash), True)
    assert digest(target) == patched_hash and digest(backup) == original_hash
    print("PASS: direct-command install, exact hash, completion marker, cleanup")
    run(rollback(), True)
    assert digest(target) == original_hash
    print("PASS: direct-command rollback and exact hash")
    run(install("0" * 64), False)
    assert digest(target) == patched_hash
    print("PASS: wrong final hash does not report completion")
    run(rollback(), True)
    run(rollback(), False)
    assert digest(target) == original_hash
    print("PASS: installer failure does not report completion")
