#!/usr/bin/env python3
"""Exercise the Auto WAN installer with mock UCI, network and procd state."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MOCK = r'''#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys
p = Path(os.environ["MOCK_STATE"])
s = json.loads(p.read_text())
name = Path(sys.argv[0]).name
args = sys.argv[1:]
def save():
    p.write_text(json.dumps(s))
def fail():
    sys.exit(1)
if name == "id":
    print(0)
elif name == "sleep":
    pass
elif name == "pidof":
    if not s["running"]: fail()
    print(123)
elif name == "ifstatus":
    assert args == ["wan_1"]
    print(json.dumps({"up": s["wan"], "proto": "dhcp", "l3_device": s["device"],
                      "ipv4-address": [{"address": "192.0.2.2"}] if s["wan"] else []}))
elif name == "jsonfilter":
    d = json.load(sys.stdin)
    expr = args[1]
    if expr == '@["ipv4-address"][0].address':
        if not d["ipv4-address"]: fail()
        print(d["ipv4-address"][0]["address"])
    else:
        v = d[expr[2:]]
        print(str(v).lower() if isinstance(v, bool) else v)
elif name == "uci":
    if args[0] == "-q":
        args.pop(0)
    action, key = args
    if action == "get":
        if key == "auto_wan.auto_wan.enable":
            print(s.get("pending_value", s["enable"]))
        elif key == "wan_backup.wan_backup.enable":
            if s["backup_enabled"] is None: fail()
            print(s["backup_enabled"])
        elif key == "auto_wan.auto_wan.detect_en":
            print(s["detect"])
        else: fail()
    elif action == "changes":
        if key == "auto_wan" and ("pending_value" in s or s["pending"]):
            print("auto_wan pending")
    elif action == "set":
        assert key.startswith("auto_wan.auto_wan.enable=")
        s["pending_value"] = key[-1]
        save()
    elif action == "commit":
        assert key == "auto_wan"
        if s["fail_commit"]:
            s["fail_commit"] = False
            save()
            fail()
        s["enable"] = s.pop("pending_value", s["enable"])
        save()
    elif action == "revert":
        s.pop("pending_value", None)
        save()
    else: fail()
elif name == "service":
    if args == ["stop"]:
        if s["fail_stop"]: fail()
        s["running"] = s["stuck"]
        if s["lose_wan"]: s["wan"] = False
    elif args == ["start"]:
        if s["fail_start"]: fail()
        s["running"] = True
        s["wan"] = True
    else: fail()
    save()
else:
    fail()
'''

with tempfile.TemporaryDirectory() as work:
    tmp = Path(work)
    mock = tmp / "mock"
    mock.write_text(MOCK)
    mock.chmod(0o755)
    for name in ("id", "sleep", "pidof", "ifstatus", "jsonfilter", "uci", "service"):
        (tmp / name).symlink_to(mock)
    installer = tmp / "installer"
    backup = tmp / "backup"
    lock = tmp / "lock"
    state = tmp / "state.json"
    source = (ROOT / "scripts/fix-auto-wan.sh").read_text()
    source = source.replace("BACKUP=/root/auto_wan.jetfix.orig", f"BACKUP={backup}")
    source = source.replace("SERVICE=/etc/init.d/auto_wan", f"SERVICE={tmp / 'service'}")
    source = source.replace("LOCK=/tmp/jeton-auto-wan.lock", f"LOCK={lock}")
    installer.write_text(source)
    env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}", MOCK_STATE=str(state))

    def fresh(**kwargs):
        backup.unlink(missing_ok=True)
        s = dict(enable="1", backup_enabled="0", detect="0", running=True,
                 wan=True, device="wan1_4096", pending=False, fail_commit=False,
                 fail_stop=False, fail_start=False, stuck=False, lose_wan=False)
        s.update(kwargs)
        state.write_text(json.dumps(s))
        return s

    def snapshot():
        return json.loads(state.read_text())

    def call(action, success=True):
        result = subprocess.run(["sh", str(installer), action], env=env,
                                text=True, capture_output=True)
        if (result.returncode == 0) != success:
            raise AssertionError((action, result.returncode, result.stdout, result.stderr, snapshot()))
        assert not lock.exists()
        return result.stdout + result.stderr

    fresh()
    assert "running" in call("--status") and not backup.exists()
    call("--apply")
    assert snapshot()["enable"] == "0" and not snapshot()["running"]
    assert backup.read_text() == "1\n"
    call("--apply")
    call("--rollback")
    assert snapshot()["enable"] == "1" and snapshot()["running"] and not backup.exists()
    call("--rollback")
    print("PASS: status, apply, idempotent apply and rollback")

    fresh(running=False)
    call("--apply")
    assert snapshot()["enable"] == "0" and not snapshot()["running"] and backup.exists()
    call("--rollback")
    print("PASS: already stopped daemon can be persistently disabled")

    for overrides in ({"backup_enabled": "1"}, {"backup_enabled": None},
                      {"detect": "1"}, {"device": "eth3"}, {"wan": False},
                      {"pending": True}):
        initial = fresh(**overrides)
        call("--apply", False)
        assert snapshot() == initial and not backup.exists()
    print("PASS: active/unknown failover, detection, unsupported WAN, pending changes rejected")

    fresh(enable="0", running=False)
    call("--apply")
    call("--rollback", False)
    assert snapshot()["enable"] == "0" and not backup.exists()
    print("PASS: no takeover of externally disabled setting")

    fresh()
    backup.write_text("invalid\n")
    call("--apply", False)
    assert snapshot()["enable"] == "1" and backup.read_text() == "invalid\n"
    print("PASS: invalid saved original rejected")

    for overrides in ({"fail_commit": True}, {"fail_stop": True}, {"stuck": True},
                      {"lose_wan": True}):
        fresh(**overrides)
        call("--apply", False)
        s = snapshot()
        assert s["enable"] == "1" and s["running"] and s["wan"]
        assert backup.read_text() == "1\n"
    print("PASS: failed commit, stop, process verification and WAN check restore saved setting")

    fresh()
    call("--apply")
    s = snapshot()
    s.update(wan=False)
    state.write_text(json.dumps(s))
    call("--rollback")
    assert snapshot()["running"] and snapshot()["enable"] == "1" and not backup.exists()
    print("PASS: rollback available when WAN is down")

    fresh()
    call("--apply")
    s = snapshot()
    s["fail_start"] = True
    state.write_text(json.dumps(s))
    call("--rollback", False)
    assert backup.exists()
    print("PASS: incomplete rollback retains original")
