#!/usr/bin/env python3
"""Exercise the runtime Discord rules against a simulated router."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import jeton

VENDOR = "-m set ! --match-set vpn_urldomain dst -j MARK --set-xmark 0x3000/0x3000"
DOMAIN = ("-m DOMAIN --name all --match-mode 0 --match-dir 3 --match-type 2 "
          "--filter-index 0xffffffff --filter-mode 0 --match-index 0x00000000")
MOCK = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
p = Path(os.environ["MOCK_STATE"])
s = json.loads(p.read_text())
name = Path(sys.argv[0]).name
a = sys.argv[1:]
def done(rc=0):
    p.write_text(json.dumps(s))
    raise SystemExit(rc)
if name == "iptables-legacy-save":
    if s.get("legacy"):
        print("-A PREROUTING -j OTHER")
    done()
if name == "ip":
    if a == ["-4","rule","show"]:
        print("196: from all fwmark 0x3000/0x1000 lookup 101")
    else:
        print("34.0.94.249 dev", "wg0" if a[-1] == "0" and not s.get("bad_route") else "wan1_4096")
    done()
if name == "ipset":
    op, n, *rest = a
    sets = s["sets"]
    if op == "list":
        if n not in sets: done(1)
        print("Name:",n)
        print("Number of entries:",len(sets[n]))
    elif op == "create":
        if n in sets: done(1)
        sets[n] = []
    elif op == "add":
        if n not in sets or rest[0] == s.get("fail_add"): done(1)
        sets[n].append(rest[0])
    elif op == "swap":
        sets[n], sets[rest[0]] = sets[rest[0]], sets[n]
    elif op == "destroy":
        if n not in sets: done(1)
        del sets[n]
    else: done(1)
    done()
if a == ["-V"]:
    print("iptables v1.8.7 (nf_tables)")
    done()
assert a[:3] == ["-w","-t","mangle"], a
op, n, *rest = a[3:]
c = s["chains"]
r = " ".join(rest)
if op == "-N":
    if n in c: done(1)
    c[n] = []
elif n not in c: done(1)
elif op == "-S":
    print("-P PREROUTING ACCEPT" if n == "PREROUTING" else "-N " + n)
    for rule in c[n]: print("-A",n,rule)
elif op == "-C":
    done(0 if r in c[n] else 1)
elif op == "-A":
    if s.get("fail_hook") and n == "VPN_DIVERT": done(1)
    c[n].append(r)
elif op == "-D":
    if r not in c[n]: done(1)
    c[n].remove(r)
elif op == "-F":
    c[n] = []
elif op == "-X":
    if c[n]: done(1)
    del c[n]
elif op == "-L":
    print("packet and byte counters")
else: done(1)
done()
'''

class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = self.root / "state.json"
        self.initial = {"chains": {"VPN_DIVERT": [VENDOR], "PREROUTING": ["-j VPN_DIVERT", DOMAIN + "\n -j ACCEPT"]},
                        "sets": {"vpn_urldomain": ["1.1.1.1"]}}
        self.state.write_text(json.dumps(self.initial))
        for name in ("iptables", "ipset", "ip", "iptables-legacy-save"):
            p = self.root / name
            p.write_text(MOCK)
            p.chmod(0o755)
        self.env = dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ["PATH"],
                        MOCK_STATE=str(self.state))
        self.script = (ROOT / "scripts/service-discord.sh").read_text().replace(
            "/tmp/jeton-domains.lock", str(self.root / "lock"))

    def run_service(self, action, cidrs="34.0.0.0/15 104.16.0.0/12", ok=True):
        # The real CLI places the validated CIDRs before the script over SSH.
        run = subprocess.run(["sh", "-s", "--", action], input=self.script, text=True,
                             env=dict(self.env, VOICE_CIDRS=cidrs), capture_output=True)
        self.assertEqual(run.returncode == 0, ok, run.stdout + run.stderr)
        self.assertEqual("JETON_SERVICE_OK" in run.stdout.splitlines(), ok, run.stdout)
        self.assertFalse((self.root / "lock").exists())
        return run.stdout

    def current(self):
        return json.loads(self.state.read_text())

    def change(self, **kw):
        self.state.write_text(json.dumps(dict(self.current(), **kw)))

    def test_enable_update_disable(self):
        self.assertIn("disabled", self.run_service("status"))
        self.run_service("enable")
        s = self.current()
        self.assertEqual(s["chains"]["VPN_DIVERT"], [VENDOR, "-j JETON_DISCORD"])
        self.assertEqual(s["sets"]["vpn_urldomain"], ["1.1.1.1"])
        rules = s["chains"]["JETON_DISCORD"]
        self.assertEqual(len(rules), 2)
        self.assertTrue(all("-i br-lan" in r and "-p udp" in r and "0x0/0x3000" in r for r in rules))
        self.assertIn("50000:50100", rules[0])
        self.assertIn("19294:19344", rules[1])
        self.assertIn("active", self.run_service("status"))
        self.run_service("enable")
        self.assertEqual(self.current(), s)
        self.run_service("update", "34.2.0.0/15")
        self.assertEqual(self.current()["sets"]["jeton_discord_voice"], ["34.2.0.0/15"])
        self.run_service("disable")
        self.assertEqual(self.current(), self.initial)
        self.run_service("disable")

    def test_single_line_domain_rule(self):
        s = self.current()
        s["chains"]["PREROUTING"] = ["-j VPN_DIVERT", DOMAIN + " -j ACCEPT"]
        self.state.write_text(json.dumps(s))
        self.run_service("enable")
        self.run_service("disable")
        self.assertEqual(self.current(), s)

    def test_refuse_unexpected_prerouting_continuations(self):
        invalid = (
            [DOMAIN + "\n -j ACCEPT", "-j VPN_DIVERT"],
            ["-j VPN_DIVERT", DOMAIN + "\n -j MARK --set-xmark 0x3000/0x3000"],
            ["-j VPN_DIVERT", DOMAIN + "\n -j ACCEPT", "-j OTHER"],
            ["-j VPN_DIVERT", "-j OTHER\n -j ACCEPT"],
            ["-j VPN_DIVERT", DOMAIN + "\n -j ACCEPT\n -j ACCEPT"],
        )
        for rules in invalid:
            with self.subTest(rules=rules):
                s = self.current()
                s["chains"]["PREROUTING"] = rules
                self.state.write_text(json.dumps(s))
                self.run_service("enable", ok=False)
                self.assertEqual(self.current(), s)

    def test_failed_install_rolls_back(self):
        self.change(fail_hook=True)
        before = self.current()
        self.run_service("enable", ok=False)
        self.assertEqual(self.current(), before)

    def test_failed_update_preserves_previous_set(self):
        self.run_service("enable")
        self.change(fail_add="34.2.0.0/15")
        before = self.current()
        self.run_service("update", "34.2.0.0/15", ok=False)
        self.assertEqual(self.current(), before)

    def test_legacy_or_wrong_route_refused(self):
        for flag in ("legacy", "bad_route"):
            self.change(**{flag: True})
            before = self.current()
            self.run_service("enable", ok=False)
            self.assertEqual(self.current(), before)
            self.change(**{flag: False})

    def test_repair_detached_chain(self):
        self.run_service("enable")
        s = self.current()
        s["chains"]["VPN_DIVERT"] = [VENDOR]
        self.state.write_text(json.dumps(s))
        self.assertIn("detached", self.run_service("status"))
        self.run_service("enable")
        self.assertEqual(self.current()["chains"]["VPN_DIVERT"], [VENDOR, "-j JETON_DISCORD"])

    def test_cli_snapshot_and_payload(self):
        rules = jeton.voice_cidrs(ROOT / "services/discord-ipv4.txt")
        self.assertEqual(len(rules), 10)
        import ipaddress
        for ip in ("104.29.135.174", "104.29.135.200", "34.0.74.191", "34.0.94.249"):
            self.assertTrue(any(ipaddress.ip_address(ip) in ipaddress.ip_network(r) for r in rules))
        args = jeton.parser().parse_args(["service", "enable", "discord"])
        with patch.object(jeton, "remote_script", return_value=["active"]) as remote:
            jeton.service_action(args)
            _, payload, command, marker = remote.call_args.args
            self.assertTrue(payload.startswith(b"VOICE_CIDRS="))
            self.assertEqual(command, "sh -s -- enable")
            self.assertEqual(marker, "JETON_SERVICE_OK")
        invalid = self.root / "invalid.txt"
        invalid.write_text("0.0.0.0/0\n")
        with self.assertRaises(ValueError):
            jeton.voice_cidrs(invalid)

if __name__ == "__main__":
    unittest.main()
