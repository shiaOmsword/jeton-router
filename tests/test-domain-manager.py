"""Offline tests of the client and the router adapter (no real SSH/UCI)."""
import importlib.util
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
spec = importlib.util.spec_from_file_location("jeton", ROOT / "jeton.py")
jeton = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jeton)

MOCK = r'''#!__PYTHON__
import json, os, sys
from pathlib import Path
root = Path(os.environ["MOCK_ROOT"])
name = Path(sys.argv[0]).name
args = sys.argv[1:]
config = root / "config"
stage = root / "staged"
def get():
    return json.loads((stage if stage.exists() else config).read_text())
def save(data):
    stage.write_text(json.dumps(data))
def export(data):
    print("package vpn_url_whitelist")
    print("config vpn_url_whitelist")
    print(" option enable '%s'" % data["enable"])
    print(" option ip_enable '%s'" % data["ip_enable"])
    print("config url_whitelist")
    for cat, entries in data["domains"].items():
        for entry in entries:
            print(" list %s '%s'" % (cat, entry))
    print("config ip_whitelist")
    print(" list whitelist_ip '%s'" % data["static"])
if name == "uci":
    if args[0] == "-q": args.pop(0)
    action = args.pop(0)
    data = get()
    if action == "changes":
        if stage.exists(): print("pending")
    elif action == "export": export(data)
    elif action == "get":
        key = args[0].rsplit(".", 1)[-1]
        if key == "enable": print(data["enable"])
        elif key in data["domains"]: print(" ".join(data["domains"][key]))
        else: sys.exit(1)
    elif action in ("add_list", "del_list"):
        key, value = args[0].split("=", 1)
        cat = key.rsplit(".", 1)[-1]
        entries = data["domains"].setdefault(cat, [])
        if action == "add_list": entries.append(value)
        else:
            data["domains"][cat] = [e for e in entries if e != value]
            if not data["domains"][cat]: del data["domains"][cat]
        save(data)
    elif action == "commit":
        if (root/"fail-commit").exists(): sys.exit(1)
        stage.replace(config)
    elif action == "revert":
        stage.unlink(missing_ok=True)
    else: sys.exit(2)
elif name == "vendor":
    with (root/"applications").open("a") as out: out.write("enable\n")
    if (root/"fail-once").exists():
        (root/"fail-once").unlink()
        sys.exit(1)
    if (root/"fail-always").exists(): sys.exit(1)
    vals = [d for entries in get()["domains"].values() for d in entries if d and not d.startswith(("#","//"))]
    text = "# BEGIN vpn_route_urlwhitelist\n" + "".join("ipset=/%s/vpn_urldomain\n" % d for d in vals) + "# END vpn_route_urlwhitelist\n"
    (root/"dnsmasq.conf").write_text(text)
elif name == "nslookup":
    print("Server: 127.0.0.1\nAddress: 127.0.0.1:53\n\nName: " + args[0] + "\nAddress: 192.0.2.1\nAddress: 2001:db8::1")
elif name == "ip":
    print("196: from all fwmark 0x3000/0x1000 lookup 101")
elif name in ("ipset","pidof","iptables"):
    if name == "ipset" and args[0]=="test":
        sys.exit(0 if "new.example" in sum(get()["domains"].values(), []) else 1)
else: sys.exit(2)
'''

class ClientTests(unittest.TestCase):
    def test_normalize(self):
        for value, expected in [
            ("HTTPS://WWW.Example.com:443/path?q=a", "www.example.com"),
            ("example.com.", "example.com"), ("пример.рф", "xn--e1afmkfd.xn--p1ai"),
        ]:
            self.assertEqual(jeton.normalize_domain(value), expected)
        for value in ("localhost", "1.2.3.4", "https://a.com@b.com", "x.com;reboot", "a..com", "a.com\nfoo", "*.a.com", "ftp://a.com", ".abc.com"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                jeton.normalize_domain(value)
        self.assertEqual(jeton.normalize_domain("*.a.com", True), "*.a.com")
        self.assertEqual(jeton.normalize_domain(".test", True), ".test")
        self.assertEqual(jeton.normalize_domain(".EXAMPLE.NET", True), ".example.net")
        for value in (".", "..test", ".foo/bar", ".123", ".foo:443", "*.", "*..test"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                jeton.normalize_domain(value, True)
        with self.assertRaises(ValueError):
            jeton.normalize_domain(".net")

    def test_matching(self):
        entries = {"example.com": {"other"}, "x.com": {"social"}, "*.other.com": {"tools"}, ".test":{"other"}, ".net":{"other"}}
        self.assertEqual(jeton.matching_domains(entries, "www.example.com"), ([], ["example.com"]))
        self.assertEqual(jeton.matching_domains(entries, "notexample.com"), ([], []))
        self.assertEqual(jeton.matching_domains(entries, "a.other.com"), ([], ["*.other.com"]))
        self.assertEqual(jeton.matching_domains(entries, "abc.test"), ([], [".test"]))
        self.assertEqual(jeton.matching_domains(entries, ".net"), ([".net"], []))
        self.assertEqual(jeton.matching_domains(entries, "abc.notnet"), ([], []))

    def test_export_and_parse(self):
        result = jeton.parse_response(["enabled\t1", "entry\tother\tA.com", "entry\ttools\ta.com", "entry\tsocial\tb.com"])
        self.assertEqual(result["entries"]["a.com"], {"other", "tools"})
        with tempfile.TemporaryDirectory() as path:
            target = Path(path) / "domains.txt"
            jeton.write_export(target, result["entries"])
            self.assertEqual(target.read_bytes(), b"a.com\nb.com\n")
        with self.assertRaises(RuntimeError):
            jeton.parse_response(["entry\tother\ta.com"])

    def test_transport(self):
        args = jeton.parser().parse_args(["domain", "add", "new.example"])
        success = subprocess.CompletedProcess([], 0, b"enabled\t1\nJETON_DOMAIN_OK\n")
        with patch.object(jeton.subprocess, "run", return_value=success) as run:
            jeton.router_call(args, "add", "new.example", "other")
            call = run.call_args
            self.assertEqual(call.args[0][-1], "sh -s -- add new.example other")
            self.assertTrue(call.kwargs["input"].startswith(b"#!/bin/sh"))
        with patch.object(jeton.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"enabled\t1\n")):
            with self.assertRaises(RuntimeError):
                jeton.router_call(args, "list")

class RouterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.config = self.root / "config"
        self.original = {"enable": "1", "ip_enable": "1", "domains": {"game": [""], "other": ["old.example", "same.example", ".test", ".net"], "social": ["SAME.example", "social.example"], "tools": ["only.example"]}, "static": "192.0.2.0/24"}
        self.config.write_text(json.dumps(self.original))
        code = MOCK.replace("__PYTHON__", sys.executable)
        for name in ("uci", "vendor", "nslookup", "ip", "ipset", "pidof", "iptables"):
            p = self.bin / name
            p.write_text(code)
            p.chmod(0o755)
        source = (ROOT / "scripts" / "domain-manager.sh").read_text()
        replacements = {
            "CONFIG_FILE=/etc/config/$CONFIG": "CONFIG_FILE=" + str(self.config),
            "VENDOR=/usr/bin/vpn_route_urlwhitelist.sh": "VENDOR=" + str(self.bin / "vendor"),
            "DNSCONF=/etc/dnsmasq.conf": "DNSCONF=" + str(self.root / "dnsmasq.conf"),
            "LOCK=/tmp/jeton-domains.lock": "LOCK=" + str(self.root / "lock"),
            "/tmp/jeton-domain.XXXXXX": str(self.root / "work.XXXXXX"),
            "/root/.jeton-domains.XXXXXX": str(self.root / "backup.XXXXXX"),
            "/etc/config/.jeton-domains.XXXXXX": str(self.root / "restore.XXXXXX"),
        }
        for old, new in replacements.items():
            source = source.replace(old, new)
        self.script = self.root / "script.sh"
        self.script.write_text(source)
        self.env = dict(os.environ, PATH=str(self.bin)+os.pathsep+os.environ["PATH"], MOCK_ROOT=str(self.root))
        subprocess.run([str(self.bin / "vendor"), "enable"], env=self.env, check=True)
        (self.root / "applications").unlink()

    def call(self, action, domain="-", category="other", success=True):
        # Exercise stdin transport using the same shell calling convention as SSH.
        run = subprocess.run(["sh", "-s", "--", action, domain, category], input=self.script.read_text(),
                             env=self.env, capture_output=True, text=True)
        if success:
            self.assertEqual(run.returncode, 0, run.stderr)
            lines = run.stdout.splitlines()
            self.assertEqual(lines[-1], jeton.MARKER)
            return jeton.parse_response(lines[:-1])
        self.assertNotEqual(run.returncode, 0, run.stdout)
        self.assertNotIn(jeton.MARKER, run.stdout)
        return run

    def current(self):
        return json.loads(self.config.read_text())

    def applications(self):
        p = self.root / "applications"
        return len(p.read_text().splitlines()) if p.exists() else 0

    def test_list_check_no_changes(self):
        self.assertEqual(self.call("list")["entries"]["same.example"], {"other", "social"})
        self.assertEqual(self.call("check", "old.example")["ips"], [("192.0.2.1", "no")])
        self.assertEqual(self.current(), self.original)
        self.assertEqual(self.applications(), 0)

    def test_add_and_duplicate(self):
        state = self.call("add", "new.example")
        self.assertEqual(state["result"], "added")
        self.assertEqual(state["ips"], [("192.0.2.1", "yes")])
        data = self.current()
        self.assertEqual(data["domains"]["other"], ["old.example", "same.example", ".test", ".net", "new.example"])
        self.assertEqual(data["static"], self.original["static"])
        self.assertEqual(data["ip_enable"], "1")
        self.assertEqual(self.call("add", "new.example", "tools")["result"], "already-listed")
        self.assertEqual(self.applications(), 1)

    def test_remove_all_exact_and_preserve_placeholder(self):
        self.assertEqual(self.call("remove", "same.example")["result"], "removed")
        self.assertEqual(self.current()["domains"]["social"], ["social.example"])
        self.assertEqual(self.current()["domains"]["other"], ["old.example", ".test", ".net"])
        self.call("remove", "only.example")
        self.assertEqual(self.current()["domains"]["tools"], [""])
        self.assertEqual(self.call("remove", "absent.example")["result"], "not-listed")
        self.assertEqual(self.applications(), 2)

    def test_suffix_rules_roundtrip(self):
        state = self.call("list")
        self.assertIn(".test", state["entries"])
        self.assertIn(".net", state["entries"])
        self.assertEqual(self.call("check", ".net")["dns"], None)
        self.call("add", "new.example")
        self.assertIn(".net", self.current()["domains"]["other"])
        self.call("add", ".net", success=False)
        self.call("remove", ".net")
        self.assertNotIn(".net", self.current()["domains"]["other"])
        self.assertIn(".test", self.current()["domains"]["other"])

    def test_diagnostics_for_invalid_existing_selector(self):
        data = self.current()
        data["domains"]["other"].append("bad#selector")
        self.config.write_text(json.dumps(data))
        run = self.call("list", success=False)
        self.assertIn("UCI export line", run.stderr)
        self.assertIn("category other", run.stderr)
        self.assertEqual(self.current(), data)

    def test_pending_disabled_and_malformed(self):
        (self.root/"staged").write_text(self.config.read_text())
        self.call("add", "new.example", success=False)
        (self.root/"staged").unlink()
        data = self.current()
        data["enable"] = "0"
        self.config.write_text(json.dumps(data))
        self.call("add", "new.example", success=False)
        self.call("add", "x.example;reboot", success=False)
        self.assertEqual(self.current(), data)
        self.assertEqual(self.applications(), 0)

    def test_commit_failure(self):
        (self.root/"fail-commit").touch()
        self.call("add", "new.example", success=False)
        self.assertEqual(self.current(), self.original)
        self.assertFalse((self.root/"staged").exists())
        self.assertEqual(self.applications(), 0)

    def test_apply_failure_rolls_back(self):
        (self.root/"fail-once").touch()
        self.call("add", "new.example", success=False)
        self.assertEqual(self.current(), self.original)
        self.assertEqual(self.applications(), 2)
        self.assertFalse(list(self.root.glob("backup.*")))

    def test_failed_rollback_retains_backup(self):
        (self.root/"fail-always").touch()
        run = self.call("add", "new.example", success=False)
        self.assertIn("backup retained", run.stderr)
        self.assertEqual(self.current(), self.original)
        self.assertEqual(len(list(self.root.glob("backup.*/original"))), 1)

    def test_mismatched_runtime_refuses_write(self):
        (self.root/"dnsmasq.conf").write_text("")
        self.call("add", "new.example", success=False)
        self.assertEqual(self.current(), self.original)

if __name__ == "__main__":
    unittest.main()
