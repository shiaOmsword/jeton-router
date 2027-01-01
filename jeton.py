#!/usr/bin/env python3
"""Jeton SmartVPN CLI. Python 3.8+; optional Windows password authentication."""
import argparse
import ipaddress
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

import jeton_auth

ROOT = Path(__file__).resolve().parent
CATEGORIES = ("game", "video_music", "social", "communication", "tools", "other")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
MARKER = "JETON_DOMAIN_OK"


def normalize_domain(value, allow_selector=False):
    value = value.strip()
    if any(ord(c) < 33 or ord(c) == 127 for c in value):
        raise ValueError("Whitespace/control characters in domain or URL.")
    prefix = "*." if value.startswith("*.") else "." if value.startswith(".") else ""
    if prefix and not allow_selector:
        raise ValueError("Use a full hostname to add a domain (no suffix or wildcard).")
    try:
        if prefix:
            # Suffix/wildcard rules exported by the router are literal selectors,
            # not URLs, and may refer to a single DNS label (e.g. .test).
            host = value[len(prefix):]
        else:
            url = urlsplit(value if "://" in value else "//" + value)
            if url.scheme not in ("", "http", "https") or url.username or url.password:
                raise ValueError("Expected a hostname or HTTP(S) URL.")
            host = url.hostname
            _ = url.port
            if not host:
                raise ValueError("Missing hostname.")
        host = host[:-1] if host.endswith(".") else host
        host = host.encode("idna").decode("ascii").lower()
        if len(host) > 253 or (not prefix and "." not in host) or not all(LABEL.fullmatch(s) for s in host.split(".")):
            raise ValueError("Invalid domain name.")
        if host.rsplit(".", 1)[-1].isdigit():
            raise ValueError("Expected a domain, not an IP address.")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError("Expected a domain, not an IP address.")
        return prefix + host
    except (UnicodeError, ValueError) as exc:
        raise ValueError("Invalid domain or selector: " + value) from exc


def connection_value(value):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", value):
        raise argparse.ArgumentTypeError("Invalid SSH user or router host.")
    return value


def port_number(value):
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("Port must be 1..65535.")
    return port


def router_call(args, action, domain="", category="other"):
    # Send the script over stdin, not as a long Windows command line or SCP.
    # OpenSSH uses the controlling terminal for its password prompt.
    payload = (ROOT / "scripts" / "domain-manager.sh").read_bytes().replace(b"\r\n", b"\n")
    remote = "sh -s -- " + " ".join(shlex.quote(v) for v in (action, domain or "-", category))
    password = jeton_auth.saved_password(args)
    if password is None:
        result = subprocess.run(
            ["ssh", "-T", "-o", "ConnectTimeout=10", "-p", str(args.port),
             args.user + "@" + args.router, remote],
            input=payload, stdout=subprocess.PIPE, check=False,
        )
    else:
        result = jeton_auth.password_ssh(args, password, remote, payload)
    lines = result.stdout.decode("utf-8", errors="strict").splitlines()
    if result.returncode or not lines or lines[-1] != MARKER:
        # Never mistake a disconnected SSH session for a successful mutation/export.
        if lines:
            print("\n".join(lines), file=sys.stderr)
        raise RuntimeError("Router did not confirm completion (SSH exit {}). Check state before retrying.".format(result.returncode))
    return parse_response(lines[:-1])


def parse_response(lines):
    state = {"entries": {}, "ips": [], "enabled": None, "result": None, "dns": None}
    for line in lines:
        fields = line.split("\t")
        kind = fields[0]
        if kind == "entry" and len(fields) == 3 and fields[1] in CATEGORIES:
            domain = normalize_domain(fields[2], allow_selector=True)
            state["entries"].setdefault(domain, set()).add(fields[1])
        elif kind == "enabled" and len(fields) == 2 and fields[1] in ("0", "1"):
            state["enabled"] = fields[1] == "1"
        elif kind == "result" and len(fields) == 2 and fields[1] in ("added", "removed", "already-listed", "not-listed"):
            state["result"] = fields[1]
        elif kind == "dns" and len(fields) == 2 and fields[1] in ("ok", "no-ipv4"):
            state["dns"] = fields[1]
        elif kind == "ip" and len(fields) == 3 and fields[2] in ("yes", "no", "unknown"):
            state["ips"].append((str(ipaddress.IPv4Address(fields[1])), fields[2]))
        else:
            raise RuntimeError("Unexpected router response: " + line)
    if state["enabled"] is None:
        raise RuntimeError("Missing whitelist state in router response.")
    return state


def matching_domains(entries, domain):
    exact = [domain] if domain in entries else []
    if domain.startswith((".", "*.")):
        return exact, []
    parents = sorted(key for key in entries
                     if key != domain and (domain.endswith("." + key.lstrip("*.")) or
                                           (key.startswith((".", "*.")) and domain == key.lstrip("*."))))
    return exact, parents


def write_export(path, domains):
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".jeton-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out:
            for domain in sorted(domains):
                out.write(domain + "\n")
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    return path.resolve()


def show_check(state, domain):
    exact, parents = matching_domains(state["entries"], domain)
    print("Domain: " + domain)
    print("Domain whitelist: " + ("enabled" if state["enabled"] else "disabled"))
    print("Exact entry: " + (", ".join(sorted(state["entries"][domain])) if exact else "not listed"))
    if parents:
        print("Parent/wildcard candidates: " + ", ".join(parents))
    if state["dns"] is not None:
        print("Router DNS: " + state["dns"])
        for ip, membership in state["ips"]:
            print("  {}  vpn_urldomain: {}".format(ip, membership))
    print("IP-set membership is not proof of the actual traffic path.")


def parser():
    top = argparse.ArgumentParser(description=__doc__)
    top.add_argument("--router", type=connection_value, default=os.getenv("JETON_ROUTER", "192.168.131.1"))
    top.add_argument("--user", type=connection_value, default=os.getenv("JETON_SSH_USER", "admin"))
    top.add_argument("--port", type=port_number, default=os.getenv("JETON_SSH_PORT", "22"))
    top.add_argument("--interactive", action="store_true", help="Use OpenSSH and ignore saved password")
    commands = top.add_subparsers(dest="command", required=True)
    auth = commands.add_parser("auth", help="Manage saved Windows SSH credentials")
    auth_actions = auth.add_subparsers(dest="action", required=True)
    auth_actions.add_parser("set-password", help="Prompt, verify and save in Windows Credential Manager")
    auth_actions.add_parser("clear-password", help="Delete saved password")
    auth_actions.add_parser("status", help="Show authentication mode (never the password)")
    domains = commands.add_parser("domain", help="Manage the SmartVPN domain whitelist")
    actions = domains.add_subparsers(dest="action", required=True)
    actions.add_parser("list", help="Print all unique domains")
    search = actions.add_parser("search", help="Find domains by substring")
    search.add_argument("query")
    export = actions.add_parser("export", help="Write UTF-8 TXT, one domain per line")
    export.add_argument("path", nargs="?", default=str(ROOT / ".local" / "vpn-domains.txt"))
    check = actions.add_parser("check", help="Check list membership and router DNS/ipset")
    check.add_argument("domain")
    add = actions.add_parser("add", help="Add one domain")
    add.add_argument("domain")
    add.add_argument("--category", choices=CATEGORIES, default="other")
    remove = actions.add_parser("remove", help="Remove exact domain from all categories")
    remove.add_argument("domain")
    return top


def main():
    args = parser().parse_args()
    action = args.action
    try:
        if args.command == "auth":
            jeton_auth.auth_action(args)
            return 0
        if action in ("list", "search", "export"):
            state = router_call(args, "list")
            domains = sorted(state["entries"])
            if action == "export":
                path = write_export(args.path, domains)
                print("Exported {} unique domains: {}".format(len(domains), path))
            else:
                if action == "search":
                    domains = [d for d in domains if args.query.casefold() in d.casefold()]
                for domain in domains:
                    print(domain)
            return 0
        domain = normalize_domain(args.domain, allow_selector=action in ("check", "remove"))
        state = router_call(args, action, domain, getattr(args, "category", "other"))
        if action == "check":
            show_check(state, domain)
        else:
            expected_results = ("added", "already-listed") if action == "add" else ("removed", "not-listed")
            if state["result"] not in expected_results:
                raise RuntimeError("Missing or unexpected mutation result.")
            print("{}: {}".format(domain, state["result"]))
            show_check(state, domain)
            if state["result"] in ("added", "removed"):
                print("Refresh the page; cached DNS or existing connections may need a fresh lookup.")
        return 0
    except KeyboardInterrupt:
        print("Cancelled.", file=sys.stderr)
        return 130
    except (OSError, ValueError, RuntimeError) as exc:
        print("Error: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
