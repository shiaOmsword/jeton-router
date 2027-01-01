"""Optional password SSH for Windows. No secrets in command arguments or files."""
from concurrent.futures import ThreadPoolExecutor
import getpass
import importlib.util
import os
from pathlib import Path
import subprocess
import sys


def credential_service(args):
    # Scope the secret to the exact router, port and account.
    return "jeton-router:{}:{}:{}".format(args.router.lower(), args.port, args.user)


def credential_store(required=False):
    if os.name != "nt":
        if required:
            raise RuntimeError("Saved-password mode is supported on Windows; use OpenSSH on this OS.")
        return None
    if importlib.util.find_spec("keyring") is None:
        if required:
            raise RuntimeError("Install optional dependencies: py -3 -m pip install -r requirements-password.txt")
        return None
    try:
        # Never use an arbitrary third-party or plaintext fallback keyring.
        from keyring.backends.Windows import WinVaultKeyring
        _ = WinVaultKeyring.priority
        store = WinVaultKeyring()
        store.persist = "local machine"
        return store
    except Exception as exc:
        raise RuntimeError("Windows Credential Manager is unavailable; use --interactive or repair optional dependencies.") from exc


def saved_password(args):
    if getattr(args, "interactive", False):
        return None
    store = credential_store()
    if store is None:
        return None
    try:
        return store.get_password(credential_service(args), args.user)
    except Exception as exc:
        raise RuntimeError("Could not read Windows Credential Manager; use --interactive to bypass.") from exc


def password_ssh(args, password, command, payload):
    try:
        import paramiko
    except ImportError as exc:
        raise RuntimeError("Install optional dependencies: py -3 -m pip install -r requirements-password.txt") from exc
    known_hosts = Path.home() / ".ssh" / "known_hosts"
    if not known_hosts.is_file():
        raise RuntimeError("SSH host key is not enrolled. Connect with OpenSSH first and verify the host fingerprint.")
    try:
        with paramiko.SSHClient() as client:
            client.load_system_host_keys(str(known_hosts))
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
            client.connect(args.router, port=args.port, username=args.user,
                           password=password, allow_agent=False, look_for_keys=False,
                           timeout=10, banner_timeout=15, auth_timeout=20)
            stdin, stdout, stderr = client.exec_command(command, get_pty=False)
            try:
                # Read both streams concurrently so large outputs cannot block SSH.
                with ThreadPoolExecutor(max_workers=2) as pool:
                    output = pool.submit(stdout.read)
                    errors = pool.submit(stderr.read)
                    try:
                        stdin.write(payload)
                        stdin.flush()
                        stdin.channel.shutdown_write()
                        out = output.result()
                        err = errors.result()
                        code = stdout.channel.recv_exit_status()
                    except BaseException:
                        # Release blocked reader threads before waiting for the
                        # executor if sending or reading the channel fails.
                        stdin.channel.close()
                        raise
            finally:
                stdin.close()
                stdout.close()
                stderr.close()
            if err:
                print(err.decode("utf-8", errors="replace"), end="", file=sys.stderr)
            return subprocess.CompletedProcess([], code, out)
    except paramiko.BadHostKeyException as exc:
        raise RuntimeError("SSH host key changed. Verify the router fingerprint before updating known_hosts.") from exc
    except paramiko.AuthenticationException as exc:
        raise RuntimeError("SSH password rejected; update it with auth set-password or use --interactive.") from exc
    except (paramiko.SSHException, OSError, ValueError, EOFError) as exc:
        # Never automatically trust a key or retry a mutation using another transport.
        raise RuntimeError("Password SSH connection failed: {}. If the host key is unknown, connect with OpenSSH and verify it.".format(type(exc).__name__)) from exc


def auth_action(args):
    if args.action == "status":
        password = saved_password(args)
        print("SSH authentication: " + ("saved Windows credential" if password is not None else "OpenSSH (interactive/key)"))
        return
    store = credential_store(required=True)
    service = credential_service(args)
    try:
        if args.action == "clear-password":
            if store.get_password(service, args.user) is None:
                print("No saved SSH password.")
            else:
                store.delete_password(service, args.user)
                print("Saved SSH password removed.")
            return
        if args.action == "set-password":
            if not sys.stdin.isatty():
                raise RuntimeError("Run auth set-password in an interactive terminal.")
            password = getpass.getpass("SSH password (not displayed): ")
            if not password:
                raise RuntimeError("Empty password is not accepted.")
            # Test only a read-only command before replacing a stored password.
            result = password_ssh(args, password, "cat >/dev/null", b"")
            if result.returncode != 0:
                raise RuntimeError("SSH login test failed; saved credential was not changed.")
            store.set_password(service, args.user, password)
            print("SSH login verified; password saved in Windows Credential Manager.")
            return
        raise RuntimeError("Unknown authentication action.")
    except RuntimeError:
        raise
    except Exception as exc:
        raise RuntimeError("Could not update Windows Credential Manager.") from exc
