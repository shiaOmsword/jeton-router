"""Offline Windows credential and Paramiko transport tests with mock backends."""
from contextlib import redirect_stdout, redirect_stderr
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import jeton
import jeton_auth as auth


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.args = jeton.parser().parse_args(["auth", "set-password"])
        self.store = Mock()
        self.store.get_password.return_value = None

    def test_save_after_verified_login(self):
        with patch.object(auth, "credential_store", return_value=self.store), \
             patch.object(auth.sys.stdin, "isatty", return_value=True), \
             patch.object(auth.getpass, "getpass", return_value="mock-password"), \
             patch.object(auth, "password_ssh", return_value=subprocess.CompletedProcess([], 0, b"")) as ssh, \
             redirect_stdout(io.StringIO()) as out:
            auth.auth_action(self.args)
        ssh.assert_called_once_with(self.args, "mock-password", "cat >/dev/null", b"")
        self.store.set_password.assert_called_once_with(auth.credential_service(self.args), self.args.user, "mock-password")
        self.assertNotIn("mock-password", out.getvalue())

    def test_failed_login_does_not_replace_password(self):
        with patch.object(auth, "credential_store", return_value=self.store), \
             patch.object(auth.sys.stdin, "isatty", return_value=True), \
             patch.object(auth.getpass, "getpass", return_value="mock-password"), \
             patch.object(auth, "password_ssh", side_effect=RuntimeError("SSH password rejected")):
            with self.assertRaises(RuntimeError):
                auth.auth_action(self.args)
        self.store.set_password.assert_not_called()

    def test_status_clear_and_bypass(self):
        self.store.get_password.return_value = "mock-password"
        with patch.object(auth, "credential_store", return_value=self.store) as credential, redirect_stdout(io.StringIO()) as out:
            self.args.action = "status"
            auth.auth_action(self.args)
            self.args.action = "clear-password"
            auth.auth_action(self.args)
            self.store.delete_password.assert_called_once_with(auth.credential_service(self.args), self.args.user)
            self.args.interactive = True
            credential.reset_mock()
            self.assertIsNone(auth.saved_password(self.args))
            credential.assert_not_called()
        self.assertNotIn("mock-password", out.getvalue())

    def test_windows_credential_backend_is_explicit(self):
        backend = Mock()
        factory = Mock(return_value=backend)
        windows = types.SimpleNamespace(WinVaultKeyring=factory)
        modules = {"keyring.backends.Windows": windows}
        with patch.object(auth.os, "name", "nt"), \
             patch.object(auth.importlib.util, "find_spec", return_value=True), \
             patch.dict(sys.modules, modules):
            self.assertIs(auth.credential_store(required=True), backend)
            self.assertEqual(backend.persist, "local machine")
        factory.assert_called_once_with()

    def test_no_password_default_backend(self):
        with patch.object(auth, "credential_store", return_value=None):
            self.assertIsNone(auth.saved_password(self.args))

    def test_router_call_saved_password(self):
        args = jeton.parser().parse_args(["domain", "list"])
        result = subprocess.CompletedProcess([], 0, b"enabled\t1\nJETON_DOMAIN_OK\n")
        with patch.object(auth, "saved_password", return_value="mock-password"), \
             patch.object(auth, "password_ssh", return_value=result) as ssh, \
             patch.object(jeton.subprocess, "run") as process:
            self.assertTrue(jeton.router_call(args, "list")["enabled"])
        process.assert_not_called()
        self.assertEqual(ssh.call_args.args[2], "sh -s -- list - other")

    def test_paramiko_pinned_host_and_streaming(self):
        class SSHException(Exception): pass
        class AuthException(SSHException): pass
        class BadHostKey(SSHException): pass
        fake = types.SimpleNamespace(SSHClient=Mock(), RejectPolicy=Mock(),
                                     SSHException=SSHException, AuthenticationException=AuthException,
                                     BadHostKeyException=BadHostKey)
        client = Mock()
        fake.SSHClient.return_value.__enter__ = Mock(return_value=client)
        fake.SSHClient.return_value.__exit__ = Mock(return_value=False)
        stdin, stdout, stderr = Mock(), Mock(), Mock()
        stdout.read.return_value = b"output"
        stdout.channel.recv_exit_status.return_value = 0
        stderr.read.return_value = b"diagnostic\n"
        client.exec_command.return_value = stdin, stdout, stderr
        with tempfile.TemporaryDirectory() as tmp, patch.dict(sys.modules, {"paramiko": fake}), \
             patch.object(auth.Path, "home", return_value=Path(tmp)), redirect_stderr(io.StringIO()) as errors:
            hosts = Path(tmp) / ".ssh" / "known_hosts"
            hosts.parent.mkdir()
            hosts.touch()
            result = auth.password_ssh(self.args, "mock-password", "sh -s -- list - other", b"payload")
            self.assertEqual(result.stdout, b"output")
            self.assertEqual(result.returncode, 0)
            client.load_system_host_keys.assert_called_once_with(str(hosts))
            client.set_missing_host_key_policy.assert_called_once_with(fake.RejectPolicy.return_value)
            self.assertFalse(client.connect.call_args.kwargs["allow_agent"])
            self.assertFalse(client.connect.call_args.kwargs["look_for_keys"])
            stdin.write.assert_called_once_with(b"payload")
            stdin.channel.shutdown_write.assert_called_once()
            self.assertEqual(errors.getvalue(), "diagnostic\n")
            client.connect.side_effect = BadHostKey()
            with self.assertRaisesRegex(RuntimeError, "host key changed"):
                auth.password_ssh(self.args, "mock-password", "true", b"")


if __name__ == "__main__":
    unittest.main()
