"""Unit tests for windowless Windows Scheduled Task launcher and subprocess guards."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
from types import ModuleType
import unittest
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLUGIN_ROOT = os.path.join(REPO_ROOT, "AGY-Plugin")
BIN_DIR = os.path.join(PLUGIN_ROOT, "bin")


def _load_module(name: str, file_path: str) -> ModuleType:
    """Loads a Python module from an explicit file path (including .pyw)."""
    if PLUGIN_ROOT not in sys.path:
        sys.path.insert(0, PLUGIN_ROOT)
    loader = importlib.machinery.SourceFileLoader(name, file_path)
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FakeStartupInfo:
    def __init__(self) -> None:
        self.dwFlags = 0
        self.wShowWindow = -1


class TestSilentWindowsSync(unittest.TestCase):
    """Covers run_sync_silent.pyw, refresh_adc_token guard, client fallback, and scripts."""

    def test_run_sync_silent_empty_argv_returns_2(self) -> None:
        mod = _load_module("run_sync_silent", os.path.join(BIN_DIR, "run_sync_silent.pyw"))
        self.assertEqual(mod.run_silent([]), 2)
        self.assertEqual(mod.main(["run_sync_silent.pyw"]), 2)

    def test_run_sync_silent_captures_log_and_preserves_exit_codes(self) -> None:
        mod = _load_module("run_sync_silent", os.path.join(BIN_DIR, "run_sync_silent.pyw"))
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, "logs", "sync-last.log")
            rc_ok = mod.run_silent(
                [sys.executable, "-c", "print('SYNC_OK')"], log_path=log_path
            )
            self.assertEqual(rc_ok, 0)
            with open(log_path, "r", encoding="utf-8") as fh:
                self.assertIn("SYNC_OK", fh.read())

            rc_fail = mod.run_silent(
                [sys.executable, "-c", "import sys; sys.stderr.write('SYNC_ERR\\n'); sys.exit(7)"],
                log_path=log_path,
            )
            self.assertEqual(rc_fail, 7)
            with open(log_path, "r", encoding="utf-8") as fh:
                content = fh.read()
                self.assertIn("SYNC_ERR", content)
                self.assertNotIn("SYNC_OK", content)

    def test_run_sync_silent_windows_flags_injected(self) -> None:
        mod = _load_module("run_sync_silent", os.path.join(BIN_DIR, "run_sync_silent.pyw"))
        captured: dict[str, object] = {}

        def _fake_run(cmd: list[str], **kwargs: object) -> mock.MagicMock:
            captured["cmd"] = cmd
            captured.update(kwargs)
            return mock.MagicMock(returncode=0)

        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, "sync-last.log")
            with mock.patch.object(mod.os, "name", "nt"), \
                 mock.patch.object(mod.subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True), \
                 mock.patch.object(mod.subprocess, "STARTUPINFO", _FakeStartupInfo, create=True), \
                 mock.patch.object(mod.subprocess, "STARTF_USESHOWWINDOW", 0x1, create=True), \
                 mock.patch.object(mod.subprocess, "SW_HIDE", 0, create=True), \
                 mock.patch.object(mod.subprocess, "run", side_effect=_fake_run):
                rc = mod.run_silent(["powershell.exe", "-NoProfile"], log_path=log_path)

        self.assertEqual(rc, 0)
        self.assertEqual(captured["creationflags"], 0x08000000)
        si = captured["startupinfo"]
        self.assertIsInstance(si, _FakeStartupInfo)
        self.assertEqual(si.dwFlags, 0x1)
        self.assertEqual(si.wShowWindow, 0)

    def test_refresh_adc_token_windows_silent_popen_guard_and_restore(self) -> None:
        mod = _load_module(
            "refresh_adc_token_under_test",
            os.path.join(PLUGIN_ROOT, "src", "cli", "refresh_adc_token.py"),
        )
        seen: dict[str, object] = {}

        def _fake_orig_init(self_obj: object, *args: object, **kwargs: object) -> None:
            del self_obj, args
            seen.update(kwargs)

        with mock.patch.object(mod.os, "name", "nt"), \
             mock.patch.object(mod.subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True), \
             mock.patch.object(mod.subprocess, "STARTUPINFO", _FakeStartupInfo, create=True), \
             mock.patch.object(mod.subprocess, "STARTF_USESHOWWINDOW", 0x1, create=True), \
             mock.patch.object(mod.subprocess, "SW_HIDE", 0, create=True), \
             mock.patch.object(mod.subprocess.Popen, "__init__", _fake_orig_init):
            with self.assertRaises(RuntimeError):
                with mod._windows_silent_popen():
                    mod.subprocess.Popen.__init__(object(), ["cmd.exe"])
                    raise RuntimeError("boom")
            self.assertIs(mod.subprocess.Popen.__init__, _fake_orig_init)

        self.assertEqual(seen["creationflags"], 0x08000000)
        si = seen["startupinfo"]
        self.assertIsInstance(si, _FakeStartupInfo)
        self.assertEqual(si.dwFlags, 0x1)
        self.assertEqual(si.wShowWindow, 0)

    def test_client_gcloud_fallback_passes_create_no_window_on_windows(self) -> None:
        client_mod = _load_module(
            "client_under_test",
            os.path.join(PLUGIN_ROOT, "src", "model_armor", "client.py"),
        )
        captured: dict[str, object] = {}

        def _fake_run(cmd: list[str], **kwargs: object) -> mock.MagicMock:
            captured["cmd"] = cmd
            captured.update(kwargs)
            return mock.MagicMock(returncode=0, stdout="fake-tok\n")

        client_mod.ModelArmorClient._cached_token = None
        client_mod.ModelArmorClient._auth_attempted = False
        with tempfile.TemporaryDirectory() as tmpdir:
            client = client_mod.ModelArmorClient(
                project_id="p",
                location="us",
                template_id="t",
            )
            with mock.patch.object(client_mod.os, "name", "nt"), \
                 mock.patch.object(client_mod, "google_auth", None), \
                 mock.patch.object(client_mod.subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True), \
                 mock.patch.object(client_mod.subprocess, "STARTUPINFO", _FakeStartupInfo, create=True), \
                 mock.patch.object(client_mod.subprocess, "STARTF_USESHOWWINDOW", 0x1, create=True), \
                 mock.patch.object(client_mod.subprocess, "SW_HIDE", 0, create=True), \
                 mock.patch.object(client_mod.shutil, "which", return_value="gcloud.cmd"), \
                 mock.patch.object(client_mod.subprocess, "run", side_effect=_fake_run), \
                 mock.patch.dict(os.environ, {"GOOGLE_APPLICATION_CREDENTIALS": "", "NANDI_TOKEN_FILE": os.path.join(tmpdir, "nonexistent_token"), "APPDATA": tmpdir, "LOCALAPPDATA": tmpdir}, clear=False):
                tok = client._get_auth_token()

        self.assertEqual(tok, "fake-tok")
        self.assertEqual(captured["creationflags"], 0x08000000)
        si = captured["startupinfo"]
        self.assertIsInstance(si, _FakeStartupInfo)
        self.assertEqual(si.dwFlags, 0x1)
        self.assertEqual(si.wShowWindow, 0)

    def test_installer_and_intune_scripts_contracts(self) -> None:
        for rel in (
            os.path.join("channels", "install-workforceoidc.ps1"),
            os.path.join("channels", "install-workloadx509.ps1"),
        ):
            with open(os.path.join(BIN_DIR, rel), "r", encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("run_sync_silent.pyw", text)
            self.assertIn("pythonw.exe", text)
            self.assertIn("S-1-5-4", text)
            self.assertIn("-RunLevel Limited", text)

        for script_name in (
            "intune-detect-silent-sync.ps1",
            "intune-remediate-silent-sync.ps1",
        ):
            full_path = os.path.join(BIN_DIR, script_name)
            self.assertTrue(os.path.isfile(full_path), f"Missing {script_name}")
            with open(full_path, "r", encoding="utf-8-sig") as fh:
                content = fh.read()
            self.assertIn("Nandi-User-WIF-Sync", content)
            self.assertIn("Nandi-User-mTLS-Sync", content)
            self.assertIn("run_sync_silent.pyw", content)
            content.encode("ascii")


if __name__ == "__main__":
    unittest.main()
