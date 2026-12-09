"""Unit tests for Architecture 1 (WorkforceOIDC) Windows MDM channel."""

import importlib.util
import io
import json
import os
import shlex
import tempfile
import unittest
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN_DIR = os.path.join(REPO_ROOT, "AGY-Plugin", "bin")


def _load_get_entra_token():
    spec = importlib.util.spec_from_file_location(
        "get_entra_token", os.path.join(BIN_DIR, "get_entra_token.py")
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FakePca:
    CONSOLE_WINDOW_HANDLE = 42

    def __init__(self, accounts=None, silent_res=None, interactive_res=None):
        self._accounts = accounts if accounts is not None else []
        self._silent_res = silent_res
        self._interactive_res = interactive_res
        self.last_interactive_kwargs = None

    def get_accounts(self):
        return list(self._accounts)

    def acquire_token_silent(self, scopes, account):
        assert scopes == ["User.Read"]
        assert account == self._accounts[0]
        return self._silent_res

    def acquire_token_interactive(self, **kwargs):
        self.last_interactive_kwargs = kwargs
        return self._interactive_res


class TestArch1WorkforceOidc(unittest.TestCase):

    def test_workforce_oidc_channel_and_idp_helper_contracts(self):
        with open(os.path.join(BIN_DIR, "get-idp-oidc-token.ps1"), "r", encoding="utf-8-sig") as f:
            idp_text = f.read()
        with open(os.path.join(BIN_DIR, "channels", "install-workforceoidc.ps1"), "r", encoding="utf-8-sig") as f:
            install_mod = f.read()
        with open(os.path.join(BIN_DIR, "channels", "sync-workforceoidc.ps1"), "r", encoding="utf-8-sig") as f:
            sync_mod = f.read()
        with open(os.path.join(BIN_DIR, "build-offline-bundle.ps1"), "r", encoding="utf-8-sig") as f:
            bundle_text = f.read()
        with open(os.path.join(BIN_DIR, "install-enterprise-windows.ps1"), "r", encoding="utf-8-sig") as f:
            installer_text = f.read()

        self.assertIn("GOOGLE_EXTERNAL_ACCOUNT_OUTPUT_FILE", idp_text)
        self.assertIn("Get-ClampedExpirationEpoch", idp_text)
        self.assertIn("[System.IO.File]::Replace($TmpPath, $TargetPath, $null)", idp_text)

        self.assertIn(r"$ProjectNumber -notmatch '^\d+$'", install_mod)
        self.assertIn("timeout_millis = 10000", install_mod)
        self.assertNotIn("timeout_millis = 30000", install_mod)
        self.assertIn("GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES", install_mod)
        self.assertIn("S-1-5-4", install_mod)
        self.assertIn("Nandi-User-WIF-Sync", install_mod)
        self.assertIn("%LOCALAPPDATA%\\Nandi\\cache\\access_token", install_mod)
        self.assertIn("get-entra-token.cmd", install_mod)
        self.assertIn("get_entra_token.py", install_mod)
        self.assertNotIn("CorpAuth", install_mod)
        self.assertNotIn("get-idp-oidc-token.exe", install_mod)

        self.assertNotIn("IncludeEntraWam", bundle_text)
        self.assertIn('"msal[broker]"', bundle_text)
        self.assertIn("[string]$EntraTenantId", installer_text)
        self.assertIn("[string]$EntraClientId", installer_text)
        self.assertIn('"msal[broker]"', installer_text)
        with open(os.path.join(REPO_ROOT, ".github", "workflows", "release.yml"), "r", encoding="utf-8") as f:
            release_yml = f.read()
        self.assertIn("AGY-Plugin/bin/get_entra_token.py", release_yml)

        default_cmd = (
            "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass"
            " -File C:/ProgramData/Nandi/bin/get-idp-oidc-token.ps1"
        )
        self.assertEqual(shlex.split(default_cmd), default_cmd.split())

        self.assertIn("cred-config.template.json", sync_mod)
        self.assertIn("GOOGLE_APPLICATION_CREDENTIALS", sync_mod)
        self.assertIn("GCP_ACCESS_TOKEN_FILE", sync_mod)
        self.assertIn("Invoke-PythonTokenRefresh", sync_mod)
        self.assertNotIn("service_account_impersonation_url", sync_mod)

    def test_get_entra_token_silent_success_and_cache_write(self):
        mod = _load_get_entra_token()
        fake_pca = _FakePca(
            accounts=[{"username": "dev@corp.example.com"}],
            silent_res={"id_token": "eyJ.fake.jwt", "id_token_claims": {"exp": 2000000000}},
        )
        fake_msal = mock.Mock()
        fake_msal.PublicClientApplication.return_value = fake_pca

        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = os.path.join(tmpdir, "out", "idp.json")
            stdout_buf = io.StringIO()
            with mock.patch.object(mod, "msal", fake_msal), \
                 mock.patch.dict(os.environ, {"GOOGLE_EXTERNAL_ACCOUNT_OUTPUT_FILE": out_file}, clear=False), \
                 mock.patch("sys.stdout", stdout_buf):
                rc = mod.main(["--tenant-id", "tenant-1", "--client-id", "client-1"])

            self.assertEqual(rc, 0)
            parsed = json.loads(stdout_buf.getvalue().strip())
            self.assertEqual(parsed["version"], 1)
            self.assertTrue(parsed["success"])
            self.assertEqual(parsed["token_type"], "urn:ietf:params:oauth:token-type:id_token")
            self.assertEqual(parsed["id_token"], "eyJ.fake.jwt")
            with open(out_file, "r", encoding="utf-8") as f:
                self.assertEqual(json.loads(f.read()), parsed)
            fake_msal.PublicClientApplication.assert_called_once_with(
                client_id="client-1",
                authority="https://login.microsoftonline.com/tenant-1",
                enable_broker_on_windows=True,
            )

    def test_get_entra_token_fail_closed_and_interactive_mode(self):
        mod = _load_get_entra_token()

        # 1. No cached account -> fails closed
        fake_msal_empty = mock.Mock()
        fake_msal_empty.PublicClientApplication.return_value = _FakePca(accounts=[])
        buf = io.StringIO()
        with mock.patch.object(mod, "msal", fake_msal_empty), mock.patch("sys.stdout", buf):
            rc = mod.main(["--tenant-id", "t", "--client-id", "c"])
        self.assertEqual(rc, 1)
        err = json.loads(buf.getvalue().strip())
        self.assertFalse(err["success"])
        self.assertIn("No cached Entra WAM account", err["message"])

        # 2. Interactive bootstrap mode uses CONSOLE_WINDOW_HANDLE
        fake_pca_int = _FakePca(
            interactive_res={"id_token": "eyJ.int.jwt", "id_token_claims": {"exp": 2000000000}}
        )
        fake_msal_int = mock.Mock()
        fake_msal_int.PublicClientApplication.return_value = fake_pca_int
        buf2 = io.StringIO()
        with mock.patch.object(mod, "msal", fake_msal_int), mock.patch("sys.stdout", buf2):
            rc2 = mod.main(["--tenant-id", "t", "--client-id", "c", "--interactive-signin"])
        self.assertEqual(rc2, 0)
        self.assertEqual(
            fake_pca_int.last_interactive_kwargs,
            {"scopes": ["User.Read"], "parent_window_handle": 42},
        )


if __name__ == "__main__":
    unittest.main()
