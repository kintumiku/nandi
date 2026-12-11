"""Unit tests for Architecture 1 (WorkforceOIDC) Windows MDM channel."""

import importlib.util
import io
import json
import os
import shlex
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLUGIN_ROOT = os.path.join(REPO_ROOT, "AGY-Plugin")
if PLUGIN_ROOT not in sys.path:
    sys.path.insert(0, PLUGIN_ROOT)
BIN_DIR = os.path.join(PLUGIN_ROOT, "bin")

from src.cli import refresh_adc_token
from src.model_armor import auth_diagnostics
from src.model_armor.client import ModelArmorClient


def _load_get_entra_token():
    spec = importlib.util.spec_from_file_location(
        "get_entra_token", os.path.join(BIN_DIR, "get_entra_token.py")
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FakePca:
    CONSOLE_WINDOW_HANDLE = 42

    def __init__(self, accounts=None, silent_res=None, interactive_res=None, silent_side_effects=None):
        self._accounts = accounts if accounts is not None else []
        self._silent_res = silent_res
        self._silent_side_effects = list(silent_side_effects) if silent_side_effects is not None else None
        self._interactive_res = interactive_res
        self.last_silent_args = None
        self.silent_calls = []
        self.last_interactive_kwargs = None

    def get_accounts(self):
        return list(self._accounts)

    def acquire_token_silent(self, scopes, account, force_refresh=False, claims_challenge=None):
        self.last_silent_args = (scopes, account, force_refresh)
        self.silent_calls.append((scopes, account, force_refresh, claims_challenge))
        if self._silent_side_effects is not None:
            return self._silent_side_effects.pop(0)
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
        self.assertIn("%*", install_mod)
        self.assertIn("get_entra_token.py", install_mod)
        with open(os.path.join(BIN_DIR, "sync-user-nandi.ps1"), "r", encoding="utf-8-sig") as f:
            sync_user_text = f.read()
        self.assertLess(
            sync_user_text.index("hooks.golden.json"),
            sync_user_text.index(". $SyncChannelModule"),
        )
        self.assertIn("Assert-ValidPilotJwtFile", install_mod)
        self.assertIn("Test-PathInsideManagedRoot", install_mod)
        self.assertIn("requires an explicit IdP token source", install_mod)
        self.assertIn("multi-tenant aliases like 'common'", install_mod)
        self.assertNotIn("AllowDeferredTokenFile", install_mod)
        self.assertNotIn("AllowDeferredTokenFile", installer_text)
        self.assertNotIn("CorpAuth\\get-entra", install_mod)
        self.assertNotIn("get-idp-oidc-token.exe", install_mod)

        with open(os.path.join(BIN_DIR, "mtls-sts-common.ps1"), "r", encoding="utf-8-sig") as f:
            mtls_common = f.read()
        self.assertIn("Write-MtlsAuthErrorAtomic", mtls_common)
        self.assertIn("Clear-MtlsAuthError", mtls_common)
        self.assertIn("last_auth_error.json", mtls_common)
        self.assertIn("CERT_NOT_FOUND", mtls_common)
        self.assertIn("MTLS_STS_ERROR", mtls_common)

        self.assertNotIn("IncludeEntraWam", bundle_text)
        self.assertIn('"msal[broker]"', bundle_text)
        self.assertIn("[string]$EntraTenantId", installer_text)
        self.assertIn("[string]$EntraClientId", installer_text)
        self.assertIn("[string]$NandiWifProvider", installer_text)
        self.assertIn("NandiWifProviderName", installer_text)
        self.assertIn("//iam.googleapis.com/$NandiWifProviderName", install_mod)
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
        fake_msal = mock.Mock(spec=["PublicClientApplication"])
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
            self.assertEqual(fake_pca.last_silent_args, (["User.Read"], {"username": "dev@corp.example.com"}, True))
            self.assertEqual(len(fake_pca.silent_calls), 1)

    def test_get_entra_token_retries_with_claims_challenge_on_stale_wam_id_token(self):
        mod = _load_get_entra_token()
        stale_res = {"id_token": "eyJ.stale.jwt", "id_token_claims": {"exp": 1000}}
        fresh_res = {"id_token": "eyJ.fresh.jwt", "id_token_claims": {"exp": 2000000000}}
        fake_pca = _FakePca(
            accounts=[{"username": "dev@corp.example.com", "realm": "tenant-1"}],
            silent_side_effects=[stale_res, fresh_res],
        )
        fake_msal = mock.Mock(spec=["PublicClientApplication"])
        fake_msal.PublicClientApplication.return_value = fake_pca
        buf = io.StringIO()
        err_buf = io.StringIO()
        with mock.patch.object(mod, "msal", fake_msal), \
             mock.patch.dict(os.environ, {"NANDI_AUTH_DEBUG": "1"}, clear=False), \
             mock.patch("sys.stdout", buf), \
             mock.patch("sys.stderr", err_buf):
            rc = mod.main(["--tenant-id", "tenant-1", "--client-id", "client-1"])

        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue().strip())
        self.assertTrue(parsed["success"])
        self.assertEqual(parsed["id_token"], "eyJ.fresh.jwt")
        self.assertEqual(len(fake_pca.silent_calls), 2)
        self.assertIsNone(fake_pca.silent_calls[0][3])
        self.assertEqual(fake_pca.silent_calls[1][3], '{"access_token":{}}')
        self.assertIn("retrying with claims_challenge", err_buf.getvalue())
        self.assertIn("via=claims_challenge_retry", err_buf.getvalue())

    def test_get_entra_token_filters_tenant_account_and_custom_scope(self):
        mod = _load_get_entra_token()
        personal = {"username": "user@outlook.com", "realm": "9188040d-6c67-4c5b-b112-36a304b66dad"}
        corp = {"username": "dev@corp.example.com", "realm": "tenant-corp-123"}
        fake_pca = _FakePca(
            accounts=[personal, corp],
            silent_res={"id_token": "eyJ.corp.jwt", "id_token_claims": {"exp": 2000000000}},
        )
        fake_msal = mock.Mock(spec=["PublicClientApplication"])
        fake_msal.PublicClientApplication.return_value = fake_pca
        buf = io.StringIO()
        with mock.patch.object(mod, "msal", fake_msal), mock.patch("sys.stdout", buf):
            rc = mod.main([
                "--tenant-id", "tenant-corp-123",
                "--client-id", "client-1",
                "--scope", "api://client-1/nandi",
            ])
        self.assertEqual(rc, 0)
        self.assertEqual(fake_pca.last_silent_args, (["api://client-1/nandi"], corp, True))

    def test_get_entra_token_fail_closed_and_interactive_mode(self):
        mod = _load_get_entra_token()

        # 1. No cached account and prompt="none" returns error -> fails closed with NO_WAM_ACCOUNT
        fake_pca_empty = _FakePca(accounts=[], interactive_res={"error": "broker_error"})
        fake_msal_empty = mock.Mock(spec=["PublicClientApplication"])
        fake_msal_empty.PublicClientApplication.return_value = fake_pca_empty
        buf = io.StringIO()
        with mock.patch.object(mod, "msal", fake_msal_empty), mock.patch("sys.stdout", buf):
            rc = mod.main(["--tenant-id", "t", "--client-id", "c"])
        self.assertEqual(rc, 1)
        self.assertEqual(
            fake_pca_empty.last_interactive_kwargs,
            {"scopes": ["User.Read"], "prompt": "none", "parent_window_handle": 42},
        )
        err = json.loads(buf.getvalue().strip())
        self.assertFalse(err["success"])
        self.assertEqual(err["code"], "NO_WAM_ACCOUNT")
        self.assertIn("No cached Entra WAM account", err["message"])

        # 1b. Zero-touch Entra-joined path: empty cache + prompt="none" returns id_token silently
        fake_pca_zt = _FakePca(
            accounts=[],
            interactive_res={"id_token": "eyJ.zt.jwt", "id_token_claims": {"exp": 2000000000}},
        )
        fake_msal_zt = mock.Mock(spec=["PublicClientApplication"])
        fake_msal_zt.PublicClientApplication.return_value = fake_pca_zt
        buf_zt = io.StringIO()
        with mock.patch.object(mod, "msal", fake_msal_zt), mock.patch("sys.stdout", buf_zt):
            rc_zt = mod.main(["--tenant-id", "t", "--client-id", "c"])
        self.assertEqual(rc_zt, 0)
        self.assertEqual(json.loads(buf_zt.getvalue().strip())["id_token"], "eyJ.zt.jwt")

        # 2. Interactive bootstrap mode uses CONSOLE_WINDOW_HANDLE
        fake_pca_int = _FakePca(
            interactive_res={"id_token": "eyJ.int.jwt", "id_token_claims": {"exp": 2000000000}}
        )
        fake_msal_int = mock.Mock(spec=["PublicClientApplication"])
        fake_msal_int.PublicClientApplication.return_value = fake_pca_int
        buf2 = io.StringIO()
        with mock.patch.object(mod, "msal", fake_msal_int), mock.patch("sys.stdout", buf2):
            rc2 = mod.main(["--tenant-id", "t", "--client-id", "c", "--interactive-signin"])
        self.assertEqual(rc2, 0)
        self.assertEqual(
            fake_pca_int.last_interactive_kwargs,
            {"scopes": ["User.Read"], "parent_window_handle": 42},
        )

    def test_get_entra_token_persists_encrypted_cache_across_processes(self):
        mod = _load_get_entra_token()

        class _FakeCache:
            def __init__(self):
                self.state = ""
                self.has_state_changed = False

            def deserialize(self, data):
                self.state = data

            def serialize(self):
                return self.state

        class _CachingPca:
            CONSOLE_WINDOW_HANDLE = 42

            def __init__(self, client_id, authority, enable_broker_on_windows, token_cache):
                self._cache = token_cache

            def get_accounts(self):
                return json.loads(self._cache.state) if self._cache.state else []

            def acquire_token_interactive(self, scopes, parent_window_handle):
                self._cache.state = json.dumps([{"username": "dev@corp.example.com", "realm": "tenant-1"}])
                self._cache.has_state_changed = True
                return {"id_token": "eyJ.int.jwt", "id_token_claims": {"exp": 2000000000}}

            def acquire_token_silent(self, scopes, account, force_refresh=False):
                assert account["realm"] == "tenant-1"
                assert force_refresh is True
                return {"id_token": "eyJ.silent.jwt", "id_token_claims": {"exp": 2000000000}}

        fake_mod = mock.Mock()
        fake_mod.SerializableTokenCache = _FakeCache
        fake_mod.PublicClientApplication = _CachingPca
        # Reversible toy XOR cipher standing in for Windows DPAPI in Linux unit tests
        xor = lambda b: bytes(x ^ 0x5A for x in b)

        with tempfile.TemporaryDirectory() as tmpdir:
            cache_file = os.path.join(tmpdir, "msal_wam_cache.bin")
            res1 = mod.acquire_entra_id_token(
                "tenant-1", "client-1", interactive=True, msal_module=fake_mod,
                cache_path=cache_file, protect_fn=xor, unprotect_fn=xor,
            )
            self.assertEqual(res1["id_token"], "eyJ.int.jwt")
            self.assertTrue(os.path.isfile(cache_file))
            with open(cache_file, "rb") as f:
                raw_disk = f.read()
            self.assertNotIn(b"dev@corp.example.com", raw_disk)

            # Second fresh process loads encrypted cache and succeeds silently
            res2 = mod.acquire_entra_id_token(
                "tenant-1", "client-1", interactive=False, msal_module=fake_mod,
                cache_path=cache_file, protect_fn=xor, unprotect_fn=xor,
            )
            self.assertEqual(res2["id_token"], "eyJ.silent.jwt")

    def test_auth_diagnostics_classification_and_redaction(self):
        cases = [
            ("[NO_WAM_ACCOUNT] No cached Entra WAM account found", "NO_WAM_ACCOUNT"),
            ("Unable to get authority configuration for https://login.microsoftonline.com/1111", "ENTRA_INVALID_TENANT"),
            ("No module named 'msal'", "MSAL_MISSING"),
            ("Acquired Entra OIDC id_token is expired", "IDP_TOKEN_EXPIRED"),
            ("FileNotFoundError: oidc_id_token.txt", "IDP_TOKEN_MISSING"),
            ("disable_programmatic_signin is true", "STS_PROGRAMMATIC_SIGNIN_DISABLED"),
            ("Invalid subject_token_type for specified provider. Allowed values: urn:ietf:params:oauth:token-type:saml2", "STS_SAML_PROVIDER_NOT_OIDC"),
            ("invalid_grant: wrong_audience", "STS_AUDIENCE_MISMATCH"),
            ("SSLCertVerificationError: CERTIFICATE_VERIFY_FAILED", "TLS_CERT_ERROR"),
            ("HTTPSConnectionPool: Read timed out", "NETWORK_TIMEOUT"),
            ("GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES must be 1", "EXECUTABLE_NOT_ALLOWED"),
        ]
        for raw, expected_code in cases:
            classified = auth_diagnostics.classify_auth_exception(raw)
            self.assertEqual(classified["code"], expected_code)

        # Verify fallback redacts JWTs, GCP tokens, Bearer headers, and secrets
        fake_gcp_tok = "ya29" + ".a0AfB_byC1234567890"
        leaky = (
            "Unexpected error with eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlMTIz "
            f"and {fake_gcp_tok} and Bearer abcdef123456 and client_secret=supersecret"
        )
        fallback = auth_diagnostics.classify_auth_exception(leaky)
        self.assertEqual(fallback["code"], "AUTH_REFRESH_FAILED")
        self.assertNotIn("eyJhbGci", fallback["summary"])
        self.assertNotIn(fake_gcp_tok, fallback["summary"])
        self.assertNotIn("abcdef123456", fallback["summary"])
        self.assertNotIn("supersecret", fallback["summary"])
        self.assertIn("[REDACTED_JWT]", fallback["summary"])
        self.assertIn("[REDACTED_TOKEN]", fallback["summary"])

    def test_refresh_writes_clears_and_client_surfaces_last_auth_error(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            token_path = os.path.join(tmpdir, "cache", "access_token")
            cred_path = os.path.join(tmpdir, "cred-config.json")
            with open(cred_path, "w", encoding="utf-8") as f:
                f.write("{}")

            # 1. Refresh fails -> writes last_auth_error.json
            failing_creds = mock.Mock()
            failing_creds.refresh.side_effect = RuntimeError("[NO_WAM_ACCOUNT] No cached Entra WAM account found")
            with mock.patch.object(refresh_adc_token, "google_auth") as mock_ga, \
                 mock.patch.object(refresh_adc_token, "google_auth_requests") as mock_gar:
                mock_ga.default.return_value = (failing_creds, "proj")
                mock_gar.Request.return_value = mock.Mock()
                with self.assertRaises(RuntimeError):
                    refresh_adc_token.refresh_token_to_file(cred_path, token_path)

            err_file = auth_diagnostics.error_file_for_token(token_path)
            self.assertTrue(os.path.isfile(err_file))

            # 2. ModelArmorClient surfaces structured error code when no token is available
            ModelArmorClient._cached_token = None
            ModelArmorClient._auth_attempted = False
            with mock.patch.dict(os.environ, {"GCP_ACCESS_TOKEN_FILE": token_path, "MODEL_ARMOR_NO_AUTH": "1"}, clear=False):
                client = ModelArmorClient(project_id="p", location="us", template_id="t")
                resp = client.sanitize_user_prompt("hello")
            self.assertFalse(resp.success)
            self.assertIn("NO_WAM_ACCOUNT", resp.error_message)
            self.assertIn("--interactive-signin", resp.error_message)

            # 3. Stale error (>2h) is marked stale
            stale = auth_diagnostics.read_auth_error(token_path, now=9999999999.0)
            self.assertIsNotNone(stale)
            self.assertTrue(stale["stale"])
            self.assertIn("stale >2h", auth_diagnostics.format_auth_error_message(stale))

            # 4. Subsequent successful refresh clears last_auth_error.json
            ok_creds = mock.Mock()
            ok_creds.token = "ya29" + ".fresh-token"
            with mock.patch.object(refresh_adc_token, "google_auth") as mock_ga, \
                 mock.patch.object(refresh_adc_token, "google_auth_requests") as mock_gar:
                mock_ga.default.return_value = (ok_creds, "proj")
                mock_gar.Request.return_value = mock.Mock()
                rc = refresh_adc_token.refresh_token_to_file(cred_path, token_path)
            self.assertEqual(rc, 0)
            self.assertFalse(os.path.exists(err_file))

    def test_inprocess_step3_error_not_masked_by_missing_gcloud_step4(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_tok = os.path.join(tmpdir, "cache", "access_token")
            ModelArmorClient._cached_token = None
            ModelArmorClient._auth_attempted = False
            failing_creds = mock.Mock()
            failing_creds.refresh.side_effect = RuntimeError("invalid_grant: wrong_audience")
            env_patch = {"GCP_ACCESS_TOKEN_FILE": missing_tok}
            with mock.patch.dict(os.environ, env_patch, clear=False), \
                 mock.patch("src.model_armor.client.google_auth") as mock_ga, \
                 mock.patch("src.model_armor.client.google_auth_requests") as mock_gar, \
                 mock.patch("src.model_armor.client.subprocess.run", side_effect=FileNotFoundError("gcloud not found")):
                os.environ.pop("MODEL_ARMOR_NO_AUTH", None)
                os.environ.pop("GOOGLE_OAUTH_ACCESS_TOKEN", None)
                os.environ.pop("GCP_ACCESS_TOKEN", None)
                mock_ga.default.return_value = (failing_creds, "proj")
                mock_gar.Request.return_value = mock.Mock()
                client = ModelArmorClient(project_id="p", location="us", template_id="t")
                resp = client.sanitize_user_prompt("hello")
            self.assertFalse(resp.success)
            self.assertIn("STS_AUDIENCE_MISMATCH", resp.error_message)
            self.assertNotIn("IDP_TOKEN_MISSING", resp.error_message)

    def test_installer_exposes_validated_refresh_interval_minutes(self):
        installer_path = os.path.join(
            os.path.dirname(__file__),
            "..",
            "AGY-Plugin",
            "bin",
            "install-enterprise-windows.ps1",
        )
        with open(installer_path, "r", encoding="utf-8") as fh:
            content = fh.read()
        self.assertIn("[ValidateRange(15, 720)]", content)
        self.assertIn("[int]$TokenSessionMinutes = 60", content)
        self.assertIn("[ValidateRange(5, 360)]", content)
        self.assertIn("[int]$RefreshIntervalMinutes = 25", content)
        self.assertIn("-TokenSessionMinutes     Workforce Pool --session-duration in minutes", content)
        self.assertIn("-RefreshIntervalMinutes  Background token refresh interval in minutes", content)
        self.assertIn("Invalid refresh/session timing for WorkloadX509", content)
        self.assertIn('Set-YamlQuotedScalar -YamlText $CfgText -Key "token_file_max_age_seconds"', content)
        self.assertIn("-RepetitionInterval (New-TimeSpan -Minutes $RefreshIntervalMinutes)", content)


if __name__ == "__main__":
    unittest.main()
