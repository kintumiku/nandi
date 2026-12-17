"""Unit tests for ModelArmorClient fast-fail, Windows CA fallback, and WAM timeouts."""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_ROOT = REPO_ROOT / "AGY-Plugin"
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from src.cli import refresh_adc_token
from src.model_armor import client as ma_client


class TestClientFastFailAndCaFallback(unittest.TestCase):
    """Verify Enterprise MDM fast-fail, TLS_CERT_ERROR short-circuit, and CA fallback."""

    def setUp(self) -> None:
        ma_client.ModelArmorClient._auth_attempted = False
        ma_client.ModelArmorClient._cached_token = None

    def tearDown(self) -> None:
        ma_client.ModelArmorClient._auth_attempted = False
        ma_client.ModelArmorClient._cached_token = None

    def test_enterprise_token_file_missing_skips_adc_and_gcloud(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing_tok = os.path.join(tmp, "access_token")
            err_file = os.path.join(tmp, "last_auth_error.json")
            Path(err_file).write_text(
                '{"code":"NETWORK_TIMEOUT","summary":"WAM timed out","action":"Retry sync"}',
                encoding="utf-8",
            )
            cfg_file = os.path.join(tmp, "config.yaml")
            Path(cfg_file).write_text(
                f'model_armor:\n  project_id: "p"\n  location: "us"\n  template_id: "t"\n  token_file: "{missing_tok}"\n',
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {}, clear=False), \
                 mock.patch.object(ma_client, "google_auth") as mock_ga, \
                 mock.patch.object(ma_client.subprocess, "run") as mock_sub:
                os.environ.pop("GOOGLE_OAUTH_ACCESS_TOKEN", None)
                os.environ.pop("GCP_ACCESS_TOKEN", None)
                os.environ.pop("GCP_ACCESS_TOKEN_FILE", None)
                cli = ma_client.ModelArmorClient(config_path=cfg_file)
                resp = cli.sanitize_user_prompt("hello")
                self.assertFalse(resp.success)
                self.assertIn("NETWORK_TIMEOUT", resp.error_message or "")
                mock_ga.default.assert_not_called()
                mock_sub.assert_not_called()

    def test_enterprise_token_file_http_401_retry_still_fast_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tok_file = os.path.join(tmp, "access_token")
            Path(tok_file).write_text("revoked-token", encoding="utf-8")
            cfg_file = os.path.join(tmp, "config.yaml")
            Path(cfg_file).write_text(
                f'model_armor:\n  project_id: "p"\n  location: "us"\n  template_id: "t"\n  token_file: "{tok_file}"\n',
                encoding="utf-8",
            )
            err_401 = ma_client.urllib.error.HTTPError(
                url="https://modelarmor.us.rep.googleapis.com/v1/test",
                code=401,
                msg="Unauthorized",
                hdrs=None,
                fp=None,
            )
            err_401.read = lambda: b"invalid token"
            with mock.patch.dict(os.environ, {}, clear=False), \
                 mock.patch.object(ma_client.urllib.request, "urlopen", side_effect=err_401), \
                 mock.patch.object(ma_client, "google_auth") as mock_ga, \
                 mock.patch.object(ma_client.subprocess, "run") as mock_sub:
                os.environ.pop("GOOGLE_OAUTH_ACCESS_TOKEN", None)
                os.environ.pop("GCP_ACCESS_TOKEN", None)
                os.environ.pop("GCP_ACCESS_TOKEN_FILE", None)
                cli = ma_client.ModelArmorClient(config_path=cfg_file)
                resp = cli.sanitize_user_prompt("hello")
                self.assertFalse(resp.success)
                self.assertIn("HTTP 401", resp.error_message or "")
                mock_ga.default.assert_not_called()
                mock_sub.assert_not_called()

    def test_standalone_tls_cert_error_aborts_before_gcloud(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_file = os.path.join(tmp, "config.yaml")
            Path(cfg_file).write_text(
                'model_armor:\n  project_id: "p"\n  location: "us"\n  template_id: "t"\n',
                encoding="utf-8",
            )
            fake_creds = mock.MagicMock()
            fake_creds.refresh.side_effect = RuntimeError("SSL: CERTIFICATE_VERIFY_FAILED")
            with mock.patch.dict(os.environ, {}, clear=False), \
                 mock.patch.object(ma_client, "google_auth") as mock_ga, \
                 mock.patch.object(ma_client, "google_auth_requests"), \
                 mock.patch.object(ma_client.subprocess, "run") as mock_sub:
                os.environ.pop("GOOGLE_OAUTH_ACCESS_TOKEN", None)
                os.environ.pop("GCP_ACCESS_TOKEN", None)
                os.environ.pop("GCP_ACCESS_TOKEN_FILE", None)
                mock_ga.default.return_value = (fake_creds, "p")
                cli = ma_client.ModelArmorClient(config_path=cfg_file)
                tok = cli._get_auth_token()
                self.assertIsNone(tok)
                self.assertEqual((cli._last_inprocess_auth_error or {}).get("code"), "TLS_CERT_ERROR")
                mock_sub.assert_not_called()

    def test_windows_ca_bundle_env_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            certs_dir = Path(tmp) / "Nandi" / "certs"
            certs_dir.mkdir(parents=True)
            bundle = certs_dir / "combined-ca-bundle.pem"
            bundle.write_text("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n", encoding="utf-8")
            with mock.patch.object(ma_client.os, "name", "nt"), \
                 mock.patch.object(refresh_adc_token.os, "name", "nt"), \
                 mock.patch.dict(os.environ, {"ProgramData": tmp}, clear=False):
                os.environ.pop("REQUESTS_CA_BUNDLE", None)
                os.environ.pop("SSL_CERT_FILE", None)
                resolved = ma_client._ensure_windows_ca_bundle_env()
                self.assertEqual(resolved, str(bundle))
                self.assertEqual(os.environ.get("REQUESTS_CA_BUNDLE"), str(bundle))
                self.assertEqual(os.environ.get("SSL_CERT_FILE"), str(bundle))

    def test_wam_timeout_bumped_in_installer_and_sync_scripts(self) -> None:
        oidc_text = (PLUGIN_ROOT / "bin" / "channels" / "install-workforceoidc.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("timeout_millis = 30000", oidc_text)
        self.assertNotIn("timeout_millis = 10000", oidc_text)

        sync_text = (PLUGIN_ROOT / "bin" / "sync-user-nandi.ps1").read_text(encoding="utf-8-sig")
        self.assertIn('$TargetTokenPath "35"', sync_text)
        self.assertEqual(refresh_adc_token.DEFAULT_REFRESH_TIMEOUT_SECONDS, 35.0)


if __name__ == "__main__":
    unittest.main()
