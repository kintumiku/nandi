"""Regression tests for Windows Python PYTHONHOME/PYTHONPATH & PS 5.1 stderr isolation."""

import os
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BIN_DIR = REPO_ROOT / "AGY-Plugin" / "bin"


class TestPythonEnvIsolation(unittest.TestCase):
    """Verify installer and runtime scripts isolate Python from PYTHONHOME/PYTHONPATH."""

    def test_install_enterprise_windows_isolates_python_env_and_ps51_probe(self) -> None:
        text = (BIN_DIR / "install-enterprise-windows.ps1").read_text(encoding="utf-8-sig")
        self.assertIn('foreach ($PyEnvVar in @("PYTHONHOME", "PYTHONPATH"))', text)
        self.assertIn('$ErrorActionPreference = "Continue"', text)
        self.assertIn("& $ExePath -E -c", text)
        self.assertIn("& $PythonExe -E -m venv --clear $VenvDir", text)
        self.assertIn("& $VenvPython -E -m pip install --no-index", text)
        self.assertIn("& $VenvPython -E $RefreshCliPath --print-certifi", text)
        self.assertIn('$HookCmdPrefix = "`"$VenvPython`" -E `"$HookScriptPath`""', text)

    def test_runtime_and_channel_scripts_pass_dash_e(self) -> None:
        oidc = (BIN_DIR / "channels" / "install-workforceoidc.ps1").read_text(encoding="utf-8-sig")
        self.assertIn('`"$VenvPython`" -E `"$EntraPyPath`"', oidc)
        self.assertIn('-Argument "-E `"$SilentLauncher`" powershell.exe $PsArgs"', oidc)

        x509 = (BIN_DIR / "channels" / "install-workloadx509.ps1").read_text(encoding="utf-8-sig")
        self.assertIn('-Argument "-E `"$SilentLauncher`" powershell.exe $PsArgs"', x509)

        sync = (BIN_DIR / "sync-user-nandi.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("& $PythonExe -E $RefreshCliPath $CredConfigPath $TargetTokenPath", sync)

        mtls = (BIN_DIR / "refresh-mtls-system.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("& $VenvPython -E $RefreshCliPath $CredConfigPath $TokenFile", mtls)

        remed = (BIN_DIR / "intune-remediate-silent-sync.ps1").read_text(encoding="utf-8-sig")
        self.assertIn('$NewArgs = "-E `"$LauncherPath`" $Exec $OrigArgs"', remed)

    def test_python_dash_e_ignores_poisoned_pythonhome_and_pythonpath(self) -> None:
        env = dict(os.environ)
        env["PYTHONHOME"] = "/nonexistent/bogus_python_home"
        env["PYTHONPATH"] = "/nonexistent/bogus_python_path"

        bad = subprocess.run(
            [sys.executable, "-c", "import struct, sys; print('ok')"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad.returncode, 0)

        good = subprocess.run(
            [sys.executable, "-E", "-c", "import struct, sys; print('%d.%d|%d' % (sys.version_info[0], sys.version_info[1], struct.calcsize('P') * 8))"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(good.returncode, 0, msg=good.stderr)
        self.assertRegex(good.stdout.strip(), r"^3\.\d+\|(32|64)$")


if __name__ == "__main__":
    unittest.main()
