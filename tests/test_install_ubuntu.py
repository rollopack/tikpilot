import re
import subprocess
from pathlib import Path

import pytest


INSTALLER = Path(__file__).resolve().parents[1] / "install-ubuntu.sh"


def _resolve_port(explicit_port: str, app_env: Path, source_env: Path) -> str:
    installer = INSTALLER.read_text(encoding="utf-8")
    match = re.search(
        r"(?ms)^resolve_install_port\(\) \{\n.*?^\}",
        installer,
    )
    assert match is not None, "installer must define resolve_install_port"
    command = f'{match.group(0)}\nresolve_install_port "$@"'
    result = subprocess.run(
        [
            "bash",
            "-c",
            command,
            "test-port",
            explicit_port,
            str(app_env),
            str(source_env),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=5,
    )
    return result.stdout.strip()


@pytest.mark.parametrize(
    ("explicit_port", "app_contents", "source_contents", "expected"),
    [
        ("9090", "PORT=6061\n", "PORT=6062\n", "9090"),
        ("", "ADMIN_USERNAME=admin\n", "PORT=6062\n", "8080"),
        ("", "PORT=6061\n", "PORT=6062\n", "6061"),
        ("", None, "PORT=6062\n", "6062"),
        ("", None, None, "8080"),
    ],
)
def test_installer_selects_the_port_from_the_effective_configuration(
    tmp_path, explicit_port, app_contents, source_contents, expected
):
    app_dir = tmp_path / "app"
    source_dir = tmp_path / "source"
    app_dir.mkdir()
    source_dir.mkdir()
    app_env = app_dir / "app-config"
    source_env = source_dir / "source-config"

    if app_contents is not None:
        app_env.write_text(app_contents, encoding="utf-8")
    if source_contents is not None:
        source_env.write_text(source_contents, encoding="utf-8")

    assert _resolve_port(explicit_port, app_env, source_env) == expected


def test_fresh_installer_configuration_uses_a_supported_interface_language():
    installer = INSTALLER.read_text(encoding="utf-8")
    assert re.search(r"(?m)^DEFAULT_LANG=en$", installer), (
        "fresh installs must not inherit the installer message locale as UI language"
    )
