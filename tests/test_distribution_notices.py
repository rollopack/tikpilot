import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_docker_image_includes_both_project_license_notices():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"(?m)^COPY\s+LICENSE\s+LICENSE-MIT\s+\./$", dockerfile), (
        "container image must include GPL and inherited MIT notices"
    )


def test_ubuntu_install_copies_both_project_license_notices():
    installer = (ROOT / "install-ubuntu.sh").read_text(encoding="utf-8")
    copy_loop = re.search(r"for item in(?P<items>.*?)\s*;\s*do", installer, re.S)
    assert copy_loop is not None, "installer file-copy list not found"
    copied_items = set(copy_loop.group("items").split())
    assert {"LICENSE", "LICENSE-MIT"} <= copied_items, (
        "Ubuntu installation must retain GPL and inherited MIT notices"
    )


def test_panel_backup_archives_both_project_license_notices():
    module = ast.parse((ROOT / "app/panelbackup.py").read_text(encoding="utf-8"))
    assignment = next(
        node for node in module.body
        if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "CODE_ITEMS"
                for target in node.targets)
    )
    code_items = set(ast.literal_eval(assignment.value))
    assert {"LICENSE", "LICENSE-MIT"} <= code_items, (
        "panel restore archive must retain GPL and inherited MIT notices"
    )


def test_panel_archive_packages_docker_restore_files_not_ubuntu_restore_scripts():
    module = ast.parse((ROOT / "app/panelbackup.py").read_text(encoding="utf-8"))
    assignment = next(
        node for node in module.body
        if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "CODE_ITEMS"
                for target in node.targets)
    )
    code_items = set(ast.literal_eval(assignment.value))
    assert {".dockerignore", "Dockerfile", "docker-compose.yml"} <= code_items
    assert not {
        "install-ubuntu.sh", "restore-data.sh", "migrate-from-rosmanager.sh",
    } & code_items

    panelbackup = (ROOT / "app/panelbackup.py").read_text(encoding="utf-8")
    assert "docker stop tikpilot2" in panelbackup
    assert "docker cp data/. tikpilot2:/data/" in panelbackup
    assert "docker start tikpilot2" in panelbackup
    assert "RESTORE ON CLEAN UBUNTU" not in panelbackup
    assert "sudo bash restore.sh" not in panelbackup
    assert "env               ->" not in panelbackup


def test_docker_build_context_excludes_data_and_archived_environment():
    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert {"data/", ".env", "env", "*.db", "*.key"} <= set(dockerignore)


def test_archive_readme_explains_docker_restore():
    source = (ROOT / "app/panelbackup.py").read_text(encoding="utf-8")
    assert "RESTORE WITH DOCKER" in source
    assert "docker cp data/. tikpilot2:/data/" in source
    assert "RESTORE ON CLEAN UBUNTU" not in source
    assert "sudo systemctl" not in source


def test_restore_guides_show_data_copy_and_restart_for_docker_only():
    backups_ui = (ROOT / "templates/backups.html").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    readme_it = (ROOT / "README.it.md").read_text(encoding="utf-8")
    moving_section = readme.split("## Moving to another server", 1)[1].split("\n## ", 1)[0]
    assert "docker cp data/. tikpilot2:/data/" in backups_ui
    assert "docker start tikpilot2" in backups_ui
    assert "Replace" in backups_ui
    assert "restore-data.sh" not in readme
    assert "docker cp data/. tikpilot2:/data/" in moving_section
    assert "docker start tikpilot2" in moving_section
    assert "sudo systemctl" not in moving_section
    assert "docker cp data/. tikpilot2:/data/" in readme_it
    assert "docker start tikpilot2" in readme_it
    archive_section = readme_it.split("Il pannello può inoltre creare", 1)[1].split(
        "### Altre funzioni", 1
    )[0]
    assert ".env" not in archive_section
