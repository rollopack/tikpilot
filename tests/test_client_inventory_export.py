import importlib.util
import json
import sqlite3
from pathlib import Path

import pytest


pytest.importorskip("openpyxl")

PROJECT_ROOT = Path(__file__).resolve().parents[1]
EXPORTER_PATH = (
    PROJECT_ROOT
    / "tools"
    / "client-inventory-export"
    / "export_client_inventory.py"
)
SPEC = importlib.util.spec_from_file_location("client_inventory_export", EXPORTER_PATH)
exporter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(exporter)


def test_client_inventory_export_displays_model_aliases(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "model_aliases.local.json").write_text(
        json.dumps({
            "models": [
                {"model": "Local-board", "alias": "Local alias"},
            ],
        }),
        encoding="utf-8",
    )
    monkeypatch.setenv("DATA_DIR", str(data_dir))

    database_path = tmp_path / "tikpilot.db"
    with sqlite3.connect(database_path) as connection:
        connection.execute(
            "CREATE TABLE devices "
            "(name TEXT, board_name TEXT, last_seen TEXT)"
        )
        connection.executemany(
            "INSERT INTO devices VALUES (?, ?, ?)",
            [
                ("cliente-uno", "S53UG+5HaxD2HaxD&EG18-EA", "2026-01-01"),
                ("cliente-due", "Local-board", None),
                ("cliente-tre", "Unknown-board", "2026-01-02"),
            ],
        )

    devices = exporter.read_devices(database_path)

    assert devices == [
        ("cliente", "uno", "Chateau LTE18 ax", False),
        ("cliente", "due", "Local alias", True),
        ("cliente", "tre", "Unknown-board", False),
    ]
