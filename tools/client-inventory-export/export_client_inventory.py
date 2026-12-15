#!/usr/bin/env python3
"""Create a one-time Excel inventory with one row per device."""

from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from datetime import date
from pathlib import Path

from dotenv import load_dotenv
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill

PROJECT_ROOT = Path(__file__).resolve().parents[2]
EXPORT_DIR = Path(__file__).resolve().parent
HEADERS = ("Cliente", "Descrizione", "Modello", "Dubbio", "Fattura")

# Import only the pure JSON reader; importing app.model_aliases would initialize
# the web app configuration and access its encryption key.
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
from app.model_alias_data import display_name as model_display_name
from app.model_alias_data import load_aliases


def default_database_path() -> Path:
    """Resolve the configured Tikpilot data directory without importing the app."""
    load_dotenv(PROJECT_ROOT / ".env")
    data_dir = os.environ.get("DATA_DIR")
    return (Path(data_dir).expanduser() / "tikpilot.db" if data_dir
            else PROJECT_ROOT / "data" / "tikpilot.db").resolve()


def default_alias_path() -> Path:
    """Find local aliases in the configured data directory."""
    load_dotenv(PROJECT_ROOT / ".env")
    data_dir = os.environ.get("DATA_DIR")
    directory = Path(data_dir).expanduser() if data_dir else PROJECT_ROOT / "data"
    return (directory / "model_aliases.local.json").resolve()


def parse_name(name: str) -> tuple[str, str]:
    """Split a device name at its first hyphen, trimming surrounding spaces."""
    nominativo, separator, descrizione = name.partition("-")
    return nominativo.strip(), descrizione.strip() if separator else ""


def read_devices(database_path: Path) -> list[tuple[str, str, str, bool]]:
    """Read all devices using a read-only SQLite connection."""
    if not database_path.is_file():
        raise FileNotFoundError(f"Database Tikpilot non trovato: {database_path}")

    aliases = load_aliases(
        PROJECT_ROOT / "app" / "model_aliases.json",
        default_alias_path(),
    )
    uri = f"{database_path.as_uri()}?mode=ro"
    with sqlite3.connect(uri, uri=True) as connection:
        rows = connection.execute(
            """
            SELECT name, board_name, last_seen
            FROM devices
            """
        ).fetchall()

    return [
        (
            *parse_name(str(name or "")),
            model_display_name(str(model or "").strip(), aliases),
            not last_seen,
        )
        for name, model, last_seen in rows
    ]


def set_text(cell, value: str) -> None:
    """Keep database text literal in Excel, including values starting with '='."""
    cell.value = value
    cell.data_type = "s"


def create_workbook(
    devices: list[tuple[str, str, str, bool]], output_path: Path
) -> int:
    ordered = sorted(
        devices,
        key=lambda row: (
            row[0].casefold(),
            row[1].casefold(),
            row[2].casefold(),
            row[3],
        ),
    )

    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "Dotazioni"
    sheet.append(HEADERS)

    for cell in sheet[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="315B75")

    for cliente, descrizione, modello, dubbio in ordered:
        row = sheet.max_row + 1
        for column, value in enumerate(
            (cliente, descrizione, modello), start=1
        ):
            set_text(sheet.cell(row=row, column=column), value)
        set_text(sheet.cell(row=row, column=4), "✓" if dubbio else "")
        sheet.cell(row=row, column=5, value=None)

    sheet.freeze_panes = "A2"
    sheet.auto_filter.ref = sheet.dimensions
    for column, width in {
        "A": 28, "B": 36, "C": 26, "D": 12, "E": 18
    }.items():
        sheet.column_dimensions[column].width = width

    output_path.parent.mkdir(parents=True, exist_ok=True)
    workbook.save(output_path)
    return len(devices)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Esporta in Excel le dotazioni MikroTik dei clienti."
    )
    parser.add_argument(
        "--database",
        type=Path,
        default=None,
        help="percorso al database Tikpilot (default: DATA_DIR/tikpilot.db)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=EXPORT_DIR / f"dotazioni-clienti-{date.today():%Y%m%d}.xlsx",
        help="percorso del file Excel da generare",
    )
    args = parser.parse_args()
    database_path = (args.database or default_database_path()).expanduser().resolve()
    output_path = args.output.expanduser().resolve()

    try:
        devices = read_devices(database_path)
        device_count = create_workbook(devices, output_path)
    except (OSError, sqlite3.Error, ValueError) as exc:
        parser.exit(1, f"Errore durante l'esportazione: {exc}\n")

    print(f"Esportati {device_count} dispositivi in {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
