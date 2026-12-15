"""Human-friendly names for RouterOS board-name values."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .config import settings
from .model_alias_data import (
    MAX_ALIAS_LENGTH,
    MAX_MODEL_LENGTH,
    display_name as _display_name,
    load_aliases,
    read_alias_file,
    sources_matching_alias as _sources_matching_alias,
)

ALIASES_PATH = Path(__file__).resolve().parent / "model_aliases.json"
LOCAL_PATH = settings.data_dir / "model_aliases.local.json"

_aliases: dict[str, tuple[str, str]] | None = None


def _load() -> dict[str, tuple[str, str]]:
    """Built-in aliases are defaults; locally configured names take precedence."""
    global _aliases
    if _aliases is None:
        _aliases = load_aliases(ALIASES_PATH, LOCAL_PATH)
    return _aliases


def forget_cache() -> None:
    """Reload aliases after a write, and give tests a clean cache boundary."""
    global _aliases
    _aliases = None


def display_name(model: str) -> str:
    """Return the configured alias, or the original RouterOS model name."""
    return _display_name(model, _load())


def sources_matching_alias(text: str) -> list[str]:
    """Return raw model names whose alias contains the supplied search text."""
    return _sources_matching_alias(text, _load())


def save_local(model: str, alias: str) -> None:
    """Add/update a local exact match, or remove it when alias is blank."""
    model = str(model or "").strip()[:MAX_MODEL_LENGTH]
    alias = str(alias or "").strip()[:MAX_ALIAS_LENGTH]
    if not model:
        return

    key = model.casefold()
    rows = [
        row for row in read_alias_file(LOCAL_PATH)
        if row[0].casefold() != key
    ]
    if alias:
        rows.append((model, alias))
    LOCAL_PATH.parent.mkdir(parents=True, exist_ok=True)
    LOCAL_PATH.write_text(
        json.dumps(
            {
                "_note": "Local RouterOS model aliases. Preserved across updates.",
                "models": [
                    {"model": source, "alias": name}
                    for source, name in rows
                ],
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    forget_cache()


def local_mappings() -> list[dict[str, str]]:
    """Local aliases that can be edited from the settings page."""
    return [
        {"model": model, "alias": alias}
        for model, alias in read_alias_file(LOCAL_PATH)
    ]


def unknown_models() -> list[dict[str, Any]]:
    """Models currently in inventory that have no built-in or local alias."""
    from .database import query

    rows = query(
        "SELECT board_name, COUNT(*) AS devices FROM devices "
        "WHERE trim(board_name) <> '' "
        "GROUP BY board_name ORDER BY board_name COLLATE NOCASE"
    )
    return [
        {"model": str(row["board_name"]), "devices": int(row["devices"])}
        for row in rows
        if display_name(str(row["board_name"])) == str(row["board_name"])
    ]
