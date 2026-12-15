"""Dependency-light reader for shared RouterOS model alias files."""

from __future__ import annotations

import json
import logging
from pathlib import Path

log = logging.getLogger("tikpilot.model_alias_data")
MAX_MODEL_LENGTH = 200
MAX_ALIAS_LENGTH = 80
AliasIndex = dict[str, tuple[str, str]]


def read_alias_file(path: Path) -> list[tuple[str, str]]:
    """Read valid model/alias pairs; absent or malformed files are empty."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError):
        log.warning("Could not read model aliases from %s", path)
        return []

    rows: list[tuple[str, str]] = []
    entries = data.get("models", []) if isinstance(data, dict) else []
    if not isinstance(entries, list):
        return rows
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        model = str(entry.get("model") or "").strip()[:MAX_MODEL_LENGTH]
        alias = str(entry.get("alias") or "").strip()[:MAX_ALIAS_LENGTH]
        if model and alias:
            rows.append((model, alias))
    return rows


def load_aliases(built_in_path: Path, local_path: Path) -> AliasIndex:
    """Load built-in names first and let local mappings override them."""
    aliases: AliasIndex = {}
    for path in (built_in_path, local_path):
        aliases.update(
            {
                model.casefold(): (model, alias)
                for model, alias in read_alias_file(path)
            }
        )
    return aliases


def display_name(model: str, aliases: AliasIndex) -> str:
    """Return the mapped display label, or the original board name."""
    original = str(model or "").strip()
    mapped = aliases.get(original.casefold())
    return mapped[1] if mapped else original


def sources_matching_alias(text: str, aliases: AliasIndex) -> list[str]:
    """Find raw board names whose current alias contains a search term."""
    needle = str(text or "").casefold()
    if not needle:
        return []
    return [
        model for model, alias in aliases.values()
        if needle in alias.casefold()
    ]
