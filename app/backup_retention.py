"""Retention policy for downloaded RouterOS backup files."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import settings
from .database import execute, query
from .mikrotik import safe_filename


def _created_at_timestamp(value: Any, fallback: float) -> float:
    """Convert a database timestamp to a sort key, with a stable fallback."""
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        return stamp.timestamp()
    except (TypeError, ValueError, OverflowError):
        return fallback


def _file_timestamp(path: Path, created_at: Any, row_id: int) -> float:
    """Prefer the file's timestamp; use its database timestamp if it is missing."""
    try:
        return path.stat().st_mtime
    except OSError:
        pass

    generated = re.search(
        r"_(\d{8}-\d{6})\.(?:backup|rsc)$", path.name, re.IGNORECASE
    )
    if generated:
        try:
            return datetime.strptime(
                generated.group(1), "%Y%m%d-%H%M%S"
            ).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            pass
    return _created_at_timestamp(created_at, float(row_id))


def prune_backups(device_ids: list[int], keep: int) -> int:
    """
    Retain the newest `keep` backup sets per device, across job origins.

    Database rows group current backups by job and legacy rows by filename stem.
    Generated files in a successful device's folder that lack a database row
    are included too, so older on-disk copies remain subject to retention.
    """
    if keep <= 0 or not device_ids:
        return 0

    unique_ids = list(dict.fromkeys(int(device_id) for device_id in device_ids))
    marks = ",".join("?" for _ in unique_ids)
    rows = query(
        "SELECT id, device_id, device_name, job_id, filename, created_at "
        f"FROM backups WHERE device_id IN ({marks}) "
        "ORDER BY device_id, id DESC",
        tuple(unique_ids),
    )
    device_names = {
        int(row["id"]): row["name"]
        for row in query(
            f"SELECT id, name FROM devices WHERE id IN ({marks})",
            tuple(unique_ids),
        )
    }
    for row in rows:
        device_names.setdefault(int(row["device_id"]), row["device_name"])

    backup_root = settings.backup_dir.resolve()
    # Each device has independent sets, even though a recurring job shares its
    # job ID across the fleet.
    sets: dict[int, dict[tuple[str, Any], dict[str, Any]]] = {}
    stems: dict[int, dict[str, tuple[str, Any]]] = {}

    def add_file(
        device_id: int,
        set_id: tuple[str, Any],
        path: Path,
        order: float,
        row_id: int | None = None,
    ) -> None:
        entry = sets.setdefault(device_id, {}).setdefault(
            set_id, {"files": set(), "rows": set(), "order": (float("-inf"), -1)}
        )
        entry["files"].add(path)
        if row_id is not None:
            entry["rows"].add(row_id)
        entry["order"] = max(entry["order"], (order, row_id or -1))

    known_paths: dict[int, set[Path]] = {}
    for row in rows:
        device_id = int(row["device_id"])
        stored_path = settings.backup_dir / row["filename"]
        if stored_path.is_symlink():
            continue
        path = stored_path.resolve()
        if not path.is_relative_to(backup_root):
            continue

        # Older rows may contain only the basename even though the file was
        # later organized into the device-specific backup folder.
        device_name = device_names.get(device_id)
        if not stored_path.exists() and device_name:
            folder = backup_root / (
                f"{device_id}-{safe_filename(str(device_name))}"
            )
            fallback = folder / Path(row["filename"]).name
            if not fallback.is_symlink() and fallback.is_file():
                resolved_fallback = fallback.resolve()
                if resolved_fallback.is_relative_to(backup_root):
                    path = resolved_fallback

        if path.exists() and not path.is_file():
            continue

        if row["job_id"] is not None:
            set_id = ("job", int(row["job_id"]))
        else:
            set_id = ("legacy", Path(row["filename"]).stem)

        stem = Path(row["filename"]).stem
        stems.setdefault(device_id, {}).setdefault(stem, set_id)
        known_paths.setdefault(device_id, set()).add(path)
        add_file(
            device_id,
            set_id,
            path,
            _file_timestamp(path, row["created_at"], int(row["id"])),
            int(row["id"]),
        )

    for device_id in unique_ids:
        device_name = device_names.get(device_id)
        if not device_name:
            continue
        safe_name = safe_filename(str(device_name))
        folder_candidate = backup_root / f"{device_id}-{safe_name}"
        if folder_candidate.is_symlink():
            continue
        folder = folder_candidate.resolve()
        if not folder.is_relative_to(backup_root) or not folder.is_dir():
            continue

        generated_name = re.compile(
            rf"^{re.escape(safe_name)}_\d{{8}}-\d{{6}}\.(?:backup|rsc)$",
            re.IGNORECASE,
        )
        for candidate in folder.iterdir():
            if (
                candidate.is_symlink()
                or not candidate.is_file()
                or not generated_name.fullmatch(candidate.name)
            ):
                continue
            path = candidate.resolve()
            if not path.is_relative_to(backup_root):
                continue
            if path in known_paths.get(device_id, set()):
                continue

            stem = candidate.stem
            set_id = stems.get(device_id, {}).get(stem, ("orphan", stem))
            add_file(
                device_id,
                set_id,
                path,
                _file_timestamp(path, None, 0),
            )

    removed = 0
    for device_id, device_sets in sets.items():
        ordered_sets = sorted(
            device_sets.values(),
            key=lambda entry: entry["order"],
            reverse=True,
        )
        for expired in ordered_sets[keep:]:
            removed_paths = 0
            for path in expired["files"]:
                if path.is_file():
                    path.unlink()
                    removed_paths += 1
            for row_id in expired["rows"]:
                execute("DELETE FROM backups WHERE id = ?", (row_id,))
            removed += max(len(expired["rows"]), removed_paths)

    return removed
