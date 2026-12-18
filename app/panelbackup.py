"""Archive the complete panel: database, encryption key, and device backups.

Why this is separate from router backups
----------------------------------------
Device backups live on the panel server. If that server fails, the device list,
history, and backups are lost along with it. A panel archive makes it possible
to restore the service on another machine.

What's inside and why the archive is sensitive
----------------------------------------------
The archive contains `data/fernet.key`, which can decrypt every router password
when combined with the database. This is intentional: the archive is
self-contained and can be restored without locating a separately stored key.

That convenience has a direct cost: anyone with the file has the fleet
credentials. The archive is created only on explicit request, requires a
separate permission, is recorded in the audit log, and is stored with mode 600.
Do not keep it on an unattended USB drive or send it by email.

Database consistency
--------------------
SQLite should not be copied directly while the application is running: some
data may still be in the WAL file, leaving an unusable backup. Use SQLite's
standard `backup()` mechanism to create a consistent snapshot.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .config import BASE_DIR, settings

#: Directory where panel archives are stored.
ARCHIVE_DIR_NAME = "panel"

#: Archive readme: explain what the file contains, why it is sensitive, and
#: how to handle it, including for someone who finds the file years later.
README = """Tikpilot² panel archive {version}
Created: {created}

CONTENTS

  manifest.json         version, date, and item counts
  data/tikpilot.db      devices, groups, users, and history
  data/fernet.key       key used to encrypt device passwords
  data/backups/         router backups, when included
  Dockerfile            image definition
  docker-compose.yml    Docker deployment
  .dockerignore         protects data from the image build context
  app/ templates/ ...   panel code from this version

SENSITIVE ARCHIVE

  The database and encryption key are stored together, so this archive can
  recover every router password. Treat it as a master key: do not leave it on
  an unattended USB drive, email it, or store it in the cloud without your own
  encryption.

RESTORE WITH DOCKER

  Extract this archive, stop the existing container, and copy the data into it:
    docker stop tikpilot2
    docker cp data/. tikpilot2:/data/
    docker start tikpilot2

  Example using an already-created container with a custom name (replace the
  archive path and container name with your own):
    docker start tikpilot2-archive-empty-v4
    docker cp \
      /home/rollopack/Scrivania/temp/tikpilot-panel-20261216-150333/data/. \
      tikpilot2-archive-empty-v4:/data/
    docker restart tikpilot2-archive-empty-v4

  The archive contains data/, including the database, encryption key, and
  router backups. The target container's Docker configuration remains in use.
  Replace `tikpilot2` with the container name if it differs (older installations
  may still use `tikpilot`). Back up existing data first; matching files are
  overwritten and other files remain.
"""

README_IT = """Archivio del pannello Tikpilot² {version}
Creato: {created}

CONTENUTO

  manifest.json         versione, data e conteggi
  data/tikpilot.db      dispositivi, gruppi, utenti e cronologia
  data/fernet.key       chiave usata per cifrare le password dei dispositivi
  data/backups/         copie dei router, se incluse
  Dockerfile            definizione dell'immagine
  docker-compose.yml    deploy Docker
  .dockerignore         esclude i dati dal contesto di build
  app/ templates/ ...   codice del pannello di questa versione

ARCHIVIO SENSIBILE

  Database e chiave di cifratura sono conservati insieme: questo archivio
  permette di recuperare tutte le password dei router. Trattalo come una
  chiave generale: non lasciarlo su una chiavetta incustodita, non inviarlo
  per email e non salvarlo nel cloud senza cifrarlo.

RIPRISTINO CON DOCKER

  Estrai l'archivio, ferma il container esistente e copia i dati:
    docker stop tikpilot2
    docker cp data/. tikpilot2:/data/
    docker start tikpilot2

  Esempio con un container già creato e un nome personalizzato (sostituisci il
  percorso dell'archivio e il nome del container con i tuoi):
    docker start tikpilot2-archive-empty-v4
    docker cp \
      /home/rollopack/Scrivania/temp/tikpilot-panel-20261216-150333/data/. \
      tikpilot2-archive-empty-v4:/data/
    docker restart tikpilot2-archive-empty-v4

  L'archivio contiene data/ con database, chiave di cifratura e backup dei
  router. Il container mantiene la propria configurazione Docker. Prima di
  sostituire dati esistenti, fanne una copia di sicurezza. Se il container ha
  un nome diverso, sostituisci `tikpilot2` nei comandi (nelle installazioni
  precedenti potrebbe essere ancora `tikpilot`). I file omonimi vengono
  sovrascritti, gli altri restano.
"""

#: Explicit project files to include. Never archive runtime data, virtual
#: environments, or a real devices.csv containing addresses or credentials.
CODE_ITEMS = (
    "app", "templates", "static", "tests", "tools", "docs", ".dockerignore",
    "requirements.txt", "requirements-dev.txt", "pytest.ini",
    "run.sh", "run.bat", "check.sh",
    "Dockerfile", "docker-compose.yml",
    "README.md", "README.it.md", "CHANGELOG.md",
    "SECURITY.md", "LICENSE", "LICENSE-MIT", ".env.example",
)

#: The archive is a Docker-first recovery bundle. Include its Compose build
#: definition and ignore rules, but leave host-specific installer scripts out.

#: Generated files that do not belong in the archive and only increase its size.
SKIP_PARTS = ("__pycache__", ".pytest_cache", ".venv", ".git")


def archive_dir() -> Path:
    """Return the panel archive directory, creating it on first use."""
    path = settings.backup_dir / ARCHIVE_DIR_NAME
    path.mkdir(parents=True, exist_ok=True)
    return path


def snapshot_database(target: Path) -> None:
    """Create a consistent database snapshot using SQLite's backup API.

    A direct file copy may omit data still in the WAL and produce a database
    that cannot be opened when it is needed most.
    """
    source = sqlite3.connect(str(settings.db_path))
    try:
        destination = sqlite3.connect(str(target))
        try:
            source.backup(destination)
        finally:
            destination.close()
    finally:
        source.close()


def _counts(db_copy: Path, device_backups: int) -> dict[str, Any]:
    """Count archive contents so the restore can verify the result."""
    conn = sqlite3.connect(str(db_copy))
    try:
        def one(sql: str) -> int:
            try:
                return int(conn.execute(sql).fetchone()[0])
            except sqlite3.Error:
                return 0

        return {
            "devices": one("SELECT COUNT(*) FROM devices"),
            "users": one("SELECT COUNT(*) FROM users"),
            "groups": one("SELECT COUNT(*) FROM groups"),
            "status_events": one("SELECT COUNT(*) FROM status_events"),
            "device_backups": device_backups,
        }
    finally:
        conn.close()


def _skip(path: Path) -> bool:
    """Return whether a path contains generated files to exclude from archives."""
    return any(part in SKIP_PARTS for part in path.parts) or path.suffix == ".pyc"


def build(include_device_backups: bool = True, include_code: bool = True) -> Path:
    """Build and return a Docker-first panel archive.

    Include the matching application code and Docker files alongside the
    data so recovery does not depend on finding the right release later.
    Store everything under one directory to keep extraction tidy.

    Set mode 600 immediately because the archive contains the encryption key;
    a later permission-fixing step could be forgotten.
    """
    created = datetime.now().astimezone()
    stamp = created.strftime("%Y%m%d-%H%M%S")
    name = "tikpilot-panel-%s.tar.gz" % stamp
    root = "tikpilot-panel-%s" % stamp
    path = archive_dir() / name

    with tempfile.TemporaryDirectory() as tmp:
        db_copy = Path(tmp) / "tikpilot.db"
        snapshot_database(db_copy)

        notes = Path(tmp) / "README.txt"
        notes.write_text(
            README.format(
                version=__version__,
                created=created.isoformat(timespec="seconds"),
            ),
            encoding="utf-8",
        )
        notes_it = Path(tmp) / "README.it.txt"
        notes_it.write_text(
            README_IT.format(
                version=__version__,
                created=created.isoformat(timespec="seconds"),
            ),
            encoding="utf-8",
        )

        device_backups = sorted(
            item for item in settings.backup_dir.glob("*") if item.is_file()
        ) if include_device_backups else []

        manifest = Path(tmp) / "manifest.json"
        manifest.write_text(
            json.dumps(
                {
                    "version": __version__,
                    "created": created.isoformat(timespec="seconds"),
                    "with_code": include_code,
                    "with_device_backups": include_device_backups,
                    "db_sha256": hashlib.sha256(db_copy.read_bytes()).hexdigest(),
                    **_counts(db_copy, len(device_backups)),
                },
                ensure_ascii=False,
                indent=2,
            ) + "\n",
            encoding="utf-8",
        )

        with tarfile.open(path, "w:gz") as archive:
            archive.add(db_copy, arcname=f"{root}/data/tikpilot.db")
            archive.add(notes, arcname=f"{root}/README.txt")
            archive.add(notes_it, arcname=f"{root}/README.it.txt")
            archive.add(manifest, arcname=f"{root}/manifest.json")

            key = settings.data_dir / "fernet.key"
            if key.exists():
                archive.add(key, arcname=f"{root}/data/fernet.key")

            # Do not include earlier panel archives; that would make each new
            # archive grow rapidly.
            for item in device_backups:
                archive.add(item, arcname=f"{root}/data/backups/" + item.name)

            if include_code:
                for item_name in CODE_ITEMS:
                    item = BASE_DIR / item_name
                    if not item.exists():
                        continue
                    archive.add(
                        item,
                        arcname=f"{root}/{item_name}",
                        filter=lambda info: None if _skip(Path(info.name)) else info,
                    )
    os.chmod(path, 0o600)
    return path


def listing() -> list[dict[str, Any]]:
    """List existing archives, newest first."""
    result = []
    for item in archive_dir().glob("tikpilot-panel-*.tar.gz"):
        stat = item.stat()
        result.append({
            "name": item.name,
            "size": stat.st_size,
            "created_at": datetime.fromtimestamp(stat.st_mtime, timezone.utc)
                                  .strftime("%Y-%m-%d %H:%M:%S"),
        })
    result.sort(key=lambda r: r["name"], reverse=True)
    return result


def resolve(name: str) -> Path | None:
    """Resolve an archive name while preventing path traversal.

    Names come from the browser, so validate both the expected name pattern
    and the resolved path.
    """
    if not name.startswith("tikpilot-panel-") or not name.endswith(".tar.gz"):
        return None
    root = archive_dir().resolve()
    path = (root / name).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        return None
    return path


def prune(keep: int) -> int:
    """Keep only the newest `keep` archives and return the number removed."""
    if keep <= 0:
        return 0
    extra = listing()[keep:]
    for item in extra:
        path = resolve(item["name"])
        if path:
            path.unlink(missing_ok=True)
    return len(extra)
