# Compatibility and upgrade notes

Tikpilot² is an independently maintained fork. Its release sequence starts at
`1.0.0`; upstream Tikpilot versions such as `1.74.x` are not part of this
version line. The new number does not mean that the software was rewritten.

## Upgrading from Tikpilot

An in-place upgrade from the original Tikpilot installation is **expected to
work**, because Tikpilot² currently retains the database layout and deployment
identifiers. However, this path has not been tested against a representative
upstream installation and is not a guarantee of compatibility. There is no
dedicated migration utility.

The first move to Tikpilot² is manual. Do not rely on the upstream installation's
update notice: it checks the original release channel and cannot advertise
Tikpilot² `1.0.0` as a newer release than upstream `1.74.x`.

Before trying an in-place upgrade:

1. Stop the panel.
2. Make a full, restorable copy of the `data/` directory and `.env`.
3. Verify that `data/fernet.key` is included. Without it, router passwords
   cannot be decrypted.
4. Test the procedure on an isolated copy before using the live installation.

SQLite may keep uncheckpointed data in sidecar files while the application is
running, so do not copy a live database as the only backup. Treat the copied
database, key, and environment file as secrets.

## Database and operational data

The current fork still uses `DATA_DIR` (default `./data`), `tikpilot.db`,
`fernet.key`, and the `data/backups/` directory. These names are retained for
compatibility, but the database schema has not been certified against every
upstream version.

An existing database may contain device inventory, users, audit and job history,
monitoring data, schedules, and other operational records. Reusing it in place
is expected to work but remains unverified. If startup reports a database or
schema problem, stop and restore the backup rather than deleting or replacing
the original data.

## Importing a fleet from CSV

For a clean Tikpilot² installation, the supported practical way to populate the
router inventory is **Devices → Import CSV**. Recognized fields include:

`name`, `host`, `username`, `password`, `api_port`, `ftp_port`, `ssh_port`,
`group`, and `comment`.

The comma or semicolon delimiter is detected automatically, and missing groups
are created. CSV import transfers device records only; it does not migrate
historical jobs, audit events, monitoring history, users, preferences, backup
files, or scheduled rules. Protect the CSV as sensitive data because it may
contain router credentials, and remove temporary copies after import.

## Configuration and deployment

Most `.env` setting names are retained. Review the current `.env.example` rather
than copying an old file blindly. The interface now supports `en` and `it`;
saved Russian language preferences fall back to English. `UPDATE_CHECK` is
disabled by default and, when enabled, checks the Tikpilot² release channel.

The repository and release source have changed to
[`rollopack/tikpilot2`](https://github.com/rollopack/tikpilot2). Some deployment
identifiers remain legacy names:

- Ubuntu install directory: `/opt/tikpilot`
- systemd service and service account: `tikpilot`
- SQLite file: `tikpilot.db`
- Docker Compose service and container: `tikpilot2`; image: `tikpilot2:latest`

Existing Docker deployments may keep their previous `tikpilot` container name
until they are recreated from the current Compose file.

Do not run old and new installations side by side with the same paths, service
names, container name, or data directory. A separate deployment requires
deliberately distinct paths, service/container identifiers, ports, and a
separate `DATA_DIR`; it is not configured automatically by the current
installer.

## Support boundary

CSV inventory import is documented. Direct in-place upgrade from an upstream
Tikpilot database is expected to work but is untested; no universal migration
or data-conversion guarantee is made. Report the exact upstream version and
test on a backup copy before relying on an existing installation.
