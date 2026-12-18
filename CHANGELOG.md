# Tikpilot² Changelog

This changelog covers the independent Tikpilot² release line.

## 1.1.2 — Backup policy and retention

### Added

- Added selectable pre-upgrade RouterOS backup formats: `.backup`, `.rsc`, or
  both. Sensitive exports remain an explicit opt-in.
- Added per-rule retention for scheduled RouterOS backups and panel archives.
  Generated legacy files in successful devices' backup folders are included.
- Linked configuration-search results to their device pages.

### Changed

- Scheduled jobs remain in progress until retention finishes. Failed device
  items are excluded from cleanup; unrecognized files are left untouched.
- Job details show a human-readable per-device retention label.

## 1.1.1 — Safer branch updates

### Changed

- The updater defaults to `main`, reports its source version, and asks for
  confirmation before replacing the installed code.
- Successful updates show the commands to restore shell-script permissions
  and restart the panel.

## 1.1.0 — WireGuard peer M2M API

### Added

- Added a WireGuard Manager-compatible M2M API for checking, creating,
  regenerating, toggling, and deleting WireGuard client peers.
- Added administrator-managed Bearer tokens with per-action and per-interface
  scope, one-time display, revocation, and optional expiry.

### Changed

- M2M credential regeneration now replaces both the peer key pair and PSK while
  preserving its name and tunnel address.
- M2M requests use the router/interface bound to the token; the `server`
  selector is not part of the Tikpilot API contract.

### Fixed

- Prevented showcase-mode masking from rewriting M2M responses containing
  configuration material or one-time bearer tokens.
- Applied the shared text-input styling to the API token label field.

## 1.0.1 — Action button refinements

### Improved

- Refined the button hierarchy and replaced row-action text and crosses with
  accessible icons across the panel.
- Aligned backup actions and added icon-only download and comparison controls.
- Updated the interface screenshots to match the revised layout.

## 1.0.0 — Initial independent release

### Added

- A WireGuard client-peer manager, separate from site-to-site links and derived
  from [rollopack/mikrotik-wireguard](https://github.com/rollopack/mikrotik-wireguard).
  It assigns free tunnel addresses, requires per-peer PSKs, and exports client
  configurations as `.conf`, RouterOS `.rsc`, or QR codes.
- Winbox 4 address-book export (`.cdb`) and Excel export of the client inventory.
- Fleet filters for operator, model, and RouterOS version, plus local model
  aliases that preserve the board name reported by RouterOS.
- SFTP-first router backups with an optional FTP fallback, bulk deletion, and
  Docker support for mounting backup storage separately.
- An explicit opt-in for including `show-sensitive` values in scheduled text
  exports.

### Improved

- The interface uses English as its source language and includes an Italian
  translation.
- Fleet inventory, device details, and operational reports have been revised.
- RouterBOOT upgrades can be checked independently of RouterOS package updates.
- Bulk hardening can disable unsafe RouterOS services while checking that the
  secure management connection remains available.

### Project identity

- Tikpilot² is maintained independently from
  [Tikpilot by maximdr86](https://github.com/maximdr86/tikpilot).
- The integrated client-peer manager is derived from
  [rollopack/mikrotik-wireguard](https://github.com/rollopack/mikrotik-wireguard).
- The combined project is distributed under GNU GPL-3.0; the original MIT
  notice for inherited Tikpilot code is retained in [`LICENSE-MIT`](LICENSE-MIT).

See [compatibility and upgrade notes](COMPATIBILITY.md) before reusing data or
deploying over an existing Tikpilot installation.
