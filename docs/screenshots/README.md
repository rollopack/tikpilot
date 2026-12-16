# Screenshots

These files are linked by `README.md` and `README.it.md`; keep the filenames
stable when replacing an image.

| File | Contents |
|---|---|
| `dashboard.png` | Dashboard and needs-attention summary |
| `devices.png` | Device list |
| `scripts.png` | Script library and deployment inventory |
| `logs.png` | Device logs |
| `actions.png` | Bulk-action picker |
| `jobs.png` | Job list |
| `device.png` | Device details, clients, and charts |
| `wireguard.png` | WireGuard hub and links |
| `clients.png` | Connected clients |
| `backups.png` | Scheduled backups and panel archive |
| `groups.png` | Device groups |
| `history.png` | Audit log |
| `permissions.png` | Account permissions |
| `device-ports.png` | Device ports, services, and traffic |
| `wireguard-links.png` | WireGuard client-peer manager |

## Before publishing screenshots

Enable **Settings → Showcase mode**. It replaces site names, addresses, client
names, MAC addresses, WireGuard keys, API usernames, and account names with
fictional values. Review each image manually as well: free-text comments and
device logs may contain data that is not stored in the device inventory.

Showcase mode is enabled only for the current browser and expires after eight
hours. Capture the interface in English unless a screenshot is specifically
intended to demonstrate another supported language.

All images in this directory show Tikpilot², including the client-peer manager
in `wireguard-links.png`. They illustrate the current interface; they are not a
formal benchmark of the live installation, which manages around 300 devices.

## Image format

- Capture at 1440–1600 px wide and 100% browser zoom.
- Prefer PNG over JPEG for interface text.
- Optimize files larger than 500 KB with `pngquant` or `oxipng`.
