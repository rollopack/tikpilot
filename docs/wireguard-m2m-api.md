# WireGuard peer-client M2M API

Tikpilot² exposes a compatibility endpoint for the peer-client actions in
MikroTik WireGuard Peer Manager:

```text
https://<tikpilot-host>/src/public-api.php?action=<action>
```

It operates on client peers managed by **WireGuard → Peer clients**. It does not
manage the site-to-site links under **WireGuard**.

## Create a token

An administrator with `users.manage` opens **Settings → WireGuard API**, chooses
an active router interface, selects the permitted actions and an expiry (30,
90, 365 days, or no expiry), then creates the token. Tikpilot displays the
bearer token once and stores only its SHA-256 hash. Keep the token private and
send it only over HTTPS.
The M2M endpoint and token-management actions reject plain HTTP with `426`;
configure Tikpilot's trusted reverse proxy so the app can recognize HTTPS.
Set `TRUSTED_PROXIES` to the proxy's IP/CIDR and have the proxy overwrite
`X-Forwarded-Proto`; Tikpilot does not trust that header from other sources.

Each token is bound to one router and interface. Create a separate token for
each target. Requests cannot select a different target with a `server` parameter;
including one returns `400`. The selected action scopes apply to that token's
router interface.

The five action scopes are `create_peer`, `check_peer`, `regenerate_peer`,
`delete_peer`, and `toggle_peer`. A token can be revoked from the same settings
page.

## Actions

All requests use `Authorization: Bearer <token>`. Mutations use JSON and
`Content-Type: application/json`.

### Create

```http
POST /src/public-api.php?action=create_peer
```

```json
{"name":"peer-name"}
```

The name must be unique, case-insensitively, on the token's interface. Tikpilot
chooses a free tunnel address, generates the key pair and mandatory PSK, adds
the peer to RouterOS, and returns the client exports.

### Check

```http
GET /src/public-api.php?action=check_peer&name=peer-name
```

Returns `exists` and, when found, the peer name and assigned IP.

```json
{"success":true,"exists":true,"peer":{"name":"peer-name","ip":"10.30.0.2"}}
```

When the name is free, `exists` is `false` and `peer` is `null`.

### Regenerate credentials

```http
POST /src/public-api.php?action=regenerate_peer
```

```json
{"name":"peer-name"}
```

The peer keeps its name and IP. Tikpilot replaces its key pair **and PSK** and
returns a replacement `.conf` and `.rsc`. The previous client configuration
stops working as soon as RouterOS accepts the change; install the returned
configuration on the client.

### Delete

```http
POST /src/public-api.php?action=delete_peer
```

```json
{"name":"peer-name"}
```

Success returns
`{"success":true,"deleted":{"name":"peer-name","ip":"10.30.0.2"}}`.

### Enable or disable

```http
POST /src/public-api.php?action=toggle_peer
```

```json
{"name":"peer-name","disabled":true}
```

`disabled` accepts JSON booleans and the string or integer forms `true`, `false`,
`1`, `0`, `on`, and `off`.

Success returns
`{"success":true,"peer":{"name":"peer-name","ip":"10.30.0.2","disabled":true}}`.

## Example

```bash
curl -sS -X POST \
  'https://<tikpilot-host>/src/public-api.php?action=create_peer' \
  -H "Authorization: Bearer ${TIKPILOT_WG_TOKEN}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"customer-phone"}'
```

## Responses and errors

Successful responses keep the Manager envelope:

```json
{
  "success": true,
  "peer": {
    ".id": "*1c",
    "name": "peer-name",
    "ip": "10.30.0.2",
    "public_key": "...",
    "private_key": "...",
    "config": "[Interface]\nPrivateKey = ...",
    "script": "/interface/wireguard/peers\n..."
  }
}
```

The PSK is included in the protected configuration exports, not as a separate
response property. Responses containing exports use `Cache-Control: no-store`.
Handle credentials and exports as secrets; do not put bearer tokens in URLs,
logs, or source control.

| HTTP | Response | Meaning |
|---|---|---|
| `401` | `{"success":false,"error":"Unauthorized"}` | Missing, invalid, expired, or revoked token |
| `403` | `{"success":false,"error":"Insufficient permissions"}` | Token does not allow this action |
| `400` | `{"success":false,"error":"The server parameter is not supported; this token targets one router interface."}` | Target selection is bound to the bearer token |
| `400` | `{"success":false,"error":"Invalid disabled value."}` | Invalid `toggle_peer` value |
| `426` | `{"success":false,"error":"HTTPS is required."}` | The request used plain HTTP |
| `200` | `{"success":false,"error":"..."}` | Invalid name/body, duplicate or missing peer, unavailable RouterOS operation |

Check the `success` field, including for application errors returned with HTTP
`200`, to remain compatible with WireGuard Manager clients.
