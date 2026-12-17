"""Restricted bearer tokens for the WireGuard peer-client API."""

from __future__ import annotations

import hashlib
import secrets
from typing import Any, Iterable

from .database import execute, query, query_one, utcnow

TOKEN_PREFIX = "tkwg_"
API_ACTIONS = frozenset({
    "check_peer", "create_peer", "regenerate_peer", "delete_peer", "toggle_peer",
})
EXPIRY_DAYS = frozenset({30, 90, 365})


def ensure_schema() -> None:
    """Create the additive token table and index on existing panel databases."""
    execute(
        "CREATE TABLE IF NOT EXISTS wg_api_tokens ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "label TEXT NOT NULL,"
        "token_hash TEXT NOT NULL UNIQUE,"
        "token_prefix TEXT NOT NULL,"
        "device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,"
        "interface TEXT NOT NULL,"
        "scopes TEXT NOT NULL,"
        "created_by TEXT NOT NULL,"
        "created_at TEXT NOT NULL,"
        "expires_at TEXT,"
        "revoked_at TEXT,"
        "last_used_at TEXT)"
    )
    execute(
        "CREATE INDEX IF NOT EXISTS idx_wg_api_tokens_target "
        "ON wg_api_tokens(device_id, interface)"
    )
def create_token(
    *,
    label: str,
    device_id: int,
    interface: str,
    scopes: Iterable[str],
    expires_days: int | None = 90,
    created_by: str,
) -> str:
    """Issue a high-entropy token and persist only its SHA-256 digest."""
    clean_label = " ".join(str(label or "").split())
    clean_interface = str(interface or "").strip()
    if not clean_label or len(clean_label) > 100:
        raise ValueError("Enter a label of at most 100 characters.")
    if not clean_interface or len(clean_interface) > 128:
        raise ValueError("Select an active WireGuard interface.")
    try:
        target_id = int(device_id)
        lifetime = int(expires_days) if expires_days is not None else None
    except (TypeError, ValueError) as exc:
        raise ValueError("The token target or expiration is invalid.") from exc
    if lifetime is not None and lifetime not in EXPIRY_DAYS:
        raise ValueError("Choose 30, 90, 365 days or no expiration.")
    selected_scopes = {str(scope) for scope in scopes}
    if not selected_scopes or not selected_scopes.issubset(API_ACTIONS):
        raise ValueError("Select at least one supported API action.")

    target = query_one(
        "SELECT 1 FROM devices d JOIN device_ports p ON p.device_id=d.id "
        "WHERE d.id=? AND d.enabled=1 AND lower(p.kind) IN ('wireguard','wg') "
        "AND p.name=? AND p.running=1 AND p.disabled=0",
        (target_id, clean_interface),
    )
    if target is None:
        raise ValueError("The selected router interface is not active.")

    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    now = utcnow()
    expires_at = datetime_plus_days(now, lifetime) if lifetime is not None else None
    execute(
        "INSERT INTO wg_api_tokens "
        "(label,token_hash,token_prefix,device_id,interface,scopes,"
        "created_by,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?)",
        (
            clean_label, digest, token[:len(TOKEN_PREFIX) + 8], target_id,
            clean_interface, ",".join(sorted(selected_scopes)),
            str(created_by)[:120], now, expires_at,
        ),
    )
    return token


def datetime_plus_days(value: str, days: int) -> str:
    from datetime import datetime, timedelta

    moment = datetime.strptime(value, "%Y-%m-%d %H:%M:%S")
    return (moment + timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")


def list_tokens() -> list[dict[str, Any]]:
    """List token metadata without returning hashes or bearer values."""
    now = utcnow()
    rows = query(
        "SELECT t.id,t.label,t.token_prefix,t.device_id,t.interface,"
        "t.scopes,t.created_by,t.created_at,t.expires_at,t.revoked_at,t.last_used_at,"
        "d.name AS device_name,d.enabled AS device_enabled "
        "FROM wg_api_tokens t LEFT JOIN devices d ON d.id=t.device_id "
        "ORDER BY t.id DESC"
    )
    result = []
    for row in rows:
        item = dict(row)
        device_enabled = item.pop("device_enabled")
        if item["revoked_at"]:
            item["state"] = "revoked"
        elif item["expires_at"] and item["expires_at"] <= now:
            item["state"] = "expired"
        elif not item["device_name"] or not device_enabled:
            item["state"] = "target unavailable"
        else:
            item["state"] = "active"
        item["scopes"] = item["scopes"].split(",") if item["scopes"] else []
        result.append(item)
    return result


def revoke_token(token_id: int) -> dict[str, Any] | None:
    """Revoke a token without exposing its digest."""
    row = query_one(
        "SELECT id,label,token_prefix FROM wg_api_tokens WHERE id=?",
        (int(token_id),),
    )
    if row is None:
        return None
    execute(
        "UPDATE wg_api_tokens SET revoked_at=COALESCE(revoked_at,?) WHERE id=?",
        (utcnow(), int(token_id)),
    )
    return dict(row)


def authenticate_token(token: str) -> dict[str, Any] | None:
    """Validate a bearer token, expiry and revocation, then record last use."""
    if (
        not token or len(token) > 128 or not token.isascii()
        or not token.startswith(TOKEN_PREFIX)
    ):
        return None
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    row = query_one(
        "SELECT t.* FROM wg_api_tokens t WHERE t.token_hash=?",
        (digest,),
    )
    if row is None or row["revoked_at"]:
        return None
    now = utcnow()
    if row["expires_at"] and row["expires_at"] <= now:
        return None
    execute("UPDATE wg_api_tokens SET last_used_at=? WHERE id=?", (now, row["id"]))
    result = dict(row)
    result["scopes"] = set(result["scopes"].split(","))
    return result


def bearer_token(authorization: str | None) -> str | None:
    """Extract one bearer credential, rejecting empty or compound values."""
    if not authorization:
        return None
    scheme, separator, value = authorization.partition(" ")
    value = value.strip()
    if scheme.lower() != "bearer" or not separator or not value or " " in value:
        return None
    return value
