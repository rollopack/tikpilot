"""WireGuard peer-client machine API and administrator token management."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from .. import wireguard as wg, wireguard_clients as clients
from ..auth import client_ip, require
from ..database import log_audit, query, query_one
from ..wireguard_api_tokens import (
    API_ACTIONS,
    authenticate_token,
    bearer_token,
    create_token,
    list_tokens,
    revoke_token,
)
from .deps import render
from .wireguard_peers import _config_payload, _hub, _interface, _read_state

router = APIRouter()
_ACTIONS = (
    "create_peer", "check_peer", "regenerate_peer", "delete_peer", "toggle_peer",
)
_NO_STORE = {"Cache-Control": "no-store"}
_NAME_MAX = 128


def _api_response(body: dict[str, Any], status_code: int = 200) -> JSONResponse:
    return JSONResponse(body, status_code=status_code, headers=_NO_STORE)


def _api_error(message: str, status_code: int = 200) -> JSONResponse:
    return _api_response({"success": False, "error": message}, status_code)


def _name(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _name_error(name: str) -> str | None:
    if not name:
        return "Peer name cannot be empty."
    if len(name) > _NAME_MAX:
        return "Peer name is too long."
    if any(ord(char) < 32 or ord(char) == 127 for char in name):
        return "Peer name contains unsupported control characters."
    return None


def _matches(peers: list[dict[str, Any]], name: str,
             interface: str) -> list[dict[str, Any]]:
    folded = name.casefold()
    return [
        peer for peer in peers
        if peer.get("interface") == interface
        and str(peer.get("name") or "").casefold() == folded
    ]


def _selected_peer(peers: list[dict[str, Any]], name: str,
                   interface: str) -> tuple[dict[str, Any] | None, str | None]:
    matches = _matches(peers, name, interface)
    if len(matches) > 1:
        return None, "More than one peer has that name."
    if not matches:
        return None, None
    return matches[0], None


def _target_device(device_id: int) -> dict[str, Any] | None:
    row = query_one(
        "SELECT * FROM devices WHERE id=? AND enabled=1",
        (device_id,),
    )
    return dict(row) if row else None


def _known_tunnel_addresses(interface: str,
                            state: dict[str, list[dict[str, Any]]],
                            peers: list[dict[str, Any]]) -> list[str]:
    taken = [str(peer.get("allowed-address") or "") for peer in peers]
    taken.extend(clients.interface_host_addresses(state["addresses"], interface))
    for row in query("SELECT host FROM devices"):
        address = clients.normalize_ip(row["host"])
        if address:
            prefix = 128 if ":" in address else 32
            taken.append(f"{address}/{prefix}")
    return taken


def _peer_by_id(peers: list[dict[str, Any]], public_key: str,
                name: str, interface: str) -> dict[str, Any] | None:
    return next(
        (
            peer for peer in peers
            if peer.get("interface") == interface
            and peer.get("public-key") == public_key
            and str(peer.get("name") or "").casefold() == name.casefold()
        ),
        None,
    )


def _sanitize_error(error: Exception, secrets_to_hide: tuple[str, ...] = ()) -> str:
    message = str(error) or "RouterOS operation failed."
    for secret in secrets_to_hide:
        if secret:
            message = message.replace(secret, "[redacted]")
    return message[:500]


def _peer_result(peer_id: str, name: str, ip: str, public_key: str,
                 private_key: str, exports: dict[str, str]) -> dict[str, str]:
    return {
        ".id": peer_id,
        "name": name,
        "ip": ip,
        "public_key": public_key,
        "private_key": private_key,
        "config": exports["config"],
        "script": exports["script"],
    }


async def _read_json_body(request: Request) -> dict[str, Any] | JSONResponse:
    try:
        payload = await request.json()
    except (ValueError, UnicodeDecodeError):
        return _api_error("Invalid JSON body")
    if not isinstance(payload, dict):
        return _api_error("Invalid JSON body")
    return payload


@router.api_route("/src/public-api.php", methods=["GET", "POST"])
async def wireguard_public_api(request: Request):
    """Compatibility endpoint for WireGuard Manager's documented public API."""
    if request.url.scheme != "https":
        return _api_error("HTTPS is required.", 426)
    raw_token = bearer_token(request.headers.get("authorization"))
    token = authenticate_token(raw_token or "")
    if token is None:
        return _api_error("Unauthorized", 401)

    action = str(request.query_params.get("action") or "")
    if action not in _ACTIONS:
        supported = ", ".join(_ACTIONS)
        return _api_error(
            f"Unknown or missing action. Supported: {supported}",
        )
    expected_method = "GET" if action == "check_peer" else "POST"
    if request.method != expected_method:
        return _api_error(
            f"{action} requires {expected_method}.",
            405,
        )
    if action not in token["scopes"]:
        return _api_error("Insufficient permissions", 403)

    if "server" in request.query_params:
        return _unsupported_server_parameter()
    device = _target_device(int(token["device_id"]))
    if device is None:
        return _api_error("The configured router is unavailable.", 400)
    interface_name = str(token["interface"])

    if action == "check_peer":
        name = _name(request.query_params.get("name"))
        validation_error = _name_error(name)
        if validation_error:
            return _api_error(validation_error)
        try:
            from ..sessions import pool

            with pool.borrow(device) as mt:
                state = _read_state(mt)
                if _interface(state, interface_name) is None:
                    return _api_error("The WireGuard interface is not active.")
                peer, ambiguous = _selected_peer(state["peers"], name, interface_name)
        except Exception as exc:  # RouterOS exceptions are returned in the Manager envelope.
            return _api_error(_sanitize_error(exc))
        if ambiguous:
            return _api_error(ambiguous)
        return _api_response({
            "success": True,
            "exists": peer is not None,
            "peer": (
                {"name": str(peer.get("name") or ""), "ip": clients.peer_ip(peer)}
                if peer is not None else None
            ),
        })

    payload = await _read_json_body(request)
    if isinstance(payload, JSONResponse):
        return payload
    if "server" in payload:
        return _unsupported_server_parameter()
    name = _name(payload.get("name"))
    validation_error = _name_error(name)
    if validation_error:
        return _api_error(validation_error)

    if action == "toggle_peer":
        disabled = _parse_bool(payload.get("disabled"))
        if disabled is None:
            return _api_error("Invalid disabled value.", 400)

    try:
        if action == "create_peer":
            result = _create_peer(device, interface_name, name)
            log_audit(
                f"WireGuard API · {token['label']}", "WireGuard client peer created",
                name, f"{device['name']} · {interface_name} · {result['ip']}",
                ip=client_ip(request),
            )
            return _api_response({"success": True, "peer": result})
        if action == "regenerate_peer":
            result = _regenerate_peer(device, interface_name, name)
            if isinstance(result, JSONResponse):
                return result
            log_audit(
                f"WireGuard API · {token['label']}",
                "WireGuard client peer key and PSK regenerated", name,
                f"{device['name']} · {interface_name} · {result['ip']}",
                ip=client_ip(request),
            )
            return _api_response({"success": True, "peer": result})
        if action == "delete_peer":
            result = _delete_peer(device, interface_name, name)
            if isinstance(result, JSONResponse):
                return result
            log_audit(
                f"WireGuard API · {token['label']}", "WireGuard client peer deleted",
                name, f"{device['name']} · {interface_name} · {result['ip']}",
                ip=client_ip(request),
            )
            return _api_response({"success": True, "deleted": result})

        result = _toggle_peer(device, interface_name, name, disabled)
        if isinstance(result, JSONResponse):
            return result
        state_name = "Disabled" if disabled else "Enabled"
        log_audit(
            f"WireGuard API · {token['label']}",
            f"{state_name} peer client WireGuard", name,
            f"{device['name']} · {interface_name}", ip=client_ip(request),
        )
        return _api_response({"success": True, "peer": result})
    except Exception as exc:  # RouterOS failures retain the Manager error envelope.
        return _api_error(_sanitize_error(exc))


def _create_peer(device: dict[str, Any], interface_name: str,
                 name: str) -> dict[str, str]:
    from ..sessions import pool

    with pool.borrow(device) as mt:
        state = _read_state(mt)
        interface = _interface(state, interface_name)
        if interface is None:
            raise RuntimeError("The WireGuard interface is not active.")
        hub, allowed_ips, _ = _hub(device, state, interface)
        peers = [
            peer for peer in state["peers"]
            if peer.get("interface") == interface_name
        ]
        if _matches(peers, name, interface_name):
            raise RuntimeError(f'A peer with name "{name}" already exists.')
        if not hub.tunnel_address:
            raise RuntimeError("The interface has no valid tunnel address.")
        taken = _known_tunnel_addresses(interface_name, state, peers)
        assigned_ip = wg.next_free_tunnel_ip(hub.tunnel_address, taken)
        if not assigned_ip:
            raise RuntimeError("There are no free IP addresses in the WireGuard subnet.")
        private_key, public_key = wg.generate_keypair()
        psk = wg.generate_psk()
        try:
            exports = _config_payload(
                name, assigned_ip, private_key, hub, allowed_ips,
                interface_name, psk,
            )
        except (ValueError, TypeError) as exc:
            raise RuntimeError(str(exc)) from exc
        attrs = {
            "interface": interface_name,
            "name": name,
            "public-key": public_key,
            "preshared-key": psk,
            "allowed-address": f"{assigned_ip}/{'128' if ':' in assigned_ip else '32'}",
        }
        try:
            mt.cmd("/interface/wireguard/peers/add", **attrs)
            current_peers = list(mt.cmd("/interface/wireguard/peers/print"))
        except Exception as exc:
            raise RuntimeError(_sanitize_error(
                exc, (private_key, public_key, psk),
            )) from exc
        created = _peer_by_id(current_peers, public_key, name, interface_name)
        if created is None:
            raise RuntimeError("RouterOS did not return the created peer.")
        return _peer_result(
            str(created.get(".id") or ""), name, assigned_ip, public_key,
            private_key, exports,
        )


def _regenerate_peer(device: dict[str, Any], interface_name: str,
                     name: str) -> dict[str, str] | JSONResponse:
    from ..sessions import pool

    with pool.borrow(device) as mt:
        state = _read_state(mt)
        interface = _interface(state, interface_name)
        if interface is None:
            return _api_error("The WireGuard interface is not active.")
        peer, ambiguous = _selected_peer(state["peers"], name, interface_name)
        if ambiguous:
            return _api_error(ambiguous)
        if peer is None:
            return _api_error(f"A peer with name '{name}' was not found.")
        peer_id = str(peer.get(".id") or "")
        assigned_ip = clients.peer_ip(peer)
        if not assigned_ip:
            return _api_error("The peer has no host IP address assigned.")
        hub, allowed_ips, _ = _hub(device, state, interface)
        private_key, public_key = wg.generate_keypair()
        psk = wg.generate_psk()
        try:
            exports = _config_payload(
                str(peer.get("name") or name), assigned_ip, private_key, hub,
                allowed_ips, interface_name, psk,
            )
        except (ValueError, TypeError) as exc:
            return _api_error(str(exc))
        try:
            mt.cmd("/interface/wireguard/peers/set", **{
                ".id": peer_id, "public-key": public_key, "preshared-key": psk,
            })
        except Exception as exc:
            return _api_error(_sanitize_error(
                exc, (private_key, public_key, psk),
            ))
        return _peer_result(
            peer_id, str(peer.get("name") or name), assigned_ip, public_key,
            private_key, exports,
        )


def _delete_peer(device: dict[str, Any], interface_name: str,
                 name: str) -> dict[str, str] | JSONResponse:
    from ..sessions import pool

    with pool.borrow(device) as mt:
        state = _read_state(mt)
        if _interface(state, interface_name) is None:
            return _api_error("The WireGuard interface is not active.")
        peer, ambiguous = _selected_peer(state["peers"], name, interface_name)
        if ambiguous:
            return _api_error(ambiguous)
        if peer is None:
            return _api_error(f"A peer with name '{name}' was not found.")
        result = {
            "name": str(peer.get("name") or name),
            "ip": clients.peer_ip(peer),
        }
        mt.cmd("/interface/wireguard/peers/remove", **{
            ".id": str(peer.get(".id") or ""),
        })
        return result


def _toggle_peer(device: dict[str, Any], interface_name: str, name: str,
                 disabled: bool) -> dict[str, Any] | JSONResponse:
    from ..sessions import pool

    with pool.borrow(device) as mt:
        state = _read_state(mt)
        if _interface(state, interface_name) is None:
            return _api_error("The WireGuard interface is not active.")
        peer, ambiguous = _selected_peer(state["peers"], name, interface_name)
        if ambiguous:
            return _api_error(ambiguous)
        if peer is None:
            return _api_error(f"A peer with name '{name}' was not found.")
        mt.cmd("/interface/wireguard/peers/set", **{
            ".id": str(peer.get(".id") or ""),
            "disabled": "yes" if disabled else "no",
        })
        return {
            "name": str(peer.get("name") or name),
            "ip": clients.peer_ip(peer),
            "disabled": disabled,
        }


def _parse_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, float) and value in (0.0, 1.0):
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"true", "1", "on"}:
            return True
        if normalized in {"false", "0", "off"}:
            return False
    return None


def _unsupported_server_parameter() -> JSONResponse:
    return _api_error(
        "The server parameter is not supported; this token targets one router interface.",
        400,
    )


def _token_targets() -> list[dict[str, Any]]:
    return [
        dict(row) for row in query(
            "SELECT DISTINCT d.id,d.name,p.name AS interface FROM devices d "
            "JOIN device_ports p ON p.device_id=d.id "
            "WHERE d.enabled=1 AND lower(p.kind) IN ('wireguard','wg') "
            "AND p.running=1 AND p.disabled=0 "
            "ORDER BY d.name COLLATE NOCASE,p.name COLLATE NOCASE"
        )
    ]


def _selected_target(value: str, targets: list[dict[str, Any]]) -> dict[str, Any] | None:
    device_text, separator, interface = str(value or "").partition(":")
    if not separator:
        return None
    try:
        device_id = int(device_text)
    except ValueError:
        return None
    return next(
        (
            target for target in targets
            if int(target["id"]) == device_id
            and str(target["interface"]) == interface
        ),
        None,
    )


def _token_page(request: Request, user: dict[str, Any], *,
                message: str | None = None, error: str | None = None,
                fresh_token: str = ""):
    response = render(
        "settings/wireguard_api_tokens.html", request, user, active="settings",
        tab="wireguard-api-tokens", tab_title="WireGuard API",
        tab_sub="Machine access to client peers on selected router interfaces",
        tabs=[
            {"key": "access", "name": "Access"},
            {"key": "wireguard-api-tokens", "name": "WireGuard API"},
        ],
        message=message, error=error, fresh_token=fresh_token,
        tokens=list_tokens(), targets=_token_targets(),
        actions=sorted(API_ACTIONS),
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return response


@router.get("/settings/wireguard-api-tokens")
def wireguard_api_tokens_page(
    request: Request,
    user=Depends(require("users.manage")),
):
    # GET only lists token metadata; the raw bearer value is never shown here.
    return _token_page(request, user)


@router.post("/settings/wireguard-api-tokens")
def create_wireguard_api_token(
    request: Request,
    label: str = Form(""),
    target: str = Form(""),
    expires_days: str = Form("90"),
    scopes: list[str] = Form(default=[]),
    user=Depends(require("users.manage")),
):
    if request.url.scheme != "https":
        return PlainTextResponse("HTTPS is required.", status_code=426)
    targets = _token_targets()
    selected_target = _selected_target(target, targets)
    if selected_target is None:
        return _token_page(request, user, error="Select an active WireGuard interface.")
    lifetime_text = expires_days.strip().lower()
    if lifetime_text in {"never", "none"}:
        lifetime = None
    else:
        try:
            lifetime = int(lifetime_text)
        except ValueError:
            return _token_page(
                request, user, error="Choose 30, 90, 365 days or no expiration.",
            )
    try:
        raw_token = create_token(
            label=label, device_id=selected_target["id"],
            interface=selected_target["interface"],
            scopes=scopes, expires_days=lifetime,
            created_by=user["username"],
        )
    except ValueError as exc:
        return _token_page(request, user, error=str(exc))
    log_audit(
        user["username"], "WireGuard API token created", label.strip(),
        (
            f"{selected_target['name']} · {selected_target['interface']} · "
            f"{lifetime} days"
            if lifetime is not None else
            f"{selected_target['name']} · {selected_target['interface']} · no expiry"
        ),
        ip=client_ip(request),
    )
    response = _token_page(
        request, user, message="Copy this token now; it will not be shown again.",
        fresh_token=raw_token,
    )
    return response


@router.post("/settings/wireguard-api-tokens/{token_id}/revoke")
def revoke_wireguard_api_token(
    request: Request,
    token_id: int,
    user=Depends(require("users.manage")),
):
    if request.url.scheme != "https":
        return PlainTextResponse("HTTPS is required.", status_code=426)
    token = revoke_token(token_id)
    if token is None:
        return _token_page(request, user, error="API token not found.")
    log_audit(
        user["username"], "WireGuard API token revoked", token["label"],
        ip=client_ip(request),
    )
    return _token_page(request, user, message="API token revoked.")
