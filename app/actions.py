"""Registry of bulk actions.

ADDING A NEW ACTION
-------------------
Define an action here. The interface, parameter form, and execution flow are
registered automatically:

    @register(
        name="disable_wifi",
        label="Disable Wi-Fi",
        description="Disables all wireless interfaces",
        icon="wifi-off",
        dangerous=True,
        params=[ActionParam("confirm_text", "Comment", "text")],
    )
    def act_disable_wifi(mt, device, params):
        for iface in mt.cmd("/interface/wireless/print"):
            mt.cmd("/interface/wireless/set", **{".id": iface[".id"], "disabled": "yes"})
        return "Wi-Fi disabled"

The handler receives an open `mt` connection (a MikroTik instance), the device
row from the database, and a parameter dictionary. Return a result string or
raise DeviceError; the worker stores it in the job history.
"""

from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .config import settings
from .database import execute, utcnow
from .mikrotik import (DeviceError, MikroTik, _unsupported_routerboard_command,
                       flatten_rows, is_newer, safe_filename)

log = logging.getLogger("tikpilot.actions")


# --------------------------------------------------------------------- models
@dataclass
class ActionParam:
    """Describe one action parameter field."""

    name: str
    label: str
    type: str = "text"  # text | textarea | checkbox | select | password
    required: bool = False
    default: str = ""
    placeholder: str = ""
    help: str = ""
    options: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class Action:
    """A bulk action available in the interface."""

    name: str
    label: str
    description: str
    handler: Callable[[MikroTik, dict[str, Any], dict[str, Any]], str]
    icon: str = "play"
    dangerous: bool = False
    params: list[ActionParam] = field(default_factory=list)
    # The action disconnects the device, for example by rebooting it. Drop the
    # persistent session afterwards because it is no longer usable.
    disrupts_connection: bool = False
    # Whether the action needs a device connection. Currently always true, but
    # retained for possible local actions.
    needs_connection: bool = True
    # Run devices sequentially when parallel execution would distort the
    # result. For example, twelve simultaneous bandwidth tests to one target
    # measure one shared link, not twelve independent links.
    serial: bool = False
    # The action has been tested with a stub but not on a live fleet. Show this
    # to the operator because a stub catches protocol errors, not differences
    # between RouterOS versions or device models. Clear it after a successful
    # check on real hardware.
    untested: bool = False


REGISTRY: dict[str, Action] = {}


def register(**kwargs: Any) -> Callable:
    """Register an action in the registry."""

    def wrapper(func: Callable) -> Callable:
        action = Action(handler=func, **kwargs)
        REGISTRY[action.name] = action
        return func

    return wrapper


def get_action(name: str) -> Action:
    """Return an action by name, or raise ValueError if it is unknown."""
    if name not in REGISTRY:
        raise ValueError(f"Unknown action: {name}")
    return REGISTRY[name]


def list_actions() -> list[Action]:
    """Return actions in declaration order for menu rendering."""
    return list(REGISTRY.values())


def describe_params(action: Action, params: dict[str, Any]) -> str:
    """
    Format run parameters as readable text for the audit log.

    Storing raw JSON produced entries such as `{"channel": "long-term"}` or
    `{}` for actions without parameters. Empty braces add noise, and people
    read a field's own label more quickly than its JSON key.

    Parameter labels come from the source language. The complete description is
    stored as one string and cannot be translated in pieces. This is an
    intentional trade-off; the rest of the audit log is stored as-is too.
    """
    labels = {p.name: p for p in action.params}
    parts: list[str] = []

    for name, value in params.items():
        # Never write passwords to the audit log.
        if "password" in name:
            continue
        text = str(value).strip()
        if not text:
            continue

        param = labels.get(name)
        if param is None:
            parts.append(f"{name}: {text}")
            continue

        if param.type == "device":
            # Store the device name rather than its ID; "Measure to: 51" is
            # not useful, even to the person who started the job.
            text = _device_name(text) or text
        elif param.type == "checkbox":
            text = "yes" if text in ("1", "true", "yes", "on") else "no"
        elif param.options:
            # Use the visible label for select fields instead of internal
            # values such as "bsd-syslog", but only when the label is short.
            # Update-channel labels contain long explanations that would make
            # the audit log harder to read.
            label = dict(param.options).get(text, text)
            text = label if len(label) <= 24 else text

        # Script source and network lists can be very long; audit entries
        # should remain a single readable line.
        if len(text) > 120:
            text = text[:117] + "..."

        parts.append(f"{param.label}: {text}")

    return " · ".join(parts)


# ================================================================ ACTIONS ===


@register(
    name="check",
    label="Check status",
    description="Connect and refresh the RouterOS version, uptime and model",
    icon="activity",
)
def act_check(mt: MikroTik, device: dict[str, Any], params: dict[str, Any]) -> str:
    """Check a device. The worker refreshes the cache in the devices table."""
    # The worker already queried /system/resource while connecting; reuse it.
    info = device.get("_info") or mt.system_info()
    return (
        f"RouterOS {info.get('ros_version', '?')}, "
        f"{info.get('board_name', '?')}, "
        f"uptime {info.get('uptime', '?')}, "
        f"CPU {info.get('cpu_load', '?')}%"
    )


SERVICE_HARDENING_TARGETS = ("ftp", "telnet", "www", "api")


def _service_rows(rows: list[dict[str, Any]], name: str) -> list[dict[str, Any]]:
    """Return configured services, excluding dynamic entries and live connections."""
    return [
        row for row in rows
        if str(row.get("name", "")) == name
        and str(row.get("dynamic", "")).strip().lower() not in ("true", "yes", "1")
        and not str(row.get("remote", "") or "").strip()
    ]


def _service_enabled(row: dict[str, Any]) -> bool:
    """A missing disabled flag means the service is enabled."""
    truthy = ("true", "yes", "1")
    return (
        str(row.get("disabled", "")).strip().lower() not in truthy
        and str(row.get("invalid", "")).strip().lower() not in truthy
    )


def _require_api_ssl(rows: list[dict[str, Any]], port: int) -> None:
    services = _service_rows(rows, "api-ssl")
    if len(services) != 1 or not _service_enabled(services[0]):
        raise DeviceError("The api-ssl service is missing or disabled")
    try:
        service_port = int(services[0].get("port") or 0)
    except (TypeError, ValueError):
        service_port = 0
    if service_port != port:
        raise DeviceError("The API-SSL port in the device details does not match the router")


def _verify_sftp_for_backups(device: dict[str, Any]) -> None:
    """Ensure that disabling FTP will not prevent Tikpilot² from taking backups."""
    from .terminal import connect

    client = None
    sftp = None
    try:
        client = connect(device)
        sftp = client.open_sftp()
        sftp.listdir(".")
    except Exception as exc:  # noqa: BLE001 - the SSH library has several error types
        log.warning("SFTP preflight for %s failed: %s", device.get("host"), exc)
        raise DeviceError(
            "Could not verify SFTP. Check SSH access and try again"
        ) from exc
    finally:
        if sftp is not None:
            try:
                sftp.close()
            except Exception:  # noqa: BLE001 - cleanup must not replace the result
                pass
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass


def _verify_hardened_services(mt: MikroTik, port: int,
                               require_api_disabled: bool = True) -> None:
    rows = mt.cmd("/ip/service/print")
    _require_api_ssl(rows, port)
    targets = SERVICE_HARDENING_TARGETS
    if not require_api_disabled:
        targets = tuple(name for name in targets if name != "api")
    enabled_targets = [
        name for name in targets
        if any(_service_enabled(row) for row in _service_rows(rows, name))
    ]
    if enabled_targets:
        raise DeviceError("RouterOS did not confirm that all selected services were disabled")


@register(
    name="secure_services",
    label="Disable insecure services",
    description=(
        "Disable FTP, Telnet, WWW, and the plain API after checking API-SSL and SFTP. The router certificate is not verified"
    ),
    icon="shield-check",
    dangerous=True,
    serial=True,
)
def act_secure_services(mt: MikroTik, device: dict[str, Any],
                        params: dict[str, Any]) -> str:
    """Safely disable RouterOS services after verifying API-SSL."""
    if not mt.use_ssl or not device.get("use_ssl"):
        raise DeviceError(
            "First enable API-SSL in the device details and verify the connection"
        )
    if settings.backup_transport == "ftp":
        raise DeviceError(
            "Tikpilot² is configured to use FTP only for backups. Set BACKUP_TRANSPORT to auto or sftp first"
        )

    from .crypto import decrypt

    port = int(device.get("api_port") or 8728)
    password = decrypt(device.get("password_enc", ""))
    if not password:
        raise DeviceError("The device details do not contain a password to verify API-SSL")

    api_row = None
    with MikroTik(device, password, timeout=settings.api_timeout) as secure:
        # Reauthenticate because the pooled connection may have been opened long ago.
        secure.cmd("/system/identity/print")
        rows = secure.cmd("/ip/service/print")
        _require_api_ssl(rows, port)
        _verify_sftp_for_backups(device)

        api_row = next(iter(_service_rows(rows, "api")), None)
        for name in ("ftp", "telnet", "www"):
            for row in _service_rows(rows, name):
                if _service_enabled(row):
                    secure.cmd(
                        "/ip/service/set", **{".id": row[".id"], "disabled": "yes"},
                    )

    api_changed = False
    try:
        # A new connection verifies that API-SSL still accepts logins after
        # the other services have been disabled.
        with MikroTik(device, password, timeout=settings.api_timeout) as before_api:
            before_api.cmd("/system/identity/print")
            _verify_hardened_services(before_api, port, require_api_disabled=False)
            if api_row and _service_enabled(api_row):
                api_changed = True
                before_api.cmd(
                    "/ip/service/set", **{".id": api_row[".id"], "disabled": "yes"},
                )

        # Close the previous TLS connection before verification so low-end
        # devices do not have to keep multiple API sessions open.
        with MikroTik(device, password, timeout=settings.api_timeout) as verify:
            verify.cmd("/system/identity/print")
            _verify_hardened_services(verify, port)
    except DeviceError as exc:
        restored = False
        if api_changed and api_row:
            try:
                mt.cmd("/ip/service/set", **{".id": api_row[".id"], "disabled": "no"})
                restored = any(
                    _service_enabled(row)
                    for row in _service_rows(mt.cmd("/ip/service/print"), "api")
                )
            except DeviceError:
                pass
        if api_changed:
            message = (
                "The post-change check failed. The plain API was re-enabled"
                if restored
                else "The post-change check failed. The state of the plain API could not be verified"
            )
        else:
            message = (
                "After disabling FTP, Telnet, and WWW, the service state could not be confirmed. The plain API was not changed"
            )
        raise DeviceError(message) from exc

    return "The API-SSL connection was verified. FTP, Telnet, WWW, and the unencrypted API were disabled"


@register(
    name="reboot",
    label="Reboot",
    description="Send the /system/reboot command",
    icon="power",
    dangerous=True,
    disrupts_connection=True,
)
def act_reboot(mt: MikroTik, device: dict[str, Any], params: dict[str, Any]) -> str:
    """Reboot the device; a disconnect after the command is expected."""
    mt.cmd_fire_and_forget("/system/reboot")
    return "Reboot command sent"


@register(
    name="run_script",
    label="Run a script by name",
    description="Run a script already stored on the device",
    icon="file-code",
    dangerous=True,
    params=[
        ActionParam(
            "script_name",
            "Script name on the device",
            "text",
            required=True,
            placeholder="for example: backup-nightly",
        ),
        ActionParam(
            "wait_seconds",
            "Wait for completion, seconds",
            "text",
            default="120",
            help="RouterOS does not reply until the script has finished. Be generous for backups and configuration exports.",
        ),
    ],
)
def act_run_script(mt: MikroTik, device: dict[str, Any], params: dict[str, Any]) -> str:
    return mt.run_script_by_name(
        params["script_name"].strip(),
        wait_seconds=_as_int(params.get("wait_seconds"), 120),
    )


@register(
    name="run_source",
    label="Run script source",
    description="Paste RouterOS script source and run it on the devices",
    icon="terminal",
    dangerous=True,
    params=[
        ActionParam(
            "source",
            "Script source",
            "textarea",
            required=True,
            placeholder=':log info "hello from Tikpilot²"',
            help="The source is uploaded as a temporary script, executed, and removed.",
        ),
        ActionParam(
            "keep_name",
            "Save on the device under the name",
            "text",
            placeholder="leave empty to avoid saving it",
        ),
        ActionParam(
            "wait_seconds",
            "Wait for completion, seconds",
            "text",
            default="120",
            help="RouterOS does not reply until the script has finished.",
        ),
    ],
)
def act_run_source(mt: MikroTik, device: dict[str, Any], params: dict[str, Any]) -> str:
    keep = (params.get("keep_name") or "").strip() or None
    return mt.run_source(
        params["source"],
        keep_name=keep,
        wait_seconds=_as_int(params.get("wait_seconds"), 120),
    )


@register(
    name="upload_script",
    label="Upload a script (without running it)",
    description="Create or update a script on the devices without running it",
    icon="upload",
    params=[
        ActionParam("script_name", "Script name", "text", required=True),
        ActionParam("source", "Script source", "textarea", required=True),
        ActionParam(
            "policy",
            "Policies",
            "text",
            default="read,write,policy,test,ftp,reboot",
            help="Comma-separated list of RouterOS policies.",
        ),
    ],
)
def act_upload_script(mt: MikroTik, device: dict[str, Any], params: dict[str, Any]) -> str:
    policy = (params.get("policy") or "read,write,policy,test").strip()
    return mt.upload_script(params["script_name"].strip(), params["source"], policy)


@register(
    name="remove_script",
    label="Remove a script or scheduler",
    description="Remove a script or scheduler with this name from the sites",
    icon="trash-2",
    dangerous=True,
    params=[
        ActionParam("script_name", "Name on the device", "text", required=True),
        ActionParam(
            "kind",
            "What to remove",
            "select",
            default="script",
            options=[
                ("script", "script"),
                ("scheduler", "scheduler"),
                ("both", "both the script and the scheduler with this name"),
            ],
            help="A scheduler is usually named differently from the script it calls. Remove only the script and the scheduler will keep calling nothing, and vice versa.",
        ),
    ],
)
def act_remove_script(mt: MikroTik, device: dict[str, Any], params: dict[str, Any]) -> str:
    """
    Remove a named script or scheduler from a site.

    Update the device inventory immediately instead of waiting for the next
    poll. Otherwise, the removed item would remain in the Scripts section and
    an operator might repeat the action.
    """
    from .database import execute_changes

    name = str(params.get("script_name") or "").strip()
    if not name:
        raise ValueError("A name is required")

    kinds = ["script", "scheduler"] if params.get("kind") == "both" else \
        [str(params.get("kind") or "script")]

    removed: list[str] = []
    for kind in kinds:
        count = mt.remove_named(name, kind)
        if count:
            word = "scheduler" if kind == "scheduler" else "script"
            removed.append(f"{word}: {count}" if count > 1 else word)
            execute_changes(
                "DELETE FROM device_scripts WHERE device_id = ? AND name = ? AND kind = ?",
                (device["id"], name, kind),
            )

    if not removed:
        return f"“{name}”: nothing to remove on this site"
    return f"Removed “{name}” ({', '.join(removed)})"


@register(
    name="detect_operator",
    label="Detect the operator",
    description="Ask the site whose link it is: modem, public address, registry",
    icon="radio",
)
def act_detect_operator(mt: MikroTik, device: dict[str, Any], params: dict[str, Any]) -> str:
    """
    Identify the mobile operator now instead of waiting for the daily check.

    The Operator column can be empty for different reasons: there is no modem,
    the address is behind NAT, or registry lookup is disabled. A blank cell
    does not explain why; the job result can.
    """
    from . import operator

    name, note = operator.collect(mt, device)
    if name:
        return f"{name}{' · ' + note if note else ''}"
    return f"Operator not identified: {note}"


@register(
    name="command",
    label="API call",
    description="Call the API by name and parameters: an exact answer as a table",
    icon="chevrons-right",
    dangerous=True,
    params=[
        ActionParam(
            "command",
            "Command",
            "text",
            required=True,
            placeholder="/ip/address/print",
            help="API syntax, not console syntax: path with slashes, parameters separately. For a console command use the \"Command as in the terminal (SSH)\" action.",
        ),
        ActionParam(
            "arguments",
            "Arguments (one per line, in the form key=value)",
            "textarea",
            placeholder="interface=ether1\ndisabled=yes",
        ),
    ],
)
def act_command(mt: MikroTik, device: dict[str, Any], params: dict[str, Any]) -> str:
    command = params["command"].strip()
    if not command.startswith("/"):
        command = "/" + command
    kwargs = _parse_kv(params.get("arguments", ""))
    rows = mt.cmd(command, **kwargs)
    return flatten_rows(rows)


@register(
    name="speedtest",
    label="Speed test to another site",
    description="Measure the bandwidth between this site and the selected one, using the routers themselves",
    icon="gauge",
    dangerous=True,
    serial=True,
    params=[
        ActionParam(
            "target_id",
            "Measure to",
            "device",
            required=True,
            help="The other end of the test. The panel enables the btest server on it and switches it back off afterwards.",
        ),
        ActionParam(
            "direction",
            "Direction",
            "select",
            default="receive",
            options=[
                ("receive", "Receive: the target sends, the site receives"),
                ("transmit", "Transmit: the site sends, the target receives"),
                ("both", "Both directions at once"),
            ],
        ),
        ActionParam(
            "duration",
            "Duration",
            "select",
            default="10",
            options=[("5", "5 seconds"), ("10", "10 seconds"),
                     ("20", "20 seconds"), ("30", "30 seconds")],
        ),
        ActionParam(
            "limit",
            "Limit, Mbit/s",
            "text",
            default="",
            placeholder="empty, no limit",
            help="The test takes the whole channel. On a working site everyone who is online will notice: set a limit, or measure after closing time.",
        ),
        ActionParam(
            "protocol",
            "Protocol",
            "select",
            default="tcp",
            options=[("tcp", "TCP"), ("udp", "UDP")],
            help="UDP shows the peak bandwidth, TCP is closer to what the person at the till will see.",
        ),
    ],
)
def act_speedtest(mt: MikroTik, device: dict[str, Any], params: dict[str, Any]) -> str:
    """
    Measure bandwidth between two fleet sites using the routers themselves.

    The panel can reach both endpoints at once. It enables the btest server on
    the target, uses that device's credentials, runs the test from the source
    site, and restores the target's previous state even if the test fails.

    The test consumes bandwidth, so this action is marked as dangerous. The
    default duration is ten seconds and the bandwidth limit is configurable.
    """
    from .crypto import decrypt
    from .database import query_one

    target_id = _as_int(params.get("target_id"), 0)
    if not target_id:
        raise DeviceError("No second site was selected")
    if target_id == int(device["id"]):
        raise DeviceError("A site cannot run a speed test against itself")

    target = query_one("SELECT * FROM devices WHERE id = ?", (target_id,))
    if target is None:
        raise DeviceError("Second site not found: it may have been deleted")
    target = dict(target)

    duration = _as_int(params.get("duration"), 10)
    limit = _as_int(params.get("limit"), 0)
    direction = str(params.get("direction") or "receive")
    protocol = str(params.get("protocol") or "tcp")

    # Prepare the target. Its btest server may be disabled, which would make
    # the connection fail. Remember its previous state so it can be restored.
    password = decrypt(target["password_enc"])
    was_enabled: bool | None = None
    try:
        with MikroTik(target, password, timeout=settings.api_timeout) as remote:
            state = remote.bandwidth_server()
            was_enabled = _as_bool(state.get("enabled"))
            if not was_enabled:
                remote.set_bandwidth_server(True, authenticate=True)
    except DeviceError as exc:
        raise DeviceError(f"Target site {target['name']} is unreachable: {exc}") from exc

    try:
        result = mt.bandwidth_test(
            address=str(target["host"]),
            duration=duration,
            direction=direction,
            user=str(target["username"]),
            password=password,
            protocol=protocol,
            limit_mbps=limit,
        )
    finally:
        # Disable only what this action enabled, using a separate connection.
        # The source site may have failed to connect, but the target server
        # must still be shut down.
        if was_enabled is False:
            try:
                with MikroTik(target, password, timeout=settings.api_timeout) as remote:
                    remote.set_bandwidth_server(False, authenticate=True)
            except DeviceError:
                pass

    if not result.get("rx") and not result.get("tx"):
        status = result.get("status") or "no data"
        raise DeviceError(f"The speed test produced no result: {status}")

    # Include only the directions that were measured. RouterOS omits the
    # unrequested direction; showing a dash could make a successful test look
    # broken.
    #
    # Use the same units on every line to avoid mental conversion between
    # values such as 104 bit/s and 61.7 Mbit/s.
    measured: list[str] = []
    if direction in ("receive", "both"):
        measured.append(f"rx {_mbit(result.get('rx'))}")
    if direction in ("transmit", "both"):
        measured.append(f"tx {_mbit(result.get('tx'))}")

    line = (f"To {target['name']} ({target['host']}): "
            f"{', '.join(measured)} Mbit/s, "
            f"in {result.get('duration') or duration}")
    if result.get("lost"):
        line += f", lost packets {result['lost']}"
    return line


@register(
    name="cli",
    label="Command as in the terminal (SSH)",
    description="Run a command in RouterOS console syntax, exactly as in Winbox",
    icon="terminal",
    dangerous=True,
    params=[
        ActionParam(
            "script",
            "Commands",
            "textarea",
            required=True,
            placeholder="/ip service\nset api address=192.168.0.0/16,10.0.0.0/8",
            help="Write it as in the terminal. Long lines wrapped with a backslash are joined back automatically, and the menu path is remembered for the lines that follow.",
        ),
        ActionParam(
            "stop_on_error",
            "Stop at the first error",
            "checkbox",
            default="1",
            help="Turn this off only if the commands do not depend on each other.",
        ),
    ],
)
def act_cli(mt: MikroTik, device: dict[str, Any], params: dict[str, Any]) -> str:
    """
    Run a command using RouterOS console syntax over SSH.

    This is the only action that does not use the open API session. RouterOS
    itself parses console syntax, so SSH is the only way to run these commands.
    The SSH connection is opened for the duration of the job.

    The RouterOS user needs the `ssh` policy. The panel otherwise needs only
    `api`; report this requirement explicitly rather than implying the device
    is unreachable.
    """
    from . import cli as console
    from .terminal import TerminalError, connect

    commands = console.parse(params.get("script", ""))
    if not commands:
        raise DeviceError("Nothing to run: the field has only blank lines")

    try:
        client = connect(device)
    except TerminalError as exc:
        raise DeviceError(str(exc)) from exc

    try:
        output, failed = console.run(
            client, commands,
            stop_on_error=str(params.get("stop_on_error", "1")) not in ("0", "", "false"),
        )
    finally:
        try:
            client.close()
        except Exception:  # noqa: BLE001 - closing SSH must not fail the job
            pass

    if failed:
        # Include command output so the operator can see which line failed and why.
        raise DeviceError(output)
    return output


@register(
    name="safe_change",
    label="Change with a safety net",
    description="Apply the commands and roll back by itself unless confirmed",
    icon="shield-check",
    dangerous=True,
    params=[
        ActionParam(
            "script",
            "Commands",
            "textarea",
            required=True,
            placeholder="/ip firewall filter\nadd chain=input action=drop",
            help="The same console syntax as in the plain SSH command. The rollback is armed on every selected site separately, and every one of them needs confirming: there is a \"Confirm all\" button on the dashboard. If you are just trying it out, pick one site you do not mind rebooting.",
        ),
        ActionParam(
            "minutes",
            "Roll back after",
            "select",
            default="10",
            options=[("5", "5 minutes"), ("10", "10 minutes"), ("20", "20 minutes"),
                     ("40", "40 minutes"), ("60", "an hour")],
            help="That is how long you have to check the site and confirm.",
        ),
        ActionParam(
            "confirm",
            "Who confirms",
            "select",
            default="panel",
            options=[
                ("panel", "The panel, if it can connect again"),
                ("me", "I will, the panel waits"),
            ],
            help="The panel checks one thing only: whether you locked yourself out. It cannot see the network behind the router, so for forward rules, NAT, DHCP and bridge ports pick the second option and look yourself. Just remember: forget, and the site reboots.",
        ),
    ],
)
def act_safe_change(mt: MikroTik, device: dict[str, Any], params: dict[str, Any]) -> str:
    """
    Apply a change that the device will roll back unless it is confirmed.

    Preserve this order: create a snapshot and schedule the rollback before
    applying the change. Reversing it would leave the device unprotected
    between the change and arming the safeguard.
    """
    from . import cli as console
    from . import rollback
    from .terminal import TerminalError, connect

    commands = console.parse(params.get("script", ""))
    if not commands:
        raise DeviceError("Nothing to run: the field has only blank lines")

    minutes = int(params.get("minutes") or rollback.DEFAULT_MINUTES)
    username = str(params.get("_username") or "")

    try:
        armed = rollback.arm(mt, device, minutes, username,
                             note=commands[0][:200])
    except rollback.RollbackError as exc:
        raise DeviceError(str(exc)) from exc

    # Run commands over SSH because RouterOS parses the console syntax.
    try:
        client = connect(device)
    except TerminalError as exc:
        rollback.confirm(mt, int(device["id"]), username, "the change was not applied")
        raise DeviceError(str(exc)) from exc

    try:
        output, failed = console.run(client, commands, stop_on_error=True)
    finally:
        try:
            client.close()
        except Exception:  # noqa: BLE001
            pass

    deadline = _local_time(armed.get("expires_at"))

    if failed:
        # A failed command is not a reason to leave a rollback armed when the
        # device is still reachable. A syntax error would otherwise reboot the
        # site later, and the operator would still need to fix the command.
        #
        # Use the same confirmation policy as on success: it determines who
        # confirms the change, not whether the command succeeded.
        if _panel_confirms(params) and _still_answers(device):
            rollback.confirm(mt, int(device["id"]), username,
                             "the command failed, access survived")
            raise DeviceError(
                "%s\n\nSafety net disarmed: access to the device is still "
                "available. A failed command does not justify rebooting it." % output)
        raise DeviceError(
            "%s\n\nSafety net remains armed. The device will roll back at %s."
            % (output, deadline))

    if _panel_confirms(params):
        if _still_answers(device):
            rollback.confirm(mt, int(device["id"]), username, "the device answered")
            # State exactly what was verified: the panel could reconnect.
            # It did not test the network behind the router.
            return (f"{output}\n\nReconnection succeeded, so the safety net is "
                    "disarmed. This only confirms that router access remains available.")
        return (f"{output}\n\nCould not reconnect. The safety net remains armed; "
                f"rollback is scheduled for {deadline}.")

    return (f"{output}\n\nSafety net armed: confirm the change by {deadline}, "
            "or the device will roll back and reboot.")


def _local_time(value: Any) -> str:
    """
    Convert a database timestamp from UTC to local time for display.

    Action results are stored and displayed as-is, without template filters.
    Showing UTC as local time can make a deadline appear hours earlier than it
    really is. Operators read rollback deadlines under pressure, so incorrect
    times could cause them to skip a valid confirmation.
    """
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        moment = datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return text
    return moment.astimezone().strftime("%d.%m.%Y %H:%M:%S")


def _panel_confirms(params: dict[str, Any]) -> bool:
    """
    Return whether the panel confirms the change automatically.

    This is the default. The cost of forgetting differs between modes: waiting
    for a person can reboot the site, while automatic confirmation leaves the
    change in place, like a normal SSH command. Default to the mode with the
    lower cost of a missed confirmation.

    Continue to accept the old parameter name because historical jobs may be
    rerun.
    """
    if "confirm" in params:
        return str(params.get("confirm") or "panel") != "me"
    if "auto_confirm" in params:
        # Retain the Russian affirmative token for previously saved job parameters.
        return str(params.get("auto_confirm") or "").strip().lower() in (
            "1", "true", "yes", "on", "да",
        )
    # No parameter means this is a code call or an older saved job. Preserve
    # the form's default in either case.
    return True


#: Delay before checking connectivity after a change. Kept as a constant so
#: tests can exercise the logic without waiting for the real sleep.
CONFIRM_PAUSE = 5.0


def _still_answers(device: dict[str, Any], attempts: int = 2,
                   pause: float | None = None) -> bool:
    """
    Check whether a new connection to the device succeeds after a change.

    Open a fresh connection rather than checking the existing one. RouterOS
    applies input rules and `/ip service` address restrictions to new
    connections, while established sessions continue to work. Reusing the old
    session could report success precisely when the safeguard is needed.

    Some changes take effect asynchronously, so wait briefly for interfaces or
    tunnels to settle. Two attempts are enough; after that the safeguard will
    trigger on its own.
    """
    from .crypto import decrypt

    pause = CONFIRM_PAUSE if pause is None else pause
    for _ in range(max(1, attempts)):
        time.sleep(pause)
        try:
            with MikroTik(device, decrypt(device["password_enc"]), timeout=8) as fresh:
                if fresh.cmd("/system/identity/print"):
                    return True
        except Exception:  # noqa: BLE001 - any connection error means no response
            continue
    return False


@register(
    name="set_identity",
    label="Set identity",
    description="Set the device system name (the {name} placeholder is supported)",
    icon="tag",
    params=[
        ActionParam(
            "identity",
            "New name",
            "text",
            required=True,
            default="{name}",
            help="Placeholders: {name} is the name from Tikpilot², {host} the address, {group} the group.",
        )
    ],
)
def act_set_identity(mt: MikroTik, device: dict[str, Any], params: dict[str, Any]) -> str:
    value = (
        params["identity"]
        .replace("{name}", device.get("name", ""))
        .replace("{host}", device.get("host", ""))
        .replace("{group}", device.get("group_name") or "")
    ).strip()
    mt.cmd("/system/identity/set", **{"name": value})
    return f"Identity set: {value}"


@register(
    name="logging_to_panel",
    label="Send the log to the panel",
    description="Set the device up to send syslog to the panel address",
    icon="scroll-text",
    params=[
        ActionParam(
            "address", "Panel address", "text", required=True,
            help="The address at which the router sees the panel. Usually its address inside the tunnel.",
        ),
        ActionParam("port", "Port", "text", default="5514"),
        ActionParam(
            "protocol", "Protocol", "select", default="udp",
            options=[("udp", "UDP"), ("tcp", "TCP")],
            help="UDP waits for nothing and loses some lines on a bad link, TCP loses nothing but holds a connection.",
        ),
        ActionParam(
            "log_format", "Format", "select", default="cef",
            options=[("cef", "CEF"), ("bsd-syslog", "BSD syslog")],
            help="CEF is proven on a live fleet and works more reliably. BSD is kept in case the plain line format is needed.",
        ),
        ActionParam(
            "topics", "Topics", "text", default="info,error,warning,critical",
            help="What to send. Comma separated, as in /system logging. Leave “debug” out: on a bad link it is a stream for nothing.",
        ),
    ],
)
def act_logging_to_panel(mt: MikroTik, device: dict[str, Any],
                         params: dict[str, Any]) -> str:
    """
    Configure the device to send its log to the panel.

    Give the rule and receiver the same recognizable name so repeated runs
    update the existing configuration instead of creating duplicates. Leave
    unrelated logging settings untouched; the device may send logs elsewhere.
    """
    address = str(params.get("address") or "").strip()
    if not address:
        raise DeviceError("The panel address is not set")

    port = str(params.get("port") or "5514").strip()
    protocol = "tcp" if str(params.get("protocol")).lower() == "tcp" else "udp"
    topics = [t.strip() for t in str(params.get("topics") or "info").split(",") if t.strip()]
    if not topics:
        topics = ["info"]

    name = "tikpilot"
    # These required fields are supported by both RouterOS 6 and 7.
    fields = {
        "name": name,
        "target": "remote",
        "remote": address,
        "remote-port": port,
        "remote-protocol": protocol,
    }

    # Filter in Python because supported filters differ between RouterOS 6 and
    # 7. The list of logging destinations is short.
    actions = mt.cmd("/system/logging/action/print")
    existing = [a for a in actions if str(a.get("name") or "") == name]
    if existing:
        action_id = str(existing[0].get(".id") or "")
        mt.cmd("/system/logging/action/set", **{".id": action_id},
               **{k: v for k, v in fields.items() if k != "name"})
        what = "updated"
    else:
        mt.cmd("/system/logging/action/add", **fields)
        created = [a for a in mt.cmd("/system/logging/action/print")
                   if str(a.get("name") or "") == name]
        action_id = str(created[0].get(".id") or "") if created else ""
        what = "created"

    # Message format settings differ by version: RouterOS 7 uses
    # remote-log-format, while RouterOS 6 has a separate bsd-syslog flag. Try
    # both and skip unsupported settings. Pin the source address to the one the
    # panel uses for this device; otherwise a tunnel address may be unknown to
    # the panel and its log lines will be discarded. CEF is the tested default
    # because the documented default did not deliver lines on the live fleet.
    log_format = str(params.get("log_format") or "cef").strip().lower()
    if log_format not in ("cef", "bsd-syslog"):
        log_format = "cef"

    extras = [("src-address", str(device.get("host") or "").strip()),
              ("remote-log-format", log_format)]
    if log_format == "bsd-syslog":
        # RouterOS 6 uses a separate flag for the same setting.
        extras.append(("bsd-syslog", "yes"))
    extras.append(("syslog-facility", "daemon"))

    applied: list[str] = []
    skipped: list[str] = []
    if action_id:
        for key, value in extras:
            if not value:
                continue
            if key == "bsd-syslog" and "remote-log-format" in applied:
                continue        # RouterOS 7 does not need the second flag.
            try:
                mt.cmd("/system/logging/action/set", **{".id": action_id, key: value})
                applied.append(key)
            except DeviceError:
                # Do not hide unsupported settings; that could leave logging
                # configured but produce no log lines.
                skipped.append(key)

    # Create one rule per topic so operators can disable individual topics.
    rules = [r for r in mt.cmd("/system/logging/print")
             if str(r.get("action") or "") == name]
    have = {str(r.get("topics") or "") for r in rules}
    added = 0
    for topic in topics:
        if topic in have:
            continue
        mt.cmd("/system/logging/add", action=name, topics=topic)
        added += 1

    result = (f"Syslog receiver {what}: {address}:{port}/{protocol}; "
              f"format {log_format}; rules added: {added}; "
              f"topics total: {len(have) + added}")
    if skipped:
        result += ". Unsupported options on this RouterOS version: " + ", ".join(skipped)
    return result


#: Built-in RouterOS logging destinations. Removing one breaks device logging,
#: so validate the name even when it came from user input.
BUILTIN_LOG_ACTIONS = {"memory", "disk", "echo", "remote"}


@register(
    name="logging_off",
    label="Stop sending the log",
    description="Remove the receiver and the rules created by the panel from the device",
    icon="scroll",
    params=[
        ActionParam(
            "name", "Receiver name", "text", default="tikpilot",
            help="The panel creates a receiver named tikpilot. Other logging settings are left alone: the site may be sending its log somewhere else as well.",
        ),
    ],
)
def act_logging_off(mt: MikroTik, device: dict[str, Any],
                    params: dict[str, Any]) -> str:
    """
    Stop sending the device log to the panel.

    Remove only the panel's receiver and rules. Leave other destinations
    untouched because the operator may have configured another log collector.
    """
    name = str(params.get("name") or "tikpilot").strip()
    if not name:
        raise DeviceError("The receiver name is not set")
    if name in BUILTIN_LOG_ACTIONS:
        raise DeviceError(
            f"“{name}” is a built-in RouterOS destination and cannot be removed")

    # Remove rules first because RouterOS will not delete a destination that
    # still has rules referencing it.
    rules = [r for r in mt.cmd("/system/logging/print")
             if str(r.get("action") or "") == name]
    for rule in rules:
        mt.cmd("/system/logging/remove", **{".id": rule[".id"]})

    actions = [a for a in mt.cmd("/system/logging/action/print")
               if str(a.get("name") or "") == name]
    for action in actions:
        mt.cmd("/system/logging/action/remove", **{".id": action[".id"]})

    if not rules and not actions:
        return f"No logging destination named “{name}” existed on the device"
    return f"Logging rules removed: {len(rules)}; receivers: {len(actions)}"


@register(
    name="backup",
    label="Take backup",
    description="Create a binary backup and a text export, then download both to the server over FTP",
    icon="hard-drive-download",
    params=[
        ActionParam("do_binary", "Binary backup (.backup)", "checkbox", default="1"),
        ActionParam("do_export", "Text export (.rsc)", "checkbox", default="1"),
        ActionParam(
            "show_sensitive",
            "Include passwords in the export (show-sensitive)",
            "checkbox",
        ),
        ActionParam(
            "backup_password",
            "Backup password",
            "password",
            placeholder="empty: no encryption (dont-encrypt)",
        ),
        ActionParam("cleanup", "Delete the files from the device after downloading", "checkbox", default="1"),
    ],
)
def act_backup(mt: MikroTik, device: dict[str, Any], params: dict[str, Any]) -> str:
    """Create and download a backup as a separate bulk action."""
    return _run_backup(mt, device, params)


def _fetch_file(mt: MikroTik, device: dict[str, Any], remote: str, local: Path,
                chosen: dict[str, str]) -> int:
    """
    Download a file from the device and return its size.

    Use either SFTP over SSH or RouterOS's built-in FTP server.
    BACKUP_TRANSPORT selects the order; by default try SFTP first because SSH
    is commonly enabled already, while FTP is an extra service that sends
    passwords in clear text.

    `chosen` remembers the successful transport for this call. Without it, a
    device without SSH would incur a failed attempt for each of its two files.
    """
    from .terminal import TerminalError, download_file

    order = {"sftp": ["sftp"], "ftp": ["ftp"]}.get(settings.backup_transport, ["sftp", "ftp"])
    if chosen.get("transport"):
        order = [chosen["transport"]]

    problems: list[str] = []
    for transport in order:
        try:
            if transport == "sftp":
                try:
                    size = download_file(device, remote, local)
                except TerminalError as exc:
                    raise DeviceError(str(exc)) from exc
            else:
                size = mt.download_via_ftp(remote, local)
        except DeviceError as exc:
            problems.append(str(exc))
            continue
        if not chosen.get("transport"):
            # Log the chosen transport once per device so operators know
            # whether FTP can be disabled at the site.
            log.info("Downloading files from %s over %s",
                     device.get("host"), transport.upper())
        chosen["transport"] = transport
        return size

    # Return the last error rather than concatenating all failures. A combined
    # message cannot be translated as a whole and is harder to read; the full
    # details remain in the panel log.
    if len(problems) > 1:
        log.warning("Could not retrieve %s from %s: %s", remote, device.get("host"),
                    "; ".join(problems))
    raise DeviceError(problems[-1] if problems else f"Could not download {remote}")


def _run_backup(mt: MikroTik, device: dict[str, Any], params: dict[str, Any]) -> str:
    """
    Run the full backup cycle: create files on the device, wait for them to
    appear, download them over SFTP or FTP, then clean up.

    This helper is also used by RouterOS upgrades to take a backup before
    installation.
    """
    do_binary = _as_bool(params.get("do_binary", True))
    do_export = _as_bool(params.get("do_export", True))
    cleanup = _as_bool(params.get("cleanup", True))
    sensitive = _as_bool(params.get("show_sensitive", False))
    bpassword = (params.get("backup_password") or "").strip()

    if not do_binary and not do_export:
        raise DeviceError("No backup type was selected")

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"tikpilot-{stamp}"

    dev_dir = _device_backup_dir(device)
    results: list[str] = []
    chosen: dict[str, str] = {}

    # --- binary backup ----------------------------------------------------
    if do_binary:
        args: dict[str, Any] = {"name": base}
        if bpassword:
            args["password"] = bpassword
        else:
            args["dont-encrypt"] = "yes"
        mt.cmd("/system/backup/save", **args)
        remote = f"{base}.backup"
        _wait_for_file(mt, remote)
        local = dev_dir / f"{safe_filename(device['name'])}_{stamp}.backup"
        size = _fetch_file(mt, device, remote, local, chosen)
        _record_backup(device, "binary", local, size, params.get("_job_id"))
        results.append(f"{local.name} ({_kb(size)})")
        if cleanup:
            mt.remove_file(remote)

    # --- text export --------------------------------------------------------
    if do_export:
        args = {"file": base}
        if sensitive:
            args["show-sensitive"] = "yes"
        try:
            mt.cmd("/export", **args)
        except DeviceError:
            if sensitive:
                raise
            # Some RouterOS versions do not support show-sensitive; retry without it.
            mt.cmd("/export", **{"file": base})
        remote = f"{base}.rsc"
        _wait_for_file(mt, remote)
        local = dev_dir / f"{safe_filename(device['name'])}_{stamp}.rsc"
        size = _fetch_file(mt, device, remote, local, chosen)
        _record_backup(device, "export", local, size, params.get("_job_id"))
        results.append(f"{local.name} ({_kb(size)})")
        if cleanup:
            mt.remove_file(remote)

    return "Saved: " + ", ".join(results)


# ---------------------------------------------------------- RouterOS updates ---
CHANNELS = [
    ("", "do not change (keep the device setting)"),
    ("long-term", "long-term: fixes only, maximum stability"),
    ("stable", "stable: the regular branch"),
    ("testing", "testing: the newest, for lab benches"),
]


@register(
    name="check_updates",
    label="Check for RouterOS updates",
    description="Find out the installed and available version without installing anything",
    icon="search",
    params=[
        ActionParam(
            "channel", "Update channel", "select",
            options=CHANNELS,
            help="If a channel is selected, it is written to the device before the check.",
        ),
    ],
)
def act_check_updates(mt: MikroTik, device: dict[str, Any], params: dict[str, Any]) -> str:
    """
    Safely check update availability before a bulk upgrade.

    The device contacts MikroTik servers itself, so it needs internet access.
    Store the result on the device record so the device list can show an
    update-available indicator.
    """
    channel = (params.get("channel") or "").strip()
    info = mt.update_info(set_channel=channel)

    installed = info.get("installed-version", "")
    latest = info.get("latest-version", "")
    status = info.get("status", "")

    # The worker copies this result into the database.
    device["_update"] = {
        "latest_version": latest,
        "update_status": status,
        "update_channel": info.get("channel", ""),
    }

    if not latest:
        raise DeviceError(f"Could not check for updates: {status or 'no answer'}")

    channel_name = info.get("channel", "?")
    if _same_version(installed, latest):
        return f"Already up to date: {installed} (channel {channel_name})"
    if is_newer(latest, installed):
        return f"Update available: {installed} → {latest} (channel {channel_name})"
    # The installed version is ahead of the selected channel, which can happen
    # when switching from stable to long-term.
    return (
        f"Installed version {installed} is newer than {latest} on channel "
        f"{channel_name}. Nothing to upgrade; moving to that version would be a downgrade."
    )


@register(
    name="upgrade_ros",
    label="Upgrade RouterOS",
    description="Download and install the update, reboot, and verify the result",
    icon="arrow-up-circle",
    dangerous=True,
    disrupts_connection=True,
    params=[
        ActionParam(
            "channel", "Update channel", "select",
            options=CHANNELS,
            default="long-term",
            help="long-term is recommended for production sites.",
        ),
        ActionParam(
            "make_backup", "Take a backup before upgrading", "checkbox", default="1",
            help="The binary backup and the export are downloaded to the server before the install.",
        ),
        ActionParam("do_binary", "Binary backup (.backup)", "checkbox", default="1"),
        ActionParam("do_export", "Text export (.rsc)", "checkbox", default="1"),
        ActionParam(
            "show_sensitive",
            "Include passwords in the export (show-sensitive)",
            "checkbox",
            help="Passwords are stored in the file in plain text. Keep it in a safe place.",
        ),
        ActionParam(
            "download_timeout", "Package download wait, seconds", "text", default="1800",
            help="The download happens without a reboot, so the device keeps working throughout. Be generous on a thin link: 1800 s is 30 minutes.",
        ),
        ActionParam(
            "wait_back", "Device return wait, seconds", "text", default="420",
            help="0: do not wait. A normal reboot takes 60–180 seconds.",
        ),
        ActionParam(
            "upgrade_routerboard", "Also upgrade the RouterBOOT bootloader", "checkbox",
            help="Requires one more reboot. Do it when you have access to the site.",
        ),
        ActionParam(
            "batch_size", "Upgrade in batches of, devices", "text", default="5",
            help="0: all at once. Batches are safer: you have time to stop if something goes wrong.",
        ),
        ActionParam(
            "batch_pause", "Pause between batches, seconds", "text", default="120",
        ),
    ],
)
def act_upgrade_ros(mt: MikroTik, device: dict[str, Any], params: dict[str, Any]) -> str:
    """
    Upgrade RouterOS over the internet.

    Order of operations:

    1. Check for updates and prevent downgrades.
    2. Take a backup.
    3. Download packages without rebooting; this is the longest step and the
       device stays online throughout.
    4. Reboot and wait until the connection actually drops.
    5. Wait for the device to return and verify the installed version.
    6. Optionally upgrade RouterBOOT and reboot once more. RouterBOOT is
       checked separately even when RouterOS is already current.

    Do not pre-check free space. RouterOS knows the actual requirement and
    reports it if the download fails. Any local threshold would be a guess and
    could reject 16 MiB devices that still have enough room to update.

    Keep download separate from installation. The install command combines
    both, making the reboot time unpredictable on slow links while the device
    spends minutes downloading packages and remains responsive.

    If no RouterOS update is available, do not download packages or reboot
    unless a RouterBOOT upgrade was requested separately.
    """
    channel = (params.get("channel") or "").strip()
    wait_back = _as_int(params.get("wait_back"), 420)
    download_timeout = _as_int(params.get("download_timeout"), 1800)
    log: list[str] = []

    # --- 1. Check for an available update ---------------------------------
    info = mt.update_info(set_channel=channel)
    installed = info.get("installed-version", "")
    latest = info.get("latest-version", "")
    status = info.get("status", "")

    device["_update"] = {
        "latest_version": latest,
        "update_status": status,
        "update_channel": info.get("channel", ""),
    }

    if not latest:
        message = f"Could not check for updates: {status or 'no answer'}"
        if _as_bool(params.get("upgrade_routerboard", False)):
            return message + "; " + _upgrade_routerboard(
                mt, wait_back, device.setdefault("_info", {}))
        raise DeviceError(message)

    channel_name = info.get("channel", "?")
    if _same_version(installed, latest):
        result = f"Skipped: already up to date, {installed} (channel {channel_name})"
        if _as_bool(params.get("upgrade_routerboard", False)):
            return result + "; " + _upgrade_routerboard(
                mt, wait_back, device.setdefault("_info", {}))
        return result

    # Prevent downgrades. RouterOS only upgrades through
    # /system/package/update/install; without this check the job would wait for
    # a reboot that never happens.
    if not is_newer(latest, installed):
        result = (
            f"Skipped: {installed} is installed, but channel {channel_name} only "
            f"offers {latest}. This is a downgrade and cannot be performed through "
            "the update command. Downgrading manually with .npk files can damage "
            "the configuration because older RouterOS versions may not understand "
            "newer settings, and binary backups cannot be restored to an older version."
        )
        if _as_bool(params.get("upgrade_routerboard", False)):
            return result + "; " + _upgrade_routerboard(
                mt, wait_back, device.setdefault("_info", {}))
        return result

    log.append(f"{installed} → {latest}")

    # --- 2. Backup ---------------------------------------------------------
    if _as_bool(params.get("make_backup", True)):
        try:
            log.append("backup: " + _run_backup(mt, device, {
                "do_binary": params.get("do_binary", True),
                "do_export": params.get("do_export", True),
                "show_sensitive": params.get("show_sensitive", False),
                "cleanup": True,
                "_job_id": params.get("_job_id"),
            }).replace("Saved: ", ""))
        except DeviceError as exc:
            # Do not upgrade without a backup; this is an intentional safety stop.
            raise DeviceError(f"Upgrade aborted: the backup failed ({exc})") from exc

    # --- 3. Download packages without rebooting ----------------------------
    # This is the longest step on a slow link. The device stays online and
    # continues running its current version if the download fails.
    started_download = time.monotonic()
    mt.download_update(timeout=download_timeout)
    log.append(f"packages downloaded in {int(time.monotonic() - started_download)} s")

    # --- 4. Install by rebooting -------------------------------------------
    mt.cmd_fire_and_forget("/system/reboot")

    if wait_back <= 0:
        return "; ".join(log) + "; reboot command sent (return not checked)"

    # Confirm that the connection drops before waiting for the device to return.
    # Otherwise the still-running device could be mistaken for a successful reboot.
    down_after = mt.wait_until_down(timeout=min(wait_back, 240))
    log.append(f"reboot started after {down_after} s")

    # --- 5. Wait for the device and verify its version ---------------------
    seconds = mt.wait_until_back(timeout=wait_back)
    new_info = mt.system_info()
    new_version = new_info.get("ros_version", "")
    device["_info"] = new_info
    log.append(f"back online after {seconds} s, version {new_version or '?'}")

    if not _same_version(new_version, latest):
        raise DeviceError(
            "; ".join(log) + f", but expected {latest}. The device is online, "
            "but has a different version. The installation may not have completed; "
            "verify it manually."
        )

    # --- 6. RouterBOOT bootloader ------------------------------------------
    if _as_bool(params.get("upgrade_routerboard", False)):
        log.append(_upgrade_routerboard(
            mt, wait_back, device.setdefault("_info", {})))

    return "Upgrade complete: " + "; ".join(log)


def _upgrade_routerboard(mt: MikroTik, wait_back: int,
                         info: dict[str, Any] | None = None) -> str:
    """Upgrade RouterBOOT when a newer firmware version is available."""
    try:
        rb = mt.routerboard_info()
    except DeviceError as exc:
        if _unsupported_routerboard_command(exc):
            return "RouterBOOT: the device is not a RouterBOARD, skipped"
        raise

    current = rb.get("current-firmware", "")
    available = rb.get("upgrade-firmware", "")
    if not available or current == available:
        return f"RouterBOOT: already current ({current or '?'})"

    mt.cmd("/system/routerboard/upgrade")
    mt.cmd_fire_and_forget("/system/reboot")
    if wait_back <= 0:
        return f"RouterBOOT: {current} → {available}, reboot command sent (return not checked)"
    seconds = mt.wait_until_back(timeout=wait_back)
    refreshed = mt.routerboard_info()
    if info is not None:
        info["current_firmware"] = refreshed.get("current-firmware", "")
        info["upgrade_firmware"] = refreshed.get("upgrade-firmware", "")
    return f"RouterBOOT: {current} → {available}, back online after {seconds} s"


def _same_version(left: str, right: str) -> bool:
    """
    Compare RouterOS versions without considering the channel label.

    "7.14.3 (stable)" and "7.14.3" are treated as the same version.
    """
    def clean(value: str) -> str:
        return re.sub(r"\s*\(.*?\)\s*", "", str(value or "")).strip()

    return bool(clean(left)) and clean(left) == clean(right)


# ================================================================ helpers ===
def _parse_kv(text: str) -> dict[str, str]:
    """Parse multiline ``key=value`` text into an argument dictionary."""
    result: dict[str, str] = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise DeviceError(f"Invalid argument: “{line}” (expected key=value)")
        key, value = line.split("=", 1)
        result[key.strip()] = value.strip()
    return result


def _mbit(bps: Any) -> str:
    """
    Convert bits per second to megabits with one decimal place.

    Use a dash rather than zero when no measurement exists. RouterOS omits the
    reverse direction when it was not measured, and "0.0" would imply a failed
    link rather than an unrequested measurement.
    """
    try:
        return f"{float(bps) / 1_000_000:.1f}".replace(".", ",")
    except (TypeError, ValueError):
        return "-"


def _device_name(value: Any) -> str:
    """Return a device name by ID, or an empty string if the device is gone."""
    from .database import query_one

    try:
        row = query_one("SELECT name FROM devices WHERE id = ?", (int(str(value)),))
    except (TypeError, ValueError):
        return ""
    return str(row["name"]) if row else ""


def _as_bool(value: Any) -> bool:
    """Coerce a form value to boolean."""
    if isinstance(value, bool):
        return value
    # Retain the Russian affirmative token for previously saved parameters.
    return str(value).strip().lower() in ("1", "true", "yes", "on", "да")


def _as_int(value: Any, default: int) -> int:
    """Coerce a form value to integer, using a default for invalid input."""
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _device_backup_dir(device: dict[str, Any]) -> Path:
    """Return the backup directory for a device, creating it if needed."""
    folder = settings.backup_dir / f"{device['id']}-{safe_filename(device['name'])}"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def _wait_for_file(mt: MikroTik, filename: str, attempts: int = 15, delay: float = 1.0) -> None:
    """Wait for a file to appear; RouterOS backup save is asynchronous."""
    import time

    for _ in range(attempts):
        for row in mt.list_files():
            if row.get("name") == filename:
                return
        time.sleep(delay)
    raise DeviceError(f"File {filename} did not appear on the device before the timeout")


def _record_backup(device: dict[str, Any], kind: str, path: Path, size: int, job_id: Any) -> None:
    """Insert the downloaded file into the backups table."""
    execute(
        "INSERT INTO backups (device_id, device_name, job_id, kind, filename, size, created_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (device["id"], device["name"], job_id, kind, str(path.relative_to(settings.backup_dir)), size, utcnow()),
    )


def _kb(size: int) -> str:
    """Format a file size in KiB for display in the result."""
    return f"{size / 1024:.1f} KiB"


def action_to_dict(action: Action) -> dict[str, Any]:
    """Serialize an action for templates and JSON responses."""
    return {
        "name": action.name,
        "label": action.label,
        "description": action.description,
        "icon": action.icon,
        "dangerous": action.dangerous,
        "serial": action.serial,
        "untested": action.untested,
        "params": [
            {
                "name": p.name,
                "label": p.label,
                "type": p.type,
                "required": p.required,
                "default": p.default,
                "placeholder": p.placeholder,
                "help": p.help,
                "options": p.options,
            }
            for p in action.params
        ],
    }


def actions_json() -> str:
    """Serialize all actions for browser-side form rendering."""
    return json.dumps([action_to_dict(a) for a in list_actions()], ensure_ascii=False)
