"""Thin wrapper around the RouterOS API (librouteros) and FTP file transfers.

This module contains the network logic for communicating with a device:
connecting, reading system information, running commands, uploading and
downloading scripts, and retrieving backups.

Methods raise DeviceError with a user-readable English message. The worker
stores the message in the operation result.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import time
from contextlib import contextmanager
from ftplib import FTP, all_errors as FTP_ERRORS
from pathlib import Path
from typing import Any, Iterable

from librouteros import connect
from librouteros.exceptions import LibRouterosError, MultiTrapError, TrapError

from . import wireguard, wireguard_clients
from .config import settings


class DeviceError(Exception):
    """An error communicating with a device, with a user-readable message."""


def _unsupported_routeros_command(exc: DeviceError) -> bool:
    """Recognize only explicit RouterOS traps for commands absent on this OS."""
    cause = exc.__cause__
    if not isinstance(cause, (TrapError, MultiTrapError)):
        return False
    message = str(cause).casefold()
    return any(marker in message for marker in (
        "no such command", "bad command name", "unknown command",
    ))


def _unsupported_routerboard_command(exc: DeviceError) -> bool:
    """Recognize RouterOS command rejection on hardware without RouterBOARD."""
    cause = exc.__cause__
    message = str(cause or exc).casefold()
    return _unsupported_routeros_command(exc) or "not a routerboard" in message


def _friendly(exc: Exception) -> str:
    """Convert common network exceptions into readable messages."""
    if isinstance(exc, socket.timeout):
        return "Connection timeout"
    if isinstance(exc, ConnectionRefusedError):
        return "Connection refused (is the API service off, or is the port different?)"
    if isinstance(exc, ConnectionResetError):
        # A common live-fleet failure that a bare "Errno 104" does not explain.
        # RouterOS accepts the connection, then immediately closes it if the
        # source address is not allowed by the service's address list.
        # The port still appears open externally: `nc -vz` completes the
        # handshake and reports success.
        #
        # This often happens after switching to a backup link: the route and
        # source address have changed, but the service's address list has not.
        return ("The router closed the connection right after it opened. "
                "This is usually the service address list: check "
                "/ip service print detail and whether the panel address is allowed")
    if isinstance(exc, socket.gaierror):
        return "Could not resolve the host name"
    if isinstance(exc, OSError) and getattr(exc, "errno", None) in (113, 101, 111):
        return "Host unreachable"
    if isinstance(exc, LibRouterosError):
        text = str(exc)
        lowered = text.lower()
        # Normalize common RouterOS responses into readable application errors.
        if "invalid user name or password" in lowered or "cannot log in" in lowered:
            return "Invalid username or password"
        if "not logged in" in lowered:
            return "Session is not authorised (check the api policy on the user)"
        if "no permissions" in lowered or "not enough permissions" in lowered:
            return f"The user lacks permissions: {text}"
        if isinstance(exc, (TrapError, MultiTrapError)):
            return f"RouterOS rejected the command: {text}"
        return f"API error: {text}"
    return f"{type(exc).__name__}: {exc}"


class MikroTik:
    """
    Connect to one device.

    Use it as a context manager:

        with MikroTik(device) as mt:
            info = mt.system_info()
    """

    def __init__(self, device: dict[str, Any], password: str, timeout: int | None = None) -> None:
        self.device = device
        self.host: str = device["host"]
        self.port: int = int(device.get("api_port") or 8728)
        self.ftp_port: int = int(device.get("ftp_port") or 21)
        self.username: str = device["username"]
        self.password: str = password
        self.use_ssl: bool = bool(device.get("use_ssl"))
        self.timeout: int = timeout or settings.api_timeout
        self.api = None
        # Reset this when an error is network-related rather than a RouterOS
        # command rejection. The session pool uses it to decide whether the
        # connection can be reused.
        self.alive: bool = False

    # ------------------------------------------------------------- lifecycle
    def __enter__(self) -> "MikroTik":
        self.open()
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def open(self) -> None:
        """Connect and authenticate."""
        # RouterOS accepts only ASCII usernames and passwords. Check this first
        # so librouteros does not fail with an opaque UnicodeEncodeError.
        for value, label in ((self.username, "Username"), (self.password, "Password")):
            if not value.isascii():
                raise DeviceError(
                    f"{label} contains non-ASCII characters, which RouterOS does not accept. "
                    "Use ASCII letters, digits, and punctuation."
                )

        kwargs: dict[str, Any] = {"port": self.port, "timeout": self.timeout}
        if self.use_ssl:
            # MikroTik api-ssl certificates are self-signed by default, so
            # disable certificate verification while keeping transport encryption.
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_ciphers("ADH:@SECLEVEL=0")
            kwargs["ssl_wrapper"] = ctx.wrap_socket
        try:
            self.api = connect(
                host=self.host,
                username=self.username,
                password=self.password,
                # librouteros defaults to ASCII, but RouterOS accepts UTF-8.
                # Without this, non-ASCII comments or script names raise
                # UnicodeEncodeError.
                encoding="utf-8",
                **kwargs,
            )
        except Exception as exc:  # noqa: BLE001 - normalize errors for callers
            self.alive = False
            raise DeviceError(_friendly(exc)) from exc
        self.alive = True

    def close(self) -> None:
        """Close the connection without propagating exceptions."""
        try:
            if self.api is not None:
                self.api.close()
        except Exception:  # noqa: BLE001
            pass
        finally:
            self.api = None
            self.alive = False

    # ------------------------------------------------------------- timeouts
    def set_timeout(self, seconds: int) -> None:
        """
        Change the timeout on an already-open connection.

        Updating the object field alone is insufficient because the socket's
        timeout is set when the connection is opened.
        """
        self.timeout = seconds
        try:
            self.api.protocol.transport.sock.settimeout(seconds)  # type: ignore[union-attr]
        except (AttributeError, OSError):
            pass

    @contextmanager
    def extended_timeout(self, seconds: int):
        """
        Temporarily extend the timeout for commands that are known to take time.

        For example, /system/script/run does not return until the script
        finishes. A backup or configuration export can take minutes, much
        longer than the usual ten-second timeout.
        """
        previous = self.timeout
        self.set_timeout(max(seconds, previous))
        try:
            yield
        finally:
            self.set_timeout(previous)

    # --------------------------------------------------------------- primitives
    def cmd(self, command: str, **kwargs: Any) -> list[dict[str, Any]]:
        """
        Run an API command and return a list of response dictionaries.

        Examples: mt.cmd('/ip/address/print')
                  mt.cmd('/system/script/run', **{'.id': '*1'})
        """
        try:
            return list(self.api(command, **kwargs))
        except (TrapError, MultiTrapError) as exc:
            # RouterOS rejected the command, but the connection is still alive.
            #
            # MultiTrapError represents the same rejection with two traps
            # instead of one. In librouteros it inherits from ProtocolError,
            # not TrapError. Before it was handled separately, an ordinary
            # "no such command or directory" on a device without sensors was
            # treated as a network failure: the session was discarded and,
            # since version 1.49, the inventory scan stopped entirely.
            raise DeviceError(_friendly(exc)) from exc
        except socket.timeout as exc:
            # The connection succeeded, but the command response timed out.
            # Do not report this as a connection timeout; the cause is different.
            self.alive = False
            raise DeviceError(
                f"The device did not answer {command} within {self.timeout} s. "
                "The command itself is most likely still running on the device."
            ) from exc
        except Exception as exc:  # noqa: BLE001
            # A network error means this connection can no longer be reused.
            self.alive = False
            raise DeviceError(_friendly(exc)) from exc

    def cmd_fire_and_forget(self, command: str, **kwargs: Any) -> None:
        """
        Run a command that may disconnect the device, such as /system/reboot.
        In this case, a disconnection is expected.
        """
        try:
            list(self.api(command, **kwargs))
        except (TrapError, MultiTrapError) as exc:
            raise DeviceError(_friendly(exc)) from exc
        except Exception:  # noqa: BLE001 - a disconnect is expected here
            self.alive = False

    # ------------------------------------------------------------ information
    def system_info(self) -> dict[str, Any]:
        """Collect version, health, firmware and network data for verification."""
        info: dict[str, str] = {}
        res = self.cmd("/system/resource/print")
        if res:
            r = res[0]
            info["ros_version"] = str(r.get("version", ""))
            info["uptime"] = str(r.get("uptime", ""))
            info["board_name"] = str(r.get("board-name", ""))
            info["cpu_load"] = str(r.get("cpu-load", ""))
            info["free_memory"] = _human_bytes(r.get("free-memory"))
            info["architecture"] = str(r.get("architecture-name", ""))
            info["free_space"] = _human_bytes(r.get("free-hdd-space"))
            info["free_space_bytes"] = str(r.get("free-hdd-space", "") or "")
            info["free_memory_bytes"] = str(r.get("free-memory", "") or "")
            # Free memory needs the board's total memory for context: 11 MiB
            # is a third of a 32 MiB hAP lite, but negligible on a CCR with 1 GiB.
            info["total_memory_bytes"] = str(r.get("total-memory", "") or "")
            # The same applies to disk space: 2 MiB free on a board with 16 MiB
            # of flash can block an update, while it is insignificant on a
            # device with 128 MiB.
            info["total_space_bytes"] = str(r.get("total-hdd-space", "") or "")
        try:
            ident = self.cmd("/system/identity/print")
            if ident:
                info["identity"] = str(ident[0].get("name", ""))
        except DeviceError:
            info["identity"] = ""
        try:
            routerboard = self.routerboard_info()
        except DeviceError as exc:
            if not _unsupported_routerboard_command(exc):
                raise
            routerboard = {}
        info["current_firmware"] = str(routerboard.get("current-firmware") or "")
        info["upgrade_firmware"] = str(routerboard.get("upgrade-firmware") or "")

        addresses = self.cmd("/ip/address/print")
        info["ip_addresses"] = []
        for row in addresses:
            if wireguard.is_on(row.get("disabled")) or wireguard.is_on(row.get("invalid")):
                continue
            address = str(row.get("address") or "").strip()
            try:
                ipaddress.ip_interface(address)
            except ValueError:
                continue
            info["ip_addresses"].append({
                "address": address,
                "interface": str(row.get("interface") or ""),
            })

        try:
            interfaces = self.cmd("/interface/wireguard/print")
        except DeviceError as exc:
            if not _unsupported_routeros_command(exc):
                raise
            interfaces = []
        active_interfaces = {
            str(row.get("name") or "")
            for row in interfaces
            if wireguard_clients.is_active_interface(row)
        }
        peers: list[dict[str, Any]] = []
        if active_interfaces:
            try:
                rows = self.cmd("/interface/wireguard/peers/print")
            except DeviceError as exc:
                if not _unsupported_routeros_command(exc):
                    raise
                rows = []
            for row in rows:
                interface = str(row.get("interface") or "")
                disabled = wireguard.is_on(row.get("disabled"))
                assigned_ip = wireguard_clients.peer_ip(row)
                if interface not in active_interfaces or not assigned_ip:
                    continue
                peers.append({
                    "peer_id": str(row.get(".id") or ""),
                    "peer_name": str(row.get("name") or assigned_ip),
                    "interface": interface,
                    "assigned_ip": assigned_ip,
                    "disabled": disabled,
                    "connected": wireguard_clients.is_connected(
                        str(row.get("last-handshake") or ""), disabled),
                })
        info["wireguard_peers"] = peers
        return info

    # ------------------------------------------------------- RouterOS updates
    def update_info(self, set_channel: str = "", wait: int = 25) -> dict[str, str]:
        """
        Check whether a RouterOS update is available.

        The device contacts MikroTik servers itself, so the result is not
        immediate. Poll /system/package/update/print until the status is no
        longer "finding out latest version...".

        :param set_channel: update channel to select before checking, if provided.
        :returns: Mapping with channel, installed-version, latest-version, and status.
        """
        if set_channel:
            self.cmd("/system/package/update/set", **{"channel": set_channel})

        try:
            self.cmd("/system/package/update/check-for-updates")
        except DeviceError:
            # Some versions return a trap even though the check has started.
            pass

        row: dict[str, Any] = {}
        deadline = time.monotonic() + max(wait, 1)
        while time.monotonic() < deadline:
            rows = self.cmd("/system/package/update/print")
            if rows:
                row = rows[0]
                status = str(row.get("status", "")).lower()
                if status and "finding out" not in status and "checking" not in status:
                    break
            time.sleep(1.5)

        return {k: str(v) for k, v in row.items()}

    def download_update(self, timeout: int = 1800, poll_interval: int | None = None) -> str:
        """
        Download an update to the device without rebooting it.

        This matters on slow links. The install command downloads packages and
        immediately reboots, so the reboot time is unpredictable and a download
        can take minutes. Separating download from installation keeps the
        device online and lets it continue running its previous version if the
        download fails.

        Return the final status reported by the device.

        :raises DeviceError: if the download fails or does not finish in time.
        """
        if poll_interval is None:
            poll_interval = settings.update_poll_interval

        self.cmd("/system/package/update/download")

        deadline = time.monotonic() + max(timeout, poll_interval)
        last_status = ""
        while time.monotonic() < deadline:
            rows = self.cmd("/system/package/update/print")
            last_status = str(rows[0].get("status", "")) if rows else ""
            lowered = last_status.lower()

            if "error" in lowered or "fail" in lowered:
                raise DeviceError(_download_error(last_status))
            # RouterOS reports success with text such as
            # "Downloaded, please reboot for changes to take effect!"
            if "reboot" in lowered or "downloaded" in lowered:
                return last_status
            time.sleep(poll_interval)

        raise DeviceError(
            f"The update did not finish downloading within {timeout} s "
            f"(last status: {last_status or 'no answer'}). "
            "The device is still on its previous version. Try increasing the "
            "download timeout or updating this site separately."
        )

    # ------------------------------------------------------- link checks
    def ping(self, address: str, count: int = 5, timeout: int | None = None) -> dict[str, Any]:
        """
        Ping an address from the device itself.

        This distinction matters: a ping from the server checks only the link
        to the site, while a ping from the site checks its own upstream link.
        This can reveal link degradation before the site goes offline.

        Return a mapping with sent, received, loss (percent), and
        rtt_min/avg/max (milliseconds).

        RouterOS responds only after sending all packets, so the command timeout
        is extended while the ping runs.
        """
        wait = timeout or (count + 8)
        with self.extended_timeout(wait):
            rows = self.cmd("/ping", **{"address": address, "count": str(count)})

        result: dict[str, Any] = {
            "sent": 0, "received": 0, "loss": None,
            "rtt_min": None, "rtt_avg": None, "rtt_max": None,
        }
        if not rows:
            return result

        # RouterOS puts the summary in the last row. Calculate it if absent.
        summary = rows[-1]
        result["sent"] = _to_int(summary.get("sent"), len(rows))
        result["received"] = _to_int(summary.get("received"), _count_replies(rows))
        result["rtt_min"] = _parse_rtt(summary.get("min-rtt"))
        result["rtt_avg"] = _parse_rtt(summary.get("avg-rtt"))
        result["rtt_max"] = _parse_rtt(summary.get("max-rtt"))

        if summary.get("packet-loss") is not None:
            result["loss"] = _to_float(summary.get("packet-loss"))
        elif result["sent"]:
            result["loss"] = round(100.0 * (result["sent"] - result["received"]) / result["sent"], 1)

        # Some versions omit the summary, so derive timings from individual replies.
        if result["rtt_avg"] is None:
            times = [t for t in (_parse_rtt(r.get("time")) for r in rows) if t is not None]
            if times:
                result["rtt_min"] = min(times)
                result["rtt_avg"] = round(sum(times) / len(times), 2)
                result["rtt_max"] = max(times)

        return result

    def default_gateway(self) -> str:
        """
        Find the default gateway, which is useful to ping from every site.

        Select the active 0.0.0.0/0 route with the lowest distance. Sites with a
        backup link can have multiple routes, and the backup is usually inactive.

        If the gateway is an interface name, which is common for tunnels, return
        an empty string because pinging an interface name is not useful.
        """
        try:
            routes = self.cmd("/ip/route/print")
        except DeviceError:
            return ""

        candidates: list[tuple[int, str]] = []
        for row in routes:
            if str(row.get("dst-address", "")) != "0.0.0.0/0":
                continue
            if str(row.get("disabled", "false")).lower() == "true":
                continue
            # An inactive route carries no traffic, so its gateway is irrelevant.
            if str(row.get("active", "true")).lower() == "false":
                continue

            gateway = str(row.get("gateway", "")).split(",")[0].strip()
            # Accept addresses only, not interface names.
            if not gateway or not re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]+", gateway):
                continue
            candidates.append((_to_int(row.get("distance"), 1), gateway))

        if not candidates:
            return ""
        candidates.sort(key=lambda item: item[0])
        return candidates[0][1]

    def routerboard_info(self) -> dict[str, str]:
        """Return current and available RouterBOOT versions."""
        rows = self.cmd("/system/routerboard/print")
        return {k: str(v or "") for k, v in rows[0].items()} if rows else {}

    def port_open(self, timeout: int = 3) -> bool:
        """Check whether the API port responds; used to track device reboots."""
        try:
            with socket.create_connection((self.host, self.port), timeout=timeout):
                return True
        except OSError:
            return False

    def wait_until_down(self, timeout: int = 240, probe_interval: int | None = None) -> int:
        """
        Wait until the device actually begins rebooting.

        Without this step, a slow link can be misleading: RouterOS may spend
        minutes downloading packages while still responding normally. Waiting
        for it to return too early can mistake the still-online device for a
        failed update.

        Return the number of seconds until the connection drops.

        :raises DeviceError: if the device never begins rebooting.
        """
        if probe_interval is None:
            probe_interval = max(1, settings.reboot_probe_interval // 2)

        self.close()
        started = time.monotonic()
        deadline = started + timeout
        while time.monotonic() < deadline:
            if not self.port_open(timeout=3):
                return int(time.monotonic() - started)
            time.sleep(probe_interval)

        raise DeviceError(
            f"The device did not start rebooting within {timeout} s. "
            "The reboot command may have failed or RouterOS may have deferred it."
        )

    def wait_until_back(self, timeout: int = 420, probe_interval: int | None = None,
                        initial_delay: int | None = None) -> int:
        """
        Wait for the device to reboot and respond again.

        Close the connection, then make repeated short connection attempts.
        Return the number of seconds spent waiting.

        Delays are configured with REBOOT_INITIAL_DELAY and
        REBOOT_PROBE_INTERVAL. Defaults account for hardware that takes over a
        minute to reboot.

        :raises DeviceError: if the device does not return in time.
        """
        if probe_interval is None:
            probe_interval = settings.reboot_probe_interval
        if initial_delay is None:
            initial_delay = settings.reboot_initial_delay

        self.close()
        started = time.monotonic()
        time.sleep(initial_delay)          # Give the device time to start rebooting.

        # Use a short timeout while waiting so connection attempts can be frequent.
        original_timeout, self.timeout = self.timeout, min(self.timeout, 5)
        last_error = "no answer"
        try:
            deadline = started + timeout
            while time.monotonic() < deadline:
                try:
                    self.open()
                    return int(time.monotonic() - started)
                except DeviceError as exc:
                    last_error = str(exc)
                    time.sleep(probe_interval)
        finally:
            self.timeout = original_timeout

        raise DeviceError(
            f"The device did not come back after the reboot within {timeout} s "
            f"(last error: {last_error}). Monitoring will keep watching it. "
            "If the site comes back later, it will appear in its availability history."
        )

    # -------------------------------------------------------------- scripts
    def list_scripts(self) -> list[dict[str, Any]]:
        """List scripts on the device."""
        return self.cmd("/system/script/print")

    def find_script_id(self, name: str) -> str | None:
        """Find a script ID by name."""
        for row in self.list_scripts():
            if row.get("name") == name:
                return str(row.get(".id"))
        return None

    def run_script_by_name(self, name: str, wait_seconds: int = 120) -> str:
        """
        Run an existing script on the device by name.

        RouterOS does not return until the script finishes, so extend the
        timeout to wait_seconds while it runs.
        """
        script_id = self.find_script_id(name)
        if script_id is None:
            raise DeviceError(f"Script “{name}” was not found on the device")
        with self.extended_timeout(wait_seconds):
            self.cmd("/system/script/run", **{".id": script_id})
        return f"Script “{name}” executed"

    def remove_named(self, name: str, kind: str = "script") -> int:
        """
        Remove scripts or schedulers with the given name from the device.

        Return the number of removed entries. Zero is not an error: the operation
        runs across a group of devices, and some may not have a matching entry.
        Reporting each missing entry would obscure actual failures.

        RouterOS allows duplicate names, so remove every match, not just the first.
        """
        path = "/system/scheduler" if kind == "scheduler" else "/system/script"
        rows = self.cmd(f"{path}/print")
        ids = [str(row.get(".id")) for row in rows if row.get("name") == name]
        for item_id in ids:
            self.cmd(f"{path}/remove", **{".id": item_id})
        return len(ids)

    def upload_script(self, name: str, source: str, policy: str = "read,write,policy,test,ftp,reboot") -> str:
        """
        Create or replace a script on the device.

        If a script with this name already exists, replace its source.
        """
        existing = self.find_script_id(name)
        if existing:
            self.cmd("/system/script/set", **{".id": existing, "source": source, "policy": policy})
            return f"Script “{name}” updated"
        self.cmd("/system/script/add", **{"name": name, "source": source, "policy": policy})
        return f"Script “{name}” uploaded"

    def run_source(self, source: str, keep_name: str | None = None,
        wait_seconds: int = 120) -> str:
        """
        Run arbitrary script source.

        The RouterOS API cannot execute a string directly, so create a temporary
        script, run it, and remove it unless the caller asked to keep it.
        """
        name = keep_name or f"tikpilot-tmp-{_rand_suffix()}"
        temporary = keep_name is None
        self.upload_script(name, source)
        try:
            script_id = self.find_script_id(name)
            with self.extended_timeout(wait_seconds):
                self.cmd("/system/script/run", **{".id": script_id})
        finally:
            if temporary:
                try:
                    sid = self.find_script_id(name)
                    if sid:
                        self.cmd("/system/script/remove", **{".id": sid})
                except DeviceError:
                    pass
        return "Script executed"

    # --------------------------------------------------------------- files
    def list_files(self) -> list[dict[str, Any]]:
        """List files on the device."""
        return self.cmd("/file/print")

    def remove_file(self, filename: str) -> None:
        """Remove a file from the device, ignoring errors."""
        try:
            for row in self.cmd("/file/print"):
                if row.get("name") == filename:
                    self.cmd("/file/remove", **{".id": str(row.get(".id"))})
                    return
        except DeviceError:
            pass

    # ------------------------------------------------------- bandwidth test
    def bandwidth_server(self) -> dict[str, Any]:
        """
        Return the built-in bandwidth-test server settings.

        These settings let us restore the server to its previous state. It is
        not enabled by default on every device or RouterOS version, and leaving
        it enabled after a test would let anyone with the login consume the link.
        """
        rows = self.cmd("/tool/bandwidth-server/print")
        return dict(rows[0]) if rows else {}

    def set_bandwidth_server(self, enabled: bool, authenticate: bool = True) -> None:
        """Enable or disable the bandwidth-test server."""
        self.cmd(
            "/tool/bandwidth-server/set",
            **{
                "enabled": "yes" if enabled else "no",
                "authenticate": "yes" if authenticate else "no",
            },
        )

    def bandwidth_test(self, address: str, duration: int = 10,
                       direction: str = "receive", user: str = "",
                       password: str = "", protocol: str = "tcp",
        limit_mbps: int = 0) -> dict[str, Any]:
        """
        Measure bandwidth from this device to the specified address.

        As with pinging from a site, the server-to-site link and the site's own
        link are different. Measure from the endpoint whose bandwidth matters.

        The `receive` direction means the target sends and this device receives,
        measuring download speed at the site. This is the common case when users
        report that pages load slowly at a checkout.

        Return a mapping with rx and tx (average bits per second), lost,
        duration, and status. Some values may be absent if RouterOS stops the
        test immediately.
        """
        seconds = max(1, min(60, int(duration)))
        params: dict[str, str] = {
            "address": address,
            "duration": f"{seconds}s",
            "direction": direction,
            "protocol": protocol,
        }
        if user:
            params["user"] = user
            params["password"] = password
        if limit_mbps:
            # Apply the limit to both sides because the sending side depends on
            # direction; RouterOS ignores the unused parameter.
            rate = str(int(limit_mbps) * 1_000_000)
            params["local-tx-speed"] = rate
            params["remote-tx-speed"] = rate

        # The command returns only when the test ends; allow extra time for
        # connection setup and the response.
        with self.extended_timeout(seconds + 20):
            rows = self.cmd("/tool/bandwidth-test", **params)

        if not rows:
            return {"rx": None, "tx": None, "lost": None,
                    "duration": seconds, "status": ""}

        # RouterOS sends intermediate rows every second and the result last.
        # Prefer the last row marked "done"; otherwise report the latest result
        # available if the test was interrupted.
        final = rows[-1]
        for row in reversed(rows):
            if "done" in str(row.get("status") or ""):
                final = row
                break

        return {
            "rx": _to_float(final.get("rx-total-average")),
            "tx": _to_float(final.get("tx-total-average")),
            "lost": _to_int(final.get("lost-packets"), 0),
            "duration": final.get("duration") or f"{seconds}s",
            "status": str(final.get("status") or ""),
        }

    def download_via_ftp(self, remote_name: str, local_path: Path) -> int:
        """
        Download a file from the device using its built-in FTP server.

        Return the downloaded file size in bytes.
        """
        try:
            ftp = FTP()
            ftp.connect(self.host, self.ftp_port, timeout=settings.ftp_timeout)
            ftp.login(self.username, self.password)
            ftp.set_pasv(True)
            local_path.parent.mkdir(parents=True, exist_ok=True)
            with local_path.open("wb") as fh:
                ftp.retrbinary(f"RETR {remote_name}", fh.write)
            try:
                ftp.quit()
            except Exception:  # noqa: BLE001
                ftp.close()
        except FTP_ERRORS as exc:
            raise DeviceError(f"FTP: could not download {remote_name} ({exc})") from exc
        except OSError as exc:
            raise DeviceError(f"FTP: {_friendly(exc)}") from exc
        return local_path.stat().st_size


# ------------------------------------------------------------------ helpers
def _human_bytes(value: Any) -> str:
    """Format bytes as a human-readable IEC unit."""
    try:
        num = float(value)
    except (TypeError, ValueError):
        return ""
    for unit in ("B", "KiB", "MiB", "GiB"):
        if num < 1024:
            return f"{num:.1f} {unit}"
        num /= 1024
    return f"{num:.1f} TiB"


def _rand_suffix(length: int = 8) -> str:
    """Generate a random suffix for temporary object names."""
    import secrets

    return secrets.token_hex(length // 2)


def _download_error(status: str) -> str:
    """
    Turn a RouterOS download error into an actionable message.

    Handle low storage separately. Devices with 16 MiB of flash, such as the
    hAP lite and hAP ac lite, may have less than two megabytes free after
    installation, which is not enough for an update package. The device reports
    the exact status; add practical recovery options to it.
    """
    text = f"Update download failed: {status}"
    lowered = status.lower()
    if "space" in lowered or "disk" in lowered:
        text += (
            ". Not enough flash space. Delete unnecessary files from the device "
            "(old .npk files and backups in /file), install individual packages "
            "from the Extra packages bundle, or use netinstall."
        )
    return text


# ------------------------------------------------------------ response parsing
def _parse_rtt(value: Any) -> float | None:
    """
    Convert a RouterOS response time to milliseconds.

    Supported formats include "1ms", "1ms500us", "980us", and "12s".
    """
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None

    # A plain number is interpreted as milliseconds.
    try:
        return round(float(text), 2)
    except ValueError:
        pass

    units = {"us": 0.001, "ms": 1.0, "s": 1000.0, "m": 60000.0}
    total = 0.0
    found = False
    for number, unit in re.findall(r"(\d+(?:\.\d+)?)(us|ms|s|m)", text):
        total += float(number) * units[unit]
        found = True
    return round(total, 2) if found else None


def _to_int(value: Any, default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _to_float(value: Any) -> float | None:
    try:
        return round(float(str(value).strip().rstrip("%")), 1)
    except (TypeError, ValueError):
        return None


def _count_replies(rows: list[dict[str, Any]]) -> int:
    """Count successful replies; failed packets have no response time."""
    return sum(1 for r in rows if r.get("time") and not str(r.get("status", "")).strip())


# --------------------------------------------------------------- RouterOS versions
def parse_version(value: Any) -> tuple[int, ...]:
    """
    Parse a RouterOS version into a tuple of numbers for comparison.

        "7.23.1 (stable)" -> (7, 23, 1)
        "7.21.5"          -> (7, 21, 5)
        "7.24beta3"       -> (7, 24)

    Discard channel labels in parentheses and alphabetic suffixes. An empty
    string produces an empty tuple and is treated as an unknown version.
    """
    text = re.sub(r"\s*\(.*?\)\s*", "", str(value or "")).strip()
    parts: list[int] = []
    for chunk in text.split("."):
        match = re.match(r"(\d+)", chunk)
        if match is None:
            break
        parts.append(int(match.group(1)))
    return tuple(parts)


def compare_versions(left: Any, right: Any) -> int | None:
    """
    Compare two RouterOS versions.

    Return -1, 0, or 1, or None if either version cannot be parsed. Versions
    must not be compared as strings: lexically, "7.9" is greater than "7.21",
    but numerically it is lower.
    """
    a, b = parse_version(left), parse_version(right)
    if not a or not b:
        return None
    # Pad with zeroes so 7.23 and 7.23.0 compare as equal.
    length = max(len(a), len(b))
    a += (0,) * (length - len(a))
    b += (0,) * (length - len(b))
    return (a > b) - (a < b)


def is_newer(candidate: Any, current: Any) -> bool:
    """Return whether candidate is newer than current."""
    return compare_versions(candidate, current) == 1


SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def safe_filename(value: str) -> str:
    """Convert an arbitrary string to a safe filename."""
    cleaned = SAFE_FILENAME_RE.sub("_", value).strip("._-")
    return cleaned or "device"


def flatten_rows(rows: Iterable[dict[str, Any]], limit: int = 40) -> str:
    """
    Format an API response as readable text for an operation result.

    Truncate long responses to keep operation history bounded.
    """
    rows = list(rows)
    out: list[str] = []
    for row in rows[:limit]:
        parts = [f"{k}={v}" for k, v in row.items() if not k.startswith("!")]
        out.append("; ".join(parts))
    if len(rows) > limit:
        out.append(f"... and {len(rows) - limit} more rows")
    return "\n".join(out) if out else "(empty response)"
