"""Persistent RouterOS API sessions for monitoring.

The initial monitor checked availability by opening and immediately closing a
TCP connection to the API port. On low-end devices such as the hAP ac lite,
the accept queue is small, and a stream of short-lived connections can trigger:

    possible SYN flooding on tcp port 8728

Device logins are also recorded by the router. Logging in every minute across
dozens of sites can quickly fill its internal log.

Keep the connection open instead. Authenticate once, then run inexpensive
checks through the existing session. RouterOS does not log those commands and
no new TCP connection is needed.

Log in again only after the connection actually drops, for example when the
device reboots or the link fails.
"""

from __future__ import annotations

import logging
import socket
import threading
import time
from contextlib import contextmanager
from typing import Any

from .config import settings
from .crypto import decrypt
from .mikrotik import DeviceError, MikroTik

log = logging.getLogger("tikpilot.sessions")

# Read-only liveness check; returns one row and changes no device state.
PING_COMMAND = "/system/identity/print"


class SessionPool:
    """
    A set of open API sessions, one per device.

    Thread-safe: each device has its own lock, so concurrent checks never use
    the same socket at the same time.
    """

    def __init__(self) -> None:
        self._sessions: dict[int, MikroTik] = {}
        self._locks: dict[int, threading.Lock] = {}
        self._auth_backoff: dict[int, float] = {}
        self._guard = threading.Lock()
        self.logins = 0            # Number of authentications, for diagnostics.

    # ------------------------------------------------------------- utilities
    def _lock_for(self, device_id: int) -> threading.Lock:
        with self._guard:
            return self._locks.setdefault(device_id, threading.Lock())

    def size(self) -> int:
        """Return the number of currently open sessions."""
        with self._guard:
            return len(self._sessions)

    def drop(self, device_id: int) -> None:
        """
        Close a device session.

        Called when a device is edited or handed to a bulk operation, since the
        existing connection will no longer be valid.
        """
        with self._guard:
            session = self._sessions.pop(device_id, None)
            self._auth_backoff.pop(device_id, None)
        if session is not None:
            session.close()

    def close_all(self) -> None:
        """Close every session when the application stops."""
        with self._guard:
            sessions = list(self._sessions.values())
            self._sessions.clear()
            self._auth_backoff.clear()
        for session in sessions:
            session.close()
        if sessions:
            log.info("Closed sessions: %s", len(sessions))

    # -------------------------------------------------------------- checks
    def check(self, device: dict[str, Any]) -> tuple[bool | None, str]:
        """
        Quickly check whether a device responds through its open session.

        Open a new connection only if there is no session or the current one
        has failed.

        Return None instead of True or False if a bulk operation currently owns
        the session. Do not update the device status based on a skipped check.
        """
        lock = self._lock_for(device["id"])
        if not lock.acquire(timeout=settings.monitor_session_timeout):
            return None, "The session is busy with a job"
        try:
            session = self._sessions.get(device["id"])
            if session is not None:
                try:
                    session.cmd(PING_COMMAND)
                    return True, ""
                except DeviceError:
                    # The connection dropped; discard it and reconnect.
                    self._forget(device["id"])

            try:
                self._connect(device)
                return True, ""
            except DeviceError as exc:
                return False, str(exc)
        finally:
            lock.release()

    def poll(self, device: dict[str, Any]) -> tuple[bool | None, str, dict[str, Any]]:
        """
        Collect a full status snapshot: version, uptime, load, and architecture.

        Reuse the persistent session from the quick liveness check.
        """
        lock = self._lock_for(device["id"])
        if not lock.acquire(timeout=settings.monitor_session_timeout):
            return None, "The session is busy with a job", {}
        try:
            session = self._sessions.get(device["id"])
            if session is not None:
                try:
                    return True, "", session.system_info()
                except DeviceError:
                    self._forget(device["id"])

            try:
                session = self._connect(device)
                return True, "", session.system_info()
            except DeviceError as exc:
                return False, str(exc), {}
        finally:
            lock.release()

    # --------------------------------------------------------- session lease
    @contextmanager
    def borrow(self, device: dict[str, Any]):
        """
        Temporarily lend a session to a bulk operation.

        The operation uses the monitor's existing connection, avoiding another
        login and a burst of "user ... logged in" entries for every bulk action.

        The device is locked to the monitor during the operation; the monitor
        skips it while the lock is held.

        Keep a healthy connection in the pool after the operation. Remove a
        broken connection, for example when the device reboots.
        """
        device_id = device["id"]
        lock = self._lock_for(device_id)
        lock.acquire()
        session = None
        try:
            session = self._sessions.get(device_id)
            if session is None or not session.alive:
                if session is not None:
                    self._forget(device_id)
                session = self._connect(device)

            # Monitoring uses a short timeout, but commands such as /export and
            # /system/backup/save can take longer on large configurations.
            session.set_timeout(settings.api_timeout)
            yield session
        finally:
            if session is not None:
                if session.alive:
                    session.set_timeout(settings.monitor_session_timeout)
                else:
                    # The connection did not survive the operation.
                    self._forget(device_id)
            lock.release()

    # ------------------------------------------------------------ connection
    def _connect(self, device: dict[str, Any]) -> MikroTik:
        """
        Open a new session. This is the only place that authenticates.

        Back off after invalid credentials to avoid logging failed attempts on
        the device every minute.
        """
        device_id = device["id"]

        until = self._auth_backoff.get(device_id, 0.0)
        if until > time.monotonic():
            raise DeviceError(
                "Invalid username or password, retries are backed off. "
                "Fix the credentials on the device page."
            )

        session = MikroTik(device, decrypt(device["password_enc"]),
                           timeout=settings.monitor_session_timeout)
        try:
            session.open()
        except DeviceError as exc:
            message = str(exc).casefold()
            if "invalid username or password" in message or "non-ascii" in message:
                # Retry no more often than once per full polling cycle.
                self._auth_backoff[device_id] = time.monotonic() + settings.monitor_full_interval
            raise

        _enable_keepalive(session)

        with self._guard:
            self._sessions[device_id] = session
            self._auth_backoff.pop(device_id, None)
        self.logins += 1
        # A device login is rare and important. If this appears every minute,
        # the session is being dropped; make that visible in the panel log.
        log.info("Session opened for %s (%s)", device.get("name"), device.get("host"))
        return session

    def _forget(self, device_id: int) -> None:
        """Remove a failed session from the pool; the device lock is already held."""
        with self._guard:
            session = self._sessions.pop(device_id, None)
        if session is not None:
            session.close()


def _enable_keepalive(session: MikroTik) -> None:
    """
    Enable TCP keepalive on the session socket.

    Without keepalive, a silent link failure such as a dropped tunnel is
    detected only when the next command times out. Keepalive lets the system
    detect the failure sooner and report the device as unreachable.
    """
    try:
        sock = session.api.protocol.transport.sock  # type: ignore[union-attr]
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        # These options are not available on every platform; enable when present.
        for option, value in (
            ("TCP_KEEPIDLE", 30),
            ("TCP_KEEPINTVL", 10),
            ("TCP_KEEPCNT", 3),
        ):
            if hasattr(socket, option):
                sock.setsockopt(socket.IPPROTO_TCP, getattr(socket, option), value)
    except (AttributeError, OSError):
        pass


# One shared pool for the application.
pool = SessionPool()
