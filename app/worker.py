"""Background executor for bulk jobs.

The queue is intentionally simple and does not need Redis or Celery:

  * jobs and their items are stored in SQLite (jobs and job_items tables);
  * one dispatcher thread checks for pending jobs every second;
  * job items are distributed across a ThreadPoolExecutor (MAX_WORKERS);
  * progress is stored in the database and polled by the interface through HTMX.

Jobs survive page reloads, are visible to all administrators, and do not depend
on the lifetime of the HTTP request that created them.
"""

from __future__ import annotations

import json
import logging
import threading
import time  # noqa: F401 - used for pauses between batches
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from . import monitor, schedules, sessions
from .actions import get_action
from .config import settings
from .database import (
    cleanup_old_jobs,
    execute,
    execute_changes,
    execute_many,
    log_audit,
    query,
    query_one,
    save_device_info,
    save_device_update,
    utcnow,
)
from .mikrotik import DeviceError, MikroTik

log = logging.getLogger("tikpilot.worker")

# Wake the dispatcher as soon as a new job is queued.
_wakeup = threading.Event()
_stop = threading.Event()
_threads: list[threading.Thread] = []


# --------------------------------------------------------------- worker API
def notify() -> None:
    """Wake the dispatcher as soon as a job is queued."""
    _wakeup.set()


def start() -> None:
    """Start background threads during FastAPI startup."""
    if _threads:
        return
    _stop.clear()
    dispatcher = threading.Thread(target=_dispatch_loop, name="job-dispatcher", daemon=True)
    dispatcher.start()
    _threads.append(dispatcher)
    housekeeper = threading.Thread(target=_housekeeping_loop, name="housekeeper", daemon=True)
    housekeeper.start()
    _threads.append(housekeeper)
    planner = threading.Thread(target=_schedule_loop, name="backup-schedules", daemon=True)
    planner.start()
    _threads.append(planner)
    guard = threading.Thread(target=_rollback_loop, name="rollback-guard", daemon=True)
    guard.start()
    _threads.append(guard)
    watcher = threading.Thread(target=_alerts_loop, name="alerts", daemon=True)
    watcher.start()
    _threads.append(watcher)
    log.info("Background worker started (threads: %s)", settings.max_workers)


def stop() -> None:
    """Stop background threads during application shutdown."""
    _stop.set()
    _wakeup.set()
    for thread in _threads:
        thread.join(timeout=3)
    _threads.clear()


# ------------------------------------------------------------ job creation
def create_job(
    action_name: str,
    device_ids: list[int],
    params: dict[str, Any],
    username: str,
    scheduled_at: str | None = None,
    schedule_id: int | None = None,
) -> int:
    """
    Queue a bulk job.

    Return the job ID. Execution starts in the background.
    """
    action = get_action(action_name)
    if not device_ids:
        raise ValueError("No device was selected")

    placeholders = ",".join("?" * len(device_ids))
    devices = query(
        f"SELECT id, name, host FROM devices WHERE id IN ({placeholders}) AND enabled = 1 "
        "ORDER BY name COLLATE NOCASE",
        device_ids,
    )
    if not devices:
        raise ValueError("The selected devices were not found or are disabled")

    job_id = execute(
        "INSERT INTO jobs (action, action_label, params_json, username, status, total, "
        "scheduled_at, schedule_id, created_at) VALUES (?,?,?,?,'pending',?,?,?,?)",
        (
            action.name,
            action.label,
            json.dumps(params, ensure_ascii=False),
            username,
            len(devices),
            scheduled_at,
            schedule_id,
            utcnow(),
        ),
    )
    # Insert items in one batch; this is faster for jobs covering hundreds of devices.
    execute_many(
        "INSERT INTO job_items (job_id, device_id, device_name, device_host, status) "
        "VALUES (?,?,?,?, 'pending')",
        [(job_id, d["id"], d["name"], d["host"]) for d in devices],
    )
    notify()
    return job_id


def cancel_job(job_id: int) -> None:
    """
    Cancel a job.

    A running job is marked for cancellation. Devices already being processed
    finish their current operation; interrupting them mid-operation is riskier.
    Remaining devices are skipped.

    A job that has not started is closed immediately. Previously it was only
    marked for cancellation and stayed queued until its scheduled time.

    The `status='pending'` condition is part of the update to avoid a race:
    the dispatcher may start the job between a separate check and update.
    The database handles that atomically.
    """
    execute(
        "UPDATE jobs SET cancel_flag = 1 WHERE id = ? AND status IN ('pending','running')",
        (job_id,),
    )

    closed = execute_changes(
        "UPDATE jobs SET status='cancelled', finished_at=? WHERE id=? AND status='pending'",
        (utcnow(), job_id),
    )
    if closed:
        # No devices in this job have been processed.
        execute(
            "UPDATE job_items SET status='skipped', result='Job cancelled', "
            "finished_at=? WHERE job_id=? AND status='pending'",
            (utcnow(), job_id),
        )
        execute("UPDATE jobs SET done = total WHERE id = ?", (job_id,))


# ------------------------------------------------------------------- loops
def _dispatch_loop() -> None:
    """Find queued jobs and run them one at a time."""
    while not _stop.is_set():
        try:
            # Scheduled jobs wait until their start time. Maintenance is often
            # scheduled overnight, when sites have fewer active users.
            row = query_one(
                "SELECT id FROM jobs WHERE status = 'pending' "
                "AND (scheduled_at IS NULL OR scheduled_at <= datetime('now')) "
                "ORDER BY id LIMIT 1"
            )
            if row is None:
                _wakeup.wait(timeout=2.0)
                _wakeup.clear()
                continue
            _run_job(int(row["id"]))
        except Exception:  # noqa: BLE001 - the dispatcher must keep running
            log.exception("Job dispatcher error")
            time.sleep(2)


def _housekeeping_loop() -> None:
    """Prune old history and refresh the vendor database once an hour."""
    from . import vendors

    while not _stop.is_set():
        try:
            cleanup_old_jobs()
        except Exception:  # noqa: BLE001
            log.exception("History cleanup error")
        try:
            # IEEE registries change slowly, so this check is inexpensive.
            # Download only when the local database is more than a month old.
            vendors.refresh_if_stale()
        except Exception:  # noqa: BLE001
            log.exception("Vendor database refresh error")
        _stop.wait(timeout=3600)


def _alerts_loop() -> None:
    """
    Recalculate alert thresholds once a minute.

    Run this separately from device polling: a poll can spend time on dozens of
    devices, while alert duration is measured in minutes and should not drift
    because of a long queue. This calculation uses the database only.
    """
    # Import with an alias because this module has its own notify() function
    # for waking the job dispatcher.
    from . import alerts
    from . import notify as notifier

    while not _stop.is_set():
        try:
            alerts.evaluate()
        except Exception:  # noqa: BLE001
            log.exception("Alert threshold check failed")
        try:
            # Check panel disk space here too. If the disk fills, the whole
            # application can fail, so detect it early.
            alerts.check_panel_disk()
        except Exception:  # noqa: BLE001
            log.exception("Disk space check failed")
        try:
            # Send notifications in this thread after calculating thresholds;
            # keeping that order avoids unnecessary cross-thread coordination.
            notifier.dispatch()
        except Exception:  # noqa: BLE001
            log.exception("Notification delivery failed")
        try:
            # The heartbeat describes the panel itself, not the router fleet.
            notifier.heartbeat()
        except Exception:  # noqa: BLE001
            log.exception("Panel heartbeat failed")
        _stop.wait(timeout=60)


def _rollback_loop() -> None:
    """
    Close expired rollback safeguards once a minute.

    The panel cannot see the router perform a rollback because the connection
    is down at that moment. It does know the deadline, so it can record that no
    confirmation arrived instead of showing the safeguard as armed forever.
    """
    from . import rollback

    while not _stop.is_set():
        try:
            rollback.sweep()
        except Exception:  # noqa: BLE001
            log.exception("Rollback safeguard check failed")
        _stop.wait(timeout=60)


def _schedule_loop() -> None:
    """
    Check every thirty seconds whether a scheduled rule is due.

    Use a separate thread rather than the job dispatcher. A bulk fleet update
    can keep the dispatcher busy for hours and cause scheduled jobs to be
    missed.
    """
    while not _stop.is_set():
        try:
            run_due_schedules()
        except Exception:  # noqa: BLE001 - a schedule must not stop the thread
            log.exception("Backup scheduler error")
        _stop.wait(timeout=30)


def run_due_schedules(now: Any = None) -> list[int]:
    """
    Run all due rules and return their IDs.

    Calculate the next run time before starting work. If the panel restarts
    during a backup, the rule will not run twice.
    """
    started = []
    for row in query("SELECT * FROM backup_schedules WHERE enabled = 1"):
        if row["next_run_at"] is None:
            # No next-run time exists yet, for example after manual creation or
            # an application update. Calculate it and wait for the next run.
            execute(
                "UPDATE backup_schedules SET next_run_at = ? WHERE id = ?",
                (schedules.next_run(row["at_time"], schedules.parse_days(row["days"])), row["id"]),
            )
            continue

        if not schedules.is_due(row["next_run_at"], now):
            continue

        execute(
            "UPDATE backup_schedules SET next_run_at = ?, last_run_at = ? WHERE id = ?",
            (
                schedules.next_run(row["at_time"], schedules.parse_days(row["days"])),
                utcnow(),
                row["id"],
            ),
        )
        _run_schedule(dict(row))
        started.append(int(row["id"]))
    return started


def _run_schedule(rule: dict[str, Any]) -> None:
    """Run one rule: create a panel archive or queue a device backup job."""
    from . import panelbackup

    name = rule.get("name") or f"rule {rule['id']}"

    if rule["target"] == schedules.TARGET_PANEL:
        try:
            path = panelbackup.build()
            removed = panelbackup.prune(int(rule["keep"] or 0))
            result = "Panel archive %s; removed old copies: %d" % (path.name, removed)
        except Exception as exc:  # noqa: BLE001 - show the cause in the interface
            result = f"Error: {exc}"
        _schedule_result(rule["id"], result)
        log_audit("scheduler", "Panel archive on schedule", name, result)
        return

    where, params = "", []
    if rule["target"] == schedules.TARGET_GROUP and rule["group_id"]:
        where, params = " AND group_id = ?", [rule["group_id"]]

    devices = query(f"SELECT id FROM devices WHERE enabled = 1{where}", tuple(params))
    if not devices:
        _schedule_result(rule["id"], "no devices")
        return

    try:
        job_id = create_job(
            "backup",
            [int(d["id"]) for d in devices],
            {
                "do_binary": "1" if rule["do_binary"] else "",
                "do_export": "1" if rule["do_export"] else "",
                "show_sensitive": "1" if rule["do_export"] and rule["show_sensitive"] else "",
            },
            "scheduler",
            schedule_id=int(rule["id"]),
        )
    except ValueError as exc:
        _schedule_result(rule["id"], f"Error: {exc}")
        return

    _schedule_result(rule["id"], "Job %d, devices: %d" % (job_id, len(devices)))
    log_audit("scheduler", "Backup on schedule", name, f"job {job_id}")


def prune_backups(device_ids: list[int], keep: int) -> int:
    """
    Keep only the latest `keep` backups for each device and backup type.

    Count each type separately. Binary backups and text exports serve different
    purposes, so keeping the latest 14 files regardless of type could leave
    only seven of each or no exports at all.

    Delete each file along with its database row. A row without a file is worse
    than no row: someone may rely on the listed backup and discover it is
    missing when it is too late.
    """
    if keep <= 0 or not device_ids:
        return 0

    removed = 0
    marks = ",".join("?" * len(device_ids))
    rows = query(
        f"SELECT id, device_id, kind, filename FROM backups "
        f"WHERE device_id IN ({marks}) ORDER BY device_id, kind, id DESC",
        tuple(device_ids),
    )

    seen: dict[tuple[Any, Any], int] = {}
    for row in rows:
        key = (row["device_id"], row["kind"])
        seen[key] = seen.get(key, 0) + 1
        if seen[key] <= keep:
            continue

        path = (settings.backup_dir / row["filename"]).resolve()
        if str(path).startswith(str(settings.backup_dir.resolve())):
            path.unlink(missing_ok=True)
        execute("DELETE FROM backups WHERE id = ?", (row["id"],))
        removed += 1

    return removed


def _schedule_result(schedule_id: int, text: str) -> None:
    """Store the result of the rule's last run for display in the interface."""
    execute("UPDATE backup_schedules SET last_result = ? WHERE id = ?", (text, schedule_id))


def _run_job(job_id: int) -> None:
    """Run a whole job by distributing its devices across the worker pool."""
    job = query_one("SELECT * FROM jobs WHERE id = ?", (job_id,))
    if job is None:
        return

    execute("UPDATE jobs SET status='running', started_at=? WHERE id=?", (utcnow(), job_id))
    log.info("Job %s “%s”: started, %s devices (started by %s)",
             job_id, job["action_label"], job["total"], job["username"])

    try:
        action = get_action(job["action"])
    except ValueError as exc:
        execute(
            "UPDATE jobs SET status='done', finished_at=? WHERE id=?",
            (utcnow(), job_id),
        )
        execute(
            "UPDATE job_items SET status='error', result=? WHERE job_id=?",
            (str(exc), job_id),
        )
        return

    params = json.loads(job["params_json"] or "{}")
    params["_job_id"] = job_id
    # Some actions write audit entries on behalf of the user who started the job.
    params["_username"] = job["username"] or ""

    items = query("SELECT * FROM job_items WHERE job_id = ? ORDER BY id", (job_id,))

    # Actions can declare batch_size and batch_pause for operations such as
    # upgrades or reboots. Process devices in groups with a pause to allow
    # the operator time to stop the job.
    batch_size = _as_int(params.get("batch_size"), 0)
    batch_pause = _as_int(params.get("batch_pause"), 0)

    # Some actions must not run on multiple devices at once, even when all are
    # available. For example, simultaneous bandwidth tests to the same target
    # compete for its link and produce misleadingly low measurements. Such
    # actions declare serial and run one device at a time.
    if getattr(action, "serial", False):
        batch_size = 1
    batches = (
        [items[i:i + batch_size] for i in range(0, len(items), batch_size)]
        if batch_size > 0 else [items]
    )

    for index, batch in enumerate(batches):
        workers = max(1, min(settings.max_workers, len(batch)))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="tikpilot") as pool:
            list(pool.map(lambda item: _run_item(job_id, action, dict(item), params), batch))

        # Pause before the next batch, unless the job has been cancelled.
        is_last = index == len(batches) - 1
        if batch_pause > 0 and not is_last and not _is_cancelled(job_id):
            log.info("Job %s: batch %s/%s complete, pausing for %s s",
                     job_id, index + 1, len(batches), batch_pause)
            for _ in range(batch_pause):
                if _stop.is_set() or _is_cancelled(job_id):
                    break
                time.sleep(1)

    cancelled = query_one("SELECT cancel_flag FROM jobs WHERE id = ?", (job_id,))
    final_status = "cancelled" if cancelled and cancelled["cancel_flag"] else "done"
    totals = query_one(
        "SELECT ok_count, fail_count FROM jobs WHERE id = ?", (job_id,)) or {}
    log.info("Job %s “%s”: %s, %s succeeded, %s failed",
             job_id, job["action_label"],
             "cancelled" if final_status == "cancelled" else "completed",
             totals["ok_count"], totals["fail_count"])
    execute(
        "UPDATE jobs SET status=?, finished_at=? WHERE id=?",
        (final_status, utcnow(), job_id),
    )

    # Prune old copies immediately after creating new ones, so the number of
    # files on disk never exceeds the configured retention limit.
    if job["schedule_id"]:
        rule = query_one(
            "SELECT keep FROM backup_schedules WHERE id = ?", (job["schedule_id"],))
        if rule:
            removed = prune_backups(
                [int(i["device_id"]) for i in items if i["device_id"]], int(rule["keep"] or 0))
            if removed:
                log.info("Schedule %s: pruned %d old copies", job["schedule_id"], removed)


def _is_cancelled(job_id: int) -> bool:
    """Return whether cancellation has been requested for a job."""
    row = query_one("SELECT cancel_flag FROM jobs WHERE id = ?", (job_id,))
    return bool(row and row["cancel_flag"])


def _as_int(value: Any, default: int) -> int:
    """Convert a job parameter to an integer, falling back on invalid input."""
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _run_item(job_id: int, action, item: dict[str, Any], params: dict[str, Any]) -> None:
    """Run one device item within a job."""
    item_id = item["id"]

    # Check for cancellation before starting work.
    if _is_cancelled(job_id):
        execute(
            "UPDATE job_items SET status='skipped', result='Job cancelled', finished_at=? WHERE id=?",
            (utcnow(), item_id),
        )
        _bump(job_id, ok=False, skipped=True)
        return

    device = query_one("SELECT * FROM devices WHERE id = ?", (item["device_id"],))
    if device is None:
        _finish_item(job_id, item_id, "error", "The device was removed from the database")
        return

    device = dict(device)
    group = query_one("SELECT name FROM groups WHERE id = ?", (device.get("group_id"),))
    device["group_name"] = group["name"] if group else ""

    execute("UPDATE job_items SET status='running', started_at=? WHERE id=?", (utcnow(), item_id))

    status_text = "ok"
    connected = False
    try:
        # Reuse the pool's persistent session if the monitor already has one
        # open for this device.
        with sessions.pool.borrow(device) as mt:
            connected = True
            # Refresh cached state after a successful connection and pass it
            # through `device` so handlers do not need to poll again.
            device["_info"] = _refresh_device_cache(device["id"], mt)
            result = action.handler(mt, device, params)
    except DeviceError as exc:
        status_text = "error"
        result = str(exc)
        # Mark the device offline only if connecting failed. An operation
        # failure does not mean the device itself is unreachable.
        if not connected:
            _mark_offline(device["id"], result)
    except AttributeError as exc:
        # This usually means the server is running an old or mixed code version.
        log.error("Inconsistent application code while working with %s: %s", device["host"], exc)
        status_text = "error"
        result = (
            f"The application is running with inconsistent module versions ({exc}). "
            "Stop the server and restart it from the current installation. "
            "The path is shown in Settings > About."
        )
    except Exception as exc:  # noqa: BLE001 - one unexpected error must not stop the job
        log.exception("Unhandled error on device %s", device["host"])
        status_text = "error"
        result = f"Internal error: {exc}"
        if not connected:
            _mark_offline(device["id"], result)

    # Do not reuse a connection after an action that reboots the device.
    if getattr(action, "disrupts_connection", False):
        sessions.pool.drop(device["id"])

    # Save any new device information returned by the action, such as an
    # available RouterOS version.
    if device.get("_update"):
        _save_update_info(device["id"], device["_update"])
    if connected and device.get("_info"):
        _save_system_info(device["id"], device["_info"])

    _finish_item(job_id, item_id, status_text, result)


def _finish_item(job_id: int, item_id: int, status_text: str, result: str) -> None:
    """Store the device result and advance the job counters."""
    # The live console shows one line per device. Make errors more prominent
    # than successes because they are the lines operators need to find.
    item = query_one("SELECT device_name FROM job_items WHERE id = ?", (item_id,))
    name = item["device_name"] if item else "?"
    if status_text == "ok":
        log.info("%s: complete%s", name, f": {result}" if result else "")
    else:
        log.warning("%s: error, %s", name, result or "no details")

    execute(
        "UPDATE job_items SET status=?, result=?, finished_at=? WHERE id=?",
        (status_text, (result or "")[:8000], utcnow(), item_id),
    )
    _bump(job_id, ok=(status_text == "ok"))


def _bump(job_id: int, ok: bool, skipped: bool = False) -> None:
    """Increment the job progress counters."""
    if skipped:
        execute("UPDATE jobs SET done = done + 1 WHERE id = ?", (job_id,))
    elif ok:
        execute("UPDATE jobs SET done = done + 1, ok_count = ok_count + 1 WHERE id = ?", (job_id,))
    else:
        execute("UPDATE jobs SET done = done + 1, fail_count = fail_count + 1 WHERE id = ?", (job_id,))


# --------------------------------------------------------- state cache
def _refresh_device_cache(device_id: int, mt: MikroTik) -> dict[str, Any]:
    """Refresh the stored version, uptime, and model after a successful connection."""
    try:
        info = mt.system_info()
    except DeviceError:
        info = {}
    _save_system_info(device_id, info)
    return info


def _save_system_info(device_id: int, info: dict[str, Any]) -> None:
    """Store device information and mark the device as reachable."""
    save_device_info(device_id, info)
    _set_status(device_id, alive=True)


def _save_update_info(device_id: int, update: dict[str, str]) -> None:
    """Store the RouterOS update-check result."""
    save_device_update(device_id, update)


def _mark_offline(device_id: int, error: str) -> None:
    """
    Mark a device as unreachable.

    A job makes a full connection attempt, so a failure is sufficient evidence
    to mark the device unreachable. Do not apply the usual consecutive-miss
    threshold here.
    """
    _set_status(device_id, alive=False, error=error, threshold=1)


def _set_status(device_id: int, alive: bool, error: str = "", threshold: int | None = None) -> None:
    """Update status through the shared monitor logic and record the event."""
    row = query_one(
        "SELECT id, name, host, status, fail_streak, status_changed_at "
        "FROM devices WHERE id = ?",
        (device_id,),
    )
    if row is not None:
        monitor.apply_result(dict(row), alive=alive, error=error, threshold=threshold)
