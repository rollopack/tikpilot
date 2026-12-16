"""
Ходовые настройки: те, что правятся из панели, а не из `.env`.

Зачем
-----

Поменять интервал опроса или срок хранения логов проще всего тогда, когда
ты уже смотришь на панель и видишь, что тебе не нравится. Вместо этого
приходилось идти на сервер, править `.env` и перезапускать службу, а
в Docker ещё и вспоминать, где этот файл лежит внутри контейнера.

Здесь собраны только те настройки, которые можно менять на ходу и которые
меняют реже, чем хотелось бы, именно из-за неудобства. Всё остальное
остаётся в `.env` намеренно:

* **ключи и пути** (`SECRET_KEY`, `FERNET_KEY`, `DATA_DIR`, `HOST`, `PORT`)
  нужны раньше, чем появляется база, из которой их можно было бы прочитать;
* **периметр** (`ADMIN_NETWORKS`, `TRUSTED_PROXIES`, `COOKIE_SECURE`)
  не должен меняться из самой панели: если в неё кто-то вошёл, он не должен
  иметь возможности раздвинуть её границы;
* **порты syslog** требуют пересоздания сокета, то есть всё равно
  перезапуска.

Как устроено
------------

Значение из `.env` (или умолчание в коде) остаётся отправной точкой, оно
запоминается при старте. Сохранённое в панели кладётся в таблицу
`panel_settings` и накладывается поверх при запуске и сразу после
сохранения. Поэтому изменение действует немедленно: и монитор, и уборка
старых записей читают `settings.*` каждый раз, а не запоминают значение.

Сброс возвращает то, что написано в `.env`: строка из таблицы удаляется,
и панель снова слушается файла.
"""

from __future__ import annotations

import logging
from typing import Any, Callable, NamedTuple

from .config import settings

log = logging.getLogger("tikpilot.prefs")


class Field(NamedTuple):
    """Одна настройка: где живёт, как выглядит и что в ней допустимо."""

    key: str                    # имя в `.env` и в таблице
    attr: str                   # имя поля в объекте настроек
    kind: str                   # int | bool | list | text
    group: str                  # раздел формы
    label: str
    hint: str
    low: int = 0                # границы для чисел
    high: int = 0


FIELDS: tuple[Field, ...] = (
    Field("MONITOR_INTERVAL", "monitor_interval", "int", "Monitoring",
          "Availability check, seconds",
          "How often the panel knocks on each site. Less often means less load on a weak link, more often means an outage shows up sooner.",
          10, 3600),
    Field("MONITOR_FULL_INTERVAL", "monitor_full_interval", "int", "Monitoring",
          "Full poll, seconds",
          "How often, on top of the reachability check, the version, uptime, clients and the rest of the site details are collected.",
          60, 86400),
    Field("MONITOR_FAIL_THRESHOLD", "monitor_fail_threshold", "int", "Monitoring",
          "Misses in a row before \"offline\"",
          "Flap protection: one lost probe on a bad link should not turn into an outage for the site.",
          1, 10),
    Field("MONITOR_MIN_OUTAGE", "monitor_min_outage", "int", "Monitoring",
          "Ignore outages shorter than, seconds",
          "Dips shorter than this stay out of the reports and the history. 0 means record all of them.",
          0, 86400),
    Field("MONITOR_SESSION_TIMEOUT", "monitor_session_timeout", "int", "Monitoring",
          "Wait for the site to answer, seconds",
          "How long the panel waits for the connection and the API answer. On a link with high latency and loss eight seconds can be too few, and a live site looks like a dead one.",
          2, 120),
    Field("SSH_TIMEOUT", "ssh_timeout", "int", "Monitoring",
          "Wait for the SSH handshake, seconds",
          "How long the panel waits for the SSH banner and login. On a weak board and a lossy link the handshake does not fit into ten seconds, and a fleet-wide command fails with “No existing session”.",
          5, 120),
    Field("ICMP_CHECK_ENABLED", "icmp_check_enabled", "bool", "Monitoring",
          "Ping the site when the API did not answer",
          "A second opinion: the status still means the API, but it becomes visible whether the router itself is alive. Only sites that did not answer are pinged, so on a normal day nothing is pinged at all."),

    Field("LATENCY_ENABLED", "latency_enabled", "bool", "Latency and loss",
          "Measure latency and loss",
          "The ping runs on the site itself, the panel only collects the result."),
    Field("LATENCY_INTERVAL", "latency_interval", "int", "Latency and loss",
          "How often to measure, seconds",
          "Every measurement is a command on the router, so more often than a few minutes makes little sense.",
          60, 86400),
    Field("LATENCY_TARGETS", "latency_targets", "list", "Latency and loss",
          "Ping targets",
          "Comma separated. The site gateway is added on its own unless that is switched off separately in `.env`."),

    Field("TRAFFIC_ENABLED", "traffic_enabled", "bool", "Traffic",
          "Measure interface throughput",
          "Counters are read during the full poll, no extra connection to the router is made."),
    Field("TRAFFIC_ALL_INTERFACES", "traffic_all_interfaces", "bool", "Traffic",
          "Watch every interface",
          "The uplink plus whatever is ticked on the device page is usually enough. On a box with thirty VLANs this means thirty rows instead of one."),

    Field("NOTIFY_ENABLED", "notify_enabled", "bool", "Notifications",
          "Send notifications",
          "While this is off the panel makes no outbound requests and events simply pile up on the thresholds page."),
    Field("NOTIFY_DIGEST_MINUTES", "notify_digest_minutes", "int", "Notifications",
          "Digest no more often than once every, minutes",
          "Everything that piled up goes out in one message. On a fleet with flapping links this is the only mode people still read a month later.",
          1, 1440),
    Field("NOTIFY_QUIET_FROM", "notify_quiet_from", "int", "Notifications",
          "Quiet hours from",
          "Server time. At night events pile up and go out in the morning.",
          0, 23),
    Field("NOTIFY_QUIET_TO", "notify_quiet_to", "int", "Notifications",
          "Quiet hours to",
          "Equal bounds mean there are no quiet hours.",
          0, 23),
    Field("NOTIFY_COOLDOWN_MINUTES", "notify_cooldown_minutes", "int", "Notifications",
          "Do not repeat the same thing more often than once every, minutes",
          "Counted per rule and site. A flapping site must not drown out everything else.",
          0, 1440),
    Field("NOTIFY_RESOLVED", "notify_resolved", "bool", "Notifications",
          "Report a return to normal",
          "Otherwise there is no telling whether what was reported an hour ago is over."),

    Field("HEARTBEAT_URL", "heartbeat_url", "text", "Notifications",
          "Liveness signal URL",
          "The panel pings this address every few minutes. The point is the other way round: if the ping stops arriving, the panel or the server is dead, and it can no longer tell you so. Any watchdog that can wait for a request will do: healthchecks.io, your own script, a cron job on another machine. Empty means off."),
    Field("HEARTBEAT_MINUTES", "heartbeat_minutes", "int", "Notifications",
          "How often to ping, minutes",
          "The watchdog should wait noticeably longer than this, otherwise it will fire on every restart of the panel.",
          1, 1440),

    Field("OPERATOR_LOOKUP", "operator_lookup", "bool", "Operators",
          "Ask the address registry for the operator",
          "The only place where the panel reaches the internet: an RDAP query about the public address of the site. The modem is polled either way."),

    Field("UI_REFRESH_INTERVAL", "ui_refresh_interval", "int", "Interface",
          "Page refresh, seconds",
          "How often an open page pulls fresh data. Most noticeable on the dashboard and in the device list.",
          5, 600),

    Field("SYSLOG_RETENTION_DAYS", "syslog_retention_days", "int", "Retention",
          "Device logs, days",
          "Lines older than this are removed by the nightly cleanup.",
          1, 3650),
    Field("METRICS_RETENTION_DAYS", "metrics_retention_days", "int", "Retention",
          "Latency and loss, days",
          "On a fleet of fifty sites this is the largest table in the database.",
          1, 3650),
    Field("CLIENT_RETENTION_DAYS", "client_retention_days", "int", "Retention",
          "Vanished clients, days",
          "A client not seen for this long is forgotten. The ones labelled by hand are never touched.",
          1, 3650),
    Field("JOB_RETENTION_DAYS", "job_retention_days", "int", "Retention",
          "Jobs, days",
          "The history of bulk actions together with the per-device results.",
          1, 3650),

    Field("DISK_MIN_FREE_PERCENT", "disk_min_free_percent", "int", "Retention",
          "Warn when free space drops below, %",
          "Free space on the disk holding the database. Once it runs out the panel stops writing altogether: no device logs, no history, no delivery marks. Zero turns the check off.",
          0, 90),
)

BY_KEY = {field.key: field for field in FIELDS}

#: Значения из `.env` и умолчания кода: то, к чему возвращает сброс.
#: Снимаются один раз, до первого наложения сохранённого.
_baseline: dict[str, Any] = {}


def baseline() -> dict[str, Any]:
    """Запомнить исходные значения. Повторный вызов ничего не меняет."""
    if not _baseline:
        for field in FIELDS:
            _baseline[field.key] = getattr(settings, field.attr)
    return _baseline


def parse(field: Field, raw: Any) -> Any:
    """
    Строку из формы или из базы в значение нужного вида.

    Негодное значение это не повод падать: возвращаем исходное из `.env`,
    а разбираться с ним будет тот, кто его вписал.
    """
    text = str(raw if raw is not None else "").strip()
    if field.kind == "bool":
        return text.lower() in ("1", "true", "yes", "on", "yes")
    if field.kind == "list":
        return [part.strip() for part in text.split(",") if part.strip()]
    if field.kind == "text":
        return text
    try:
        number = int(text)
    except ValueError:
        return baseline()[field.key]
    if field.low or field.high:
        number = max(field.low, min(field.high, number))
    return number


def to_text(field: Field, value: Any) -> str:
    """Значение в строку для хранения и для формы."""
    if field.kind == "bool":
        return "1" if value else "0"
    if field.kind == "list":
        return ", ".join(str(part) for part in value or ())
    return str(value or "") if field.kind == "text" else str(value)


def stored() -> dict[str, str]:
    """Что сохранено в панели. Пусто, если таблицы ещё нет."""
    import sqlite3

    from .database import query

    try:
        rows = query("SELECT key, value FROM panel_settings")
    except sqlite3.Error:
        return {}
    return {str(row["key"]): str(row["value"]) for row in rows}


def apply() -> int:
    """
    Наложить сохранённое в панели поверх значений из `.env`.

    Вызывается при старте и после каждого сохранения. Возвращает число
    настроек, отличающихся от файла.
    """
    baseline()
    saved = stored()
    changed = 0
    for field in FIELDS:
        if field.key in saved:
            setattr(settings, field.attr, parse(field, saved[field.key]))
            changed += 1
        else:
            setattr(settings, field.attr, _baseline[field.key])

    # Монитор показывает свои интервалы в настройках: пусть показывает
    # те, по которым работает
    from . import monitor

    monitor.state["interval"] = settings.monitor_interval
    monitor.state["full_interval"] = settings.monitor_full_interval
    return changed


def save(values: dict[str, Any], username: str = "") -> list[str]:
    """
    Сохранить настройки из формы. Возвращает имена изменившихся.

    Значение, совпавшее с тем, что в `.env`, не хранится: панель не должна
    накапливать записи, которые ничего не меняют, а человек не должен
    гадать, почему правка файла перестала действовать.
    """
    from .database import execute, execute_changes, log_audit, utcnow

    baseline()
    saved = stored()
    touched = []
    now = utcnow()

    for field in FIELDS:
        if field.key not in values:
            continue
        value = parse(field, values[field.key])
        text = to_text(field, value)
        was = saved.get(field.key, to_text(field, _baseline[field.key]))
        if text == was:
            continue

        if value == _baseline[field.key]:
            execute_changes("DELETE FROM panel_settings WHERE key = ?", (field.key,))
        else:
            execute(
                "INSERT INTO panel_settings (key, value, updated_at, updated_by)"
                " VALUES (?, ?, ?, ?)"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value,"
                " updated_at = excluded.updated_at, updated_by = excluded.updated_by",
                (field.key, text, now, username),
            )
        touched.append(field.key)
        if username:
            log_audit(username, "Setting changed", field.key, f"{was} -> {text}")

    apply()
    return touched


def reset(username: str = "") -> int:
    """Забыть сохранённое и вернуться к тому, что написано в `.env`."""
    from .database import execute_changes, log_audit

    removed = execute_changes("DELETE FROM panel_settings")
    if removed and username:
        log_audit(username, "Settings reset to .env", "", f"cleared: {removed}")
    apply()
    return removed


def form(only: tuple[str, ...] | None = None) -> list[dict[str, Any]]:
    """
    Поля для страницы настроек, по разделам и с текущими значениями.

    `only` оставляет перечисленные разделы: настройки разложены по
    вкладкам, и на вкладке «Сбор данных» полям про уведомления делать
    нечего. Порядок разделов сохраняется тот же, что в `FIELDS`.
    """
    baseline()
    saved = stored()
    groups: dict[str, dict[str, Any]] = {}
    for field in FIELDS:
        if only is not None and field.group not in only:
            continue
        block = groups.setdefault(field.group, {"name": field.group, "fields": []})
        block["fields"].append({
            "key": field.key,
            "kind": field.kind,
            "label": field.label,
            "hint": field.hint,
            "value": to_text(field, getattr(settings, field.attr)),
            "checked": bool(getattr(settings, field.attr)) if field.kind == "bool" else False,
            "default": to_text(field, _baseline[field.key]),
            "from_env": field.key not in saved,
            "low": field.low,
            "high": field.high,
        })
    return list(groups.values())
