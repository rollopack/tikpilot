"""
Права пользователей и область видимости.

Модель устроена как в MeshCentral: у пользователя не роль, а набор
галочек-возможностей плюс список объектов, к которым он допущен. Роли
остались только как пресеты в интерфейсе — нажал «Наблюдатель», галочки
проставились, дальше правь как хочешь.

Два независимых измерения:

* **Что человек умеет.** Набор ключей вида `devices.edit` или
  `action.reboot`. Каждое массовое действие автоматически превращается
  в отдельное право, поэтому оператору можно разрешить бэкапы и запретить
  перезагрузку.
* **С чем он это делает.** Пустая область видимости означает весь парк.
  Иначе видны только устройства из выбранных групп и отдельно
  перечисленные точки.

Важное правило: проверка живёт здесь и вызывается на сервере. Спрятать
кнопку в шаблоне это удобство, а не защита, поэтому каждый роут, который
что-то меняет или показывает чужие данные, обязан спросить разрешение сам.
"""

from __future__ import annotations

from typing import Any, Iterable

from .database import query, query_one

#: Полный доступ. Отдельный ключ, чтобы не перечислять все права поимённо
#: и чтобы новые возможности автоматически доставались администратору.
FULL = "full"

#: Права, не связанные с конкретными действиями над устройствами.
#: Ключ, раздел для группировки в интерфейсе, подпись, пояснение.
#:
#: Каждое право здесь обязано что-то менять: галочка, которая ничего не
#: запрещает, хуже отсутствующей, потому что создаёт уверенность, что
#: доступ ограничен. Так было с `devices.secrets`: право значилось
#: в списке, обещало закрыть пароли устройств и не проверялось нигде.
#: Тест `test_every_permission_is_actually_checked` следит, чтобы такое
#: не завелось снова.
BASE_PERMISSIONS: list[tuple[str, str, str, str]] = [
    ("devices.edit", "Devices", "Add and edit devices",
     "Creating, editing, deleting, CSV import."),
    ("devices.export_secrets", "Devices", "Export device passwords",
     "Export device passwords in plain text for Winbox."),
    ("groups.manage", "Devices", "Manage groups",
     "Creating, renaming and deleting groups."),

    ("clients.view", "Devices", "See clients behind the routers",
     "What is connected at the sites: MACs, addresses, ports. A map of the network from the inside."),

    ("wireguard.manage", "Devices", "Manage WireGuard links",
     "Creating and deleting links between routers, plus routes and rules."),
    ("wireguard.peers.manage", "Devices", "Manage WireGuard client peers",
     "Client peers on selected routers: configurations, keys and access."),

    ("jobs.cancel", "Jobs", "Cancel jobs",
     "Both their own and other people's. Devices already started will finish."),
    ("jobs.schedule", "Jobs", "Defer the start",
     "Schedule a job for a chosen time, for example 02:00."),

    ("backups.view", "Backups", "See the backup list",
     "The list of files only, not their contents."),
    ("backups.download", "Backups", "Download backups",
     "A text export contains the whole configuration: addresses, rules, keys."),
    ("backups.delete", "Backups", "Delete backups", ""),
    ("backups.schedule", "Backups", "Manage the schedule",
     "Creating and removing rules for taking backups automatically."),
    ("panel.backup", "Backups", "Archive of the whole panel",
     "The archive holds the database and the encryption key: every router password can be recovered from it."),

    ("terminal.use", "Devices", "Terminal to a device",
     "The full RouterOS command line over SSH. It bypasses the confirmations of dangerous actions: a typo is enough there. Everything typed goes into the audit log."),
    ("alerts.view", "System", "See thresholds and alerts",
     "The list of rules, what is firing now and the event feed."),
    ("alerts.manage", "System", "Create and change thresholds",
     "Creating rules, editing thresholds and hold times, switching them on and off."),

    ("syslog.view", "System", "See the device log",
     "Syslog lines sent by the routers. They may contain addresses and names."),
    ("visits.view", "System", "See public link visits",
     "Who opened the status pages: address, device, time. This is information about people, hence a separate right."),
    ("console.view", "System", "See the live console",
     "What the panel is doing right now: checks, jobs, device errors."),
    ("history.view", "System", "See the audit log",
     "Who did what and when."),
    ("settings.view", "System", "See the settings",
     "Monitoring state, ping targets, information about the program."),
    ("users.manage", "System", "Manage users",
     "Creating accounts and granting rights. Effectively full control."),
]

#: Пресеты для кнопок в редакторе. Список ключей, а не отдельная сущность:
#: после нажатия человек волен править галочки дальше.
PRESETS: dict[str, list[str]] = {
    "viewer": [],
    "operator": [
        "backups.view", "history.view", "settings.view", "console.view",
        "clients.view", "syslog.view", "visits.view",
        "jobs.cancel", "jobs.schedule",
        "action.check", "action.check_updates", "action.backup",
    ],
    "admin": [FULL],
}

PRESET_LABELS = {
    "viewer": "Viewer",
    "operator": "Operator",
    "admin": "Administrator",
}


# ------------------------------------------------------------------ реестр
def action_permissions() -> list[tuple[str, str, str, str]]:
    """
    Права на массовые действия, по одному на каждое зарегистрированное.

    Собирается из реестра действий, поэтому новое действие само появляется
    в редакторе прав. Забыть его там невозможно.
    """
    from .actions import list_actions

    result = []
    for action in list_actions():
        note = "This operation cannot be undone." if action.dangerous else ""
        result.append((f"action.{action.name}", "Actions", action.label, note))
    return result


def all_permissions() -> list[tuple[str, str, str, str]]:
    """Все права: базовые плюс по действию на каждое массовое действие."""
    return BASE_PERMISSIONS + action_permissions()


def known_keys() -> set[str]:
    """Множество допустимых ключей. Всё остальное при сохранении отбрасывается."""
    return {FULL} | {key for key, *_ in all_permissions()}


# ------------------------------------------------------------- проверки
def parse(raw: Any) -> set[str]:
    """Строка из базы в множество прав."""
    return {part.strip() for part in str(raw or "").split(",") if part.strip()}


def dump(keys: Iterable[str]) -> str:
    """Множество прав в строку для базы, отбрасывая незнакомое."""
    allowed = known_keys()
    return ",".join(sorted(key for key in keys if key in allowed))


def has(user: dict[str, Any] | None, key: str) -> bool:
    """Есть ли у пользователя право. `full` перекрывает всё."""
    if not user:
        return False
    keys = user.get("permissions")
    if keys is None:
        keys = parse(user.get("permissions_raw"))
    return FULL in keys or key in keys


def can_run(user: dict[str, Any] | None, action_name: str) -> bool:
    """Разрешено ли пользователю запускать это массовое действие."""
    return has(user, f"action.{action_name}")


def allowed_actions(user: dict[str, Any] | None) -> list[Any]:
    """Действия, доступные пользователю. Остальные не показываем и не пускаем."""
    from .actions import list_actions

    return [a for a in list_actions() if can_run(user, a.name)]


# --------------------------------------------------------- область видимости
def load(user_id: int) -> dict[str, Any]:
    """Права и область видимости пользователя из базы."""
    row = query_one(
        "SELECT id, username, permissions, scope_all FROM users WHERE id = ?", (user_id,)
    )
    if row is None:
        return {"permissions": set(), "scope_all": True, "groups": set(), "devices": set()}

    return {
        "permissions": parse(row["permissions"]),
        "scope_all": bool(row["scope_all"]),
        "groups": {r["group_id"] for r in query(
            "SELECT group_id FROM user_groups WHERE user_id = ?", (user_id,))},
        "devices": {r["device_id"] for r in query(
            "SELECT device_id FROM user_devices WHERE user_id = ?", (user_id,))},
    }


def sees_everything(user: dict[str, Any] | None) -> bool:
    """Виден ли пользователю весь парк."""
    if not user:
        return False
    return bool(user.get("scope_all", True)) or has(user, FULL)


def scope_sql(user: dict[str, Any] | None, alias: str = "d") -> tuple[str, list[Any]]:
    """
    Кусок WHERE, ограничивающий выборку областью видимости.

    Возвращает пустую строку для тех, кто видит весь парк, поэтому вызов
    можно вставлять в любой запрос без условий вокруг.
    """
    if sees_everything(user):
        return "", []

    groups = sorted(user.get("groups") or ())
    devices = sorted(user.get("devices") or ())
    if not groups and not devices:
        # Область задана, но пуста: не видно ничего. Так и должно быть,
        # иначе урезанный пользователь случайно получил бы весь парк.
        return f" AND 0=1", []

    parts, params = [], []
    if groups:
        parts.append(f"{alias}.group_id IN (%s)" % ",".join("?" * len(groups)))
        params += groups
    if devices:
        parts.append(f"{alias}.id IN (%s)" % ",".join("?" * len(devices)))
        params += devices
    return " AND (%s)" % " OR ".join(parts), params


def visible_device_ids(user: dict[str, Any] | None) -> set[int] | None:
    """
    Идентификаторы видимых устройств. None означает «видно всё».

    None вместо полного списка возвращается намеренно: на парке в тысячи
    точек собирать множество ради проверки «можно ли» бессмысленно.
    """
    if sees_everything(user):
        return None

    where, params = scope_sql(user)
    rows = query(f"SELECT id FROM devices d WHERE 1=1{where}", tuple(params))
    return {r["id"] for r in rows}


def can_touch(user: dict[str, Any] | None, device_ids: Iterable[int]) -> bool:
    """Все ли указанные устройства попадают в область видимости."""
    visible = visible_device_ids(user)
    if visible is None:
        return True
    return set(int(i) for i in device_ids) <= visible


# -------------------------------------------------------------- сохранение
def save(user_id: int, permissions: Iterable[str], scope_all: bool,
         groups: Iterable[int], devices: Iterable[int]) -> None:
    """Записать права и область видимости."""
    from .database import execute

    execute(
        "UPDATE users SET permissions = ?, scope_all = ? WHERE id = ?",
        (dump(permissions), 1 if scope_all else 0, user_id),
    )
    execute("DELETE FROM user_groups WHERE user_id = ?", (user_id,))
    execute("DELETE FROM user_devices WHERE user_id = ?", (user_id,))
    if not scope_all:
        for group_id in {int(g) for g in groups}:
            execute("INSERT OR IGNORE INTO user_groups (user_id, group_id) VALUES (?,?)",
                    (user_id, group_id))
        for device_id in {int(d) for d in devices}:
            execute("INSERT OR IGNORE INTO user_devices (user_id, device_id) VALUES (?,?)",
                    (user_id, device_id))
