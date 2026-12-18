"""
Tikpilot automated tests.

Execution: pytest -q (from the project root; requires pytest and httpx)

No actual router is required — a stub from `fake_router.py` is used,
which communicates using the genuine RouterOS API protocol.
"""

from __future__ import annotations

import atexit
import contextlib
import datetime as _dt
import json
import os
import re
import shutil
import sys
import tempfile
import time
from html import unescape
from html.parser import HTMLParser

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Изолированный каталог данных для каждого прогона тестов
if "DATA_DIR" not in os.environ:
    _test_data_dir = tempfile.mkdtemp(prefix="tikpilot-test-")
    os.environ["DATA_DIR"] = _test_data_dir
    atexit.register(shutil.rmtree, _test_data_dir, ignore_errors=True)
os.environ.setdefault("PYTHON_DOTENV_DISABLED", "1")
os.environ.setdefault("ADMIN_USERNAME", "admin")
os.environ.setdefault("ADMIN_PASSWORD", "admin")
# В тестах «перезагрузка» длится доли секунды — не ждём как на реальном железе
os.environ.setdefault("REBOOT_INITIAL_DELAY", "1")
os.environ.setdefault("REBOOT_PROBE_INTERVAL", "1")
os.environ.setdefault("UPDATE_POLL_INTERVAL", "1")
# Монитор разносит проверки во времени: пауза между устройствами это
# MONITOR_INTERVAL * 0.5 / число устройств, но не больше 0,3 с. При
# боевых шестидесяти секундах пауза упирается в потолок, и один проход
# по сорока накопленным за прогон устройствам занимает двенадцать секунд
# чистого сна. Секундный интервал делает паузу микроскопической, а на
# смысл проверок не влияет: они всё равно вызываются вручную.
os.environ.setdefault("MONITOR_INTERVAL", "1")

# Фоновая уборка не должна ходить в интернет во время прогона. На машине
# с сетью она успевала скачать настоящие реестры IEEE прямо посреди
# тестов, и проверка имени вендора падала через раз: в CI на 3.10 и 3.13
# успевала, на 3.12 нет.
os.environ.setdefault("VENDORS_AUTO_UPDATE", "0")
# Application-authored copy defaults to English. Russian remains only as
# synthetic legacy or user-provided data in tests that explicitly need it.
os.environ.setdefault("DEFAULT_LANG", "en")
# Рабочий .env лежит рядом, и его настройки подхватываются тестами. Две из
# них ломают прогон, если оставить как есть: ограничение по сетям закрывает
# панель от тестового клиента, а внешний адрес подменяет ссылки. Задаём их
# пустыми: переменная окружения сильнее .env, поэтому прогон не зависит от
# того, на какой машине он идёт.
os.environ.setdefault("ADMIN_NETWORKS", "")
os.environ.setdefault("PUBLIC_BASE_URL", "")
# Пинг выключен: иначе прогон зависит от машины. Устройства в тестах живут
# на 127.0.0.1, и там, где ICMP разрешён (CI), недоступная по API точка
# остаётся «онлайн», а там, где запрещён, уходит в «оффлайн». Один и тот
# же тест ведёт себя по-разному, и красное в CI при зелёном локально
# рассказывает про права на сокет, а не про панель. Проверку самого пинга
# делает отдельный тест, он включает настройку сам.
os.environ.setdefault("ICMP_CHECK_ENABLED", "0")

from fastapi.testclient import TestClient  # noqa: E402

from app.crypto import decrypt, encrypt, hash_password, verify_password  # noqa: E402
from app.database import query, query_one  # noqa: E402
from app.main import app  # noqa: E402
from app.mikrotik import DeviceError, MikroTik  # noqa: E402
from tests.fake_router import FakeFtp, FakeRouter  # noqa: E402


# ------------------------------------------------------------------ фикстуры
@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        c.post("/login", data={"username": "admin", "password": "admin", "next": "/"})
        yield c


@pytest.fixture()
def router():
    with FakeRouter(username="tikpilot", password="s3cret") as fake:
        yield fake


def _device(fake: FakeRouter, name: str = "test-rtr") -> dict:
    """Словарь устройства в том виде, в котором его ждёт MikroTik()."""
    return {
        "id": 0, "name": name, "host": "127.0.0.1",
        "api_port": fake.port, "ftp_port": 21,
        "username": "tikpilot", "use_ssl": 0,
    }


# ------------------------------------------------------------- шифрование
def test_password_encryption_roundtrip():
    token = encrypt("Sup3rSecret!")
    assert "Sup3rSecret!" not in token          # в базе нет открытого пароля
    assert decrypt(token) == "Sup3rSecret!"
    assert decrypt("garbage") == ""               # повреждённые данные не роняют воркер


def test_admin_password_hashing():
    hashed = hash_password("qwerty123")
    assert hashed.startswith("$2")
    assert verify_password("qwerty123", hashed)
    assert not verify_password("qwerty124", hashed)


# ------------------------------------------------------------------- доступ
def test_anonymous_redirected_to_login():
    with _anon() as anon:
        assert anon.get("/", follow_redirects=False).status_code == 303
        assert anon.get("/api/stats").status_code == 401


def test_anonymous_client_does_not_stop_the_worker(client, router):
    """
    Клиент для публичных страниц не гасит фоновый воркер.

    `with TestClient(app)` на выходе выполняет остановку приложения, общую
    на весь процесс: воркер встаёт, и каждая следующая задача в каждом
    следующем тесте висит до таймаута. В CI это выглядело как десять
    падений в разных местах и восемнадцать минут прогона, а причина была
    в одной строке публичного теста, отработавшего задолго до них.
    """
    with _anon() as anon:
        assert anon.get("/", follow_redirects=False).status_code == 303

    device_id = _add_device(client, router, "worker-alive")
    job = _run_and_wait(client, "check", [device_id], {}, timeout=20)
    assert job["status"] == "done", "воркер остановлен анонимным клиентом"


def test_pages_render(client):
    for path in ("/", "/devices", "/groups", "/jobs", "/backups", "/history", "/settings"):
        assert client.get(path).status_code == 200, path


def test_new_device_form_defaults_to_api_ssl(client):
    page = client.get("/devices").text
    api_port = page.split('id="d-api-port"', 1)[1].split(">", 1)[0]
    ssl_checkbox = page.split('id="d-ssl"', 1)[1].split(">", 1)[0]
    script = client.get("/static/app.js").text

    assert 'value="8729"' in api_port
    assert "checked" in ssl_checkbox
    assert "$('#device-form [name=api_port]').value = 8729;" in script
    assert "$('#device-form [name=use_ssl]').checked = true;" in script


def test_backup_schedule_sensitive_option_is_unchecked_and_warned(client):
    page = client.get("/backups").text

    assert '<input type="checkbox" id="r-sensitive">' in page
    assert "show_sensitive: document.getElementById('r-sensitive').checked" in page
    assert 'class="alert warn"' in page
    assert "passwords and other sensitive values" in page


# ----------------------------------------------------------- RouterOS API
def test_connect_and_read_system_info(router):
    with MikroTik(_device(router), "s3cret") as mt:
        info = mt.system_info()
    assert info["ros_version"].startswith("7.14")
    assert info["board_name"] == "CCR2004-1G-12S+2XS"
    assert info["uptime"] == "3w2d10:15:42"
    assert info["current_firmware"] == "7.14.3"
    assert info["upgrade_firmware"] == "7.14.3"
    assert info["ip_addresses"] == [
        {"address": "10.0.0.1/24", "interface": "ether1"},
    ]
    assert info["wireguard_peers"] == []


def test_system_info_does_not_hide_routerboard_transport_errors(router):
    with MikroTik(_device(router), "s3cret") as mt:
        original_cmd = mt.cmd

        def fail_routerboard(command, **kwargs):
            if command == "/system/routerboard/print":
                raise DeviceError("RouterOS timeout") from OSError("connection reset")
            return original_cmd(command, **kwargs)

        mt.cmd = fail_routerboard
        with pytest.raises(DeviceError, match="RouterOS timeout"):
            mt.system_info()


def test_system_info_keeps_normal_path_on_non_routerboard_device(router):
    router.routerboard = False

    with MikroTik(_device(router), "s3cret") as mt:
        info = mt.system_info()

    assert info["ros_version"].startswith("7.14")
    assert info["current_firmware"] == ""
    assert info["upgrade_firmware"] == ""


def test_system_info_collects_enabled_addresses_and_wireguard_peers(router):
    router.ip_addresses = [
        {"address": "127.0.0.1/8", "interface": "bridge", "disabled": "false"},
        {"address": "192.168.10.249/24", "interface": "BRIDGE-LAN", "disabled": False},
        {"address": "192.168.10.250/24", "interface": "BRIDGE-LAN", "disabled": True},
        {"address": "192.168.10.251/24", "interface": "BRIDGE-LAN",
         "disabled": False, "invalid": True},
    ]
    router.wg_peers = [{
        ".id": "*verified-peer", "interface": "wg-hub", "name": "Verified peer",
        "allowed-address": "10.30.0.2/32", "disabled": "false",
        "last-handshake": "30s",
    }]

    with MikroTik(_device(router), "s3cret") as mt:
        info = mt.system_info()

    assert info["ip_addresses"] == [
        {"address": "127.0.0.1/8", "interface": "bridge"},
        {"address": "192.168.10.249/24", "interface": "BRIDGE-LAN"},
    ]
    assert info["wireguard_peers"] == [{
        "peer_id": "*verified-peer",
        "peer_name": "Verified peer",
        "interface": "wg-hub",
        "assigned_ip": "10.30.0.2",
        "disabled": False,
        "connected": True,
    }]


def test_connect_to_fake_router_over_api_ssl():
    with FakeRouter(username="tikpilot", password="s3cret", api_ssl=True) as router:
        device = _device(router)
        device.update(api_port=router.ssl_port, use_ssl=1)

        with MikroTik(device, "s3cret") as mt:
            identity = mt.cmd("/system/identity/print")
            services = mt.cmd("/ip/service/print")

    api_ssl = next(row for row in services if row["name"] == "api-ssl")
    assert identity[0]["name"] == "MikroTik"
    assert int(api_ssl["port"]) == router.ssl_port


def test_fake_router_accepts_ip_service_disable_over_api_ssl():
    with FakeRouter(username="tikpilot", password="s3cret", api_ssl=True) as router:
        device = _device(router)
        device.update(api_port=router.ssl_port, use_ssl=1)
        with MikroTik(device, "s3cret") as mt:
            ftp = next(row for row in mt.cmd("/ip/service/print") if row["name"] == "ftp")
            mt.cmd("/ip/service/set", **{".id": ftp[".id"], "disabled": "yes"})
            services = mt.cmd("/ip/service/print")

        ftp = next(row for row in services if row["name"] == "ftp")
        assert str(ftp["disabled"]).lower() == "true"


def test_wrong_password_gives_clear_message(router):
    with pytest.raises(DeviceError) as exc:
        with MikroTik(_device(router), "wrong-password"):
            pass
    assert "username or password" in str(exc.value)


def test_non_ascii_password_rejected_early(router):
    """Explain clearly when RouterOS rejects a non-ASCII password."""
    with pytest.raises(DeviceError) as exc:
        with MikroTik(_device(router), "pässword"):
            pass
    assert "Password" in str(exc.value)
    assert "non-ASCII" in str(exc.value)








def test_unreachable_host_gives_clear_message():
    device = {"id": 0, "name": "x", "host": "127.0.0.1", "api_port": 1,
              "ftp_port": 21, "username": "u", "use_ssl": 0}
    with pytest.raises(DeviceError):
        with MikroTik(device, "p", timeout=2):
            pass




def test_monitor_duration_uses_english_units():
    from app import i18n
    from app.monitor import _human_duration

    i18n.load_catalogs()
    assert _human_duration(5) == "5 s"
    assert _human_duration(65) == "1 min"
    assert _human_duration(3660) == "1 h 1 min"
    assert _human_duration(90000) == "1 d 1 h"
    assert i18n.translate_text(_human_duration(90000), "it") == "1 g 1 h"




def test_reboot(router):
    with MikroTik(_device(router), "s3cret") as mt:
        mt.cmd_fire_and_forget("/system/reboot")
    assert router.rebooted is True


def test_run_source_creates_and_removes_temp_script(router):
    with MikroTik(_device(router), "s3cret") as mt:
        assert "Script executed" in mt.run_source(':log info "hi"')
    assert router.scripts == []                       # the temporary script is removed
    assert "/system/script/run" in router.executed


def test_upload_script_persists(router):
    with MikroTik(_device(router), "s3cret") as mt:
        mt.upload_script("nightly", ':log info "night"')
        mt.upload_script("nightly", ':log info "updated"')   # re-upload updates the script
    assert len(router.scripts) == 1
    assert router.scripts[0]["source"] == ':log info "updated"'


def test_run_missing_script_reports_error(router):
    with MikroTik(_device(router), "s3cret") as mt:
        with pytest.raises(DeviceError) as exc:
            mt.run_script_by_name("нет-такого")
    assert "not found on the device" in str(exc.value)


def test_long_script_is_not_cut_off_by_timeout(router):
    """
    Long-running scripts complete without being cut off by the API timeout.

    RouterOS does not return until /system/script/run finishes. Scripts such as
    AutoBackup take longer than the normal timeout.
    """
    router.script_run_seconds = 3.0
    with MikroTik(_device(router), "s3cret", timeout=2) as mt:
        mt.upload_script("AutoBackup", ':log info "backup"')
        result = mt.run_script_by_name("AutoBackup", wait_seconds=20)
    assert "Script “AutoBackup” executed" in result


def test_timeout_message_distinguishes_command_from_connection(router):
    """A command timeout must not be misreported as a connection timeout."""
    router.script_run_seconds = 5.0
    with MikroTik(_device(router), "s3cret", timeout=2) as mt:
        mt.upload_script("Slow", ':log info "slow"')
        with pytest.raises(DeviceError) as exc:
            mt.run_script_by_name("Slow", wait_seconds=1)

    message = str(exc.value)
    assert "The device did not answer /system/script/run" in message
    assert "most likely still running on the device" in message


def test_timeout_restored_after_long_command(router):
    """После долгой команды таймаут возвращается к прежнему значению."""
    router.script_run_seconds = 0
    with MikroTik(_device(router), "s3cret", timeout=7) as mt:
        mt.upload_script("Quick", ':log info "quick"')
        mt.run_script_by_name("Quick", wait_seconds=60)
        assert mt.timeout == 7


def test_arbitrary_command(router):
    with MikroTik(_device(router), "s3cret") as mt:
        rows = mt.cmd("/ip/address/print")
    assert rows[0]["address"] == "10.0.0.1/24"


def test_unknown_command_becomes_device_error(router):
    with MikroTik(_device(router), "s3cret") as mt:
        with pytest.raises(DeviceError):
            mt.cmd("/такой/команды/нет")


def test_backup_files_created_on_device(router):
    with MikroTik(_device(router), "s3cret") as mt:
        mt.cmd("/system/backup/save", **{"name": "test", "dont-encrypt": "yes"})
        mt.cmd("/export", **{"file": "test"})
        names = [f["name"] for f in mt.list_files()]
    assert "test.backup" in names and "test.rsc" in names


# ------------------------------------------------------- сквозной сценарий
def test_full_job_cycle_against_fake_router(client, router):
    """Устройство → массовая задача «Проверить статус» → успешный результат."""
    r = client.post("/api/groups", data={"name": f"grp-{router.port}", "color": "blue"})
    group_id = r.json()["id"]

    r = client.post("/api/devices", data={
        "name": f"fake-{router.port}", "host": "127.0.0.1", "api_port": str(router.port),
        "ftp_port": "21", "username": "tikpilot", "password": "s3cret",
        "group_id": str(group_id), "enabled": "1",
    })
    device_id = r.json()["id"]

    r = client.post("/api/jobs", json={"action": "check", "device_ids": [device_id]})
    job_id = r.json()["job_id"]
    from app.database import query_one

    audit = query_one(
        "SELECT action, target FROM audit_log WHERE action LIKE 'Started:%' "
        "ORDER BY id DESC LIMIT 1"
    )
    assert audit["action"] == "Started: Check status"
    assert audit["target"] == "1 device"

    for _ in range(60):
        job = client.get(f"/api/jobs/{job_id}").json()
        if job["status"] == "done":
            break
        time.sleep(0.25)

    assert job["status"] == "done"
    assert job["ok_count"] == 1 and job["fail_count"] == 0

    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job_id,))
    assert item["status"] == "ok"
    assert "7.14.3" in item["result"]

    device = query_one("SELECT * FROM devices WHERE id = ?", (device_id,))
    assert device["status"] == "online"
    assert device["ros_version"].startswith("7.14")
    assert device["board_name"] == "CCR2004-1G-12S+2XS"


def test_job_route_errors_use_english_source_messages(client):
    from app import i18n

    i18n.load_catalogs()
    no_targets = client.post("/api/jobs", json={"action": "check", "device_ids": []})
    assert no_targets.status_code == 400
    assert no_targets.json()["error"] == "No devices selected"
    assert i18n.translate_text("Required field: interface", "it") == (
        "Campo obbligatorio: interface"
    )
    assert i18n.translate_text("Started: Check status", "it") == "Avviato: Verifica stato"
    assert i18n.translate_text("1 device", "it") == "1 dispositivo"
    assert i18n.translate_text("4 devices", "it") == "4 dispositivi"

    missing = client.get("/api/jobs/999999")
    assert missing.status_code == 404
    assert missing.json()["error"] == "Job not found"
    assert i18n.translate_text("No devices selected", "it") == "Nessun dispositivo selezionato"
    assert i18n.translate_text("Job not found", "it") == "Attività non trovata"


def test_legacy_italian_wireguard_audit_messages_translate_to_english():
    from app import i18n

    i18n.load_catalogs()
    messages = {
        "Rigenerata chiave peer client WireGuard":
            "Regenerated WireGuard client peer key",
        "Eliminato peer client WireGuard":
            "Deleted WireGuard client peer",
        "Aggiornate impostazioni peer WireGuard":
            "Updated WireGuard peer settings",
        "Creato peer client WireGuard":
            "Created WireGuard client peer",
    }

    for italian, english in messages.items():
        assert i18n.translate_text(italian, "en") == english


def test_device_form_validation_uses_english_source_message(client):
    from app import i18n

    response = client.post("/api/devices", data={
        "name": "", "host": "127.0.0.1", "username": "",
    })
    assert response.status_code == 400
    assert response.json()["error"] == "Fill in the name, address and username"
    i18n.load_catalogs()
    assert i18n.translate_text(
        "Fill in the name, address and username", "it"
    ) == "Compilare nome, indirizzo e nome utente"


def test_job_on_dead_device_marks_offline(client):
    r = client.post("/api/devices", data={
        "name": "dead-rtr", "host": "127.0.0.1", "api_port": "1",
        "username": "u", "password": "p", "enabled": "1",
    })
    device_id = r.json()["id"]

    r = client.post("/api/jobs", json={"action": "check", "device_ids": [device_id]})
    job_id = r.json()["job_id"]

    for _ in range(80):
        job = client.get(f"/api/jobs/{job_id}").json()
        if job["status"] == "done":
            break
        time.sleep(0.25)

    assert job["fail_count"] == 1
    assert query_one("SELECT status FROM devices WHERE id = ?", (device_id,))["status"] == "offline"


def test_required_params_validated(client, router):
    """Обязательный параметр проверяется до постановки задачи в очередь."""
    # Устройство заводим своё: тест не должен зависеть от порядка выполнения
    device_id = _add_device(client, router, "params-check")
    r = client.post("/api/jobs", json={
        "action": "run_script", "device_ids": [device_id], "params": {},
    })
    assert r.status_code == 400
    assert r.json()["error"] == "Required field: Script name on the device"


def test_service_hardening_refuses_plain_api_without_changes(client, router):
    """Незащищённые службы нельзя выключить через обычный API."""
    device_id = _add_device(client, router, "service-hardening-plain")
    before = [dict(service) for service in router.services]

    job = _run_and_wait(client, "secure_services", [device_id], {})
    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))

    assert job["fail_count"] == 1
    assert item["status"] == "error"
    assert "API-SSL" in item["result"]
    assert router.services == before
    assert "/ip/service/set" not in router.executed


def test_service_hardening_disables_only_selected_services_over_api_ssl(
    client, monkeypatch,
):
    import tempfile

    from app.actions import get_action
    from app.config import settings
    from tests.fake_ssh import FakeSSH

    assert get_action("secure_services").untested is False
    monkeypatch.setattr(settings, "backup_transport", "auto")
    with FakeRouter(username="tikpilot", password="s3cret", api_ssl=True) as router:
        router.services.extend([
            {".id": "*9", "name": "www-ssl", "port": "443", "disabled": False},
            {".id": "*10", "name": "winbox", "port": "8291", "disabled": False},
        ])
        ssh = FakeSSH(root=tempfile.mkdtemp(prefix="service-hardening-sftp-"))
        try:
            device_id = _add_device(
                client, router, "service-hardening-ssl",
                api_port=router.ssl_port, use_ssl=True, ssh_port=ssh.port,
            )
            router.events.clear()

            job = _run_and_wait(client, "secure_services", [device_id], {})
            item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))

            assert job["ok_count"] == 1
            assert item["status"] == "ok"
            states = {
                row["name"]: str(row.get("disabled", "")).lower()
                for row in router.services if not row.get("remote")
            }
            assert all(
                states[name] == "true" for name in ("ftp", "telnet", "www", "api")
            ), states
            assert states["api-ssl"] == "false"
            assert states["ssh"] == "false"
            assert states["www-ssl"] == "false"
            assert states["winbox"] == "false"
            assert int(next(row["port"] for row in router.services
                            if row["name"] == "api-ssl")) == router.ssl_port
            changes = [name for kind, name in router.events if kind == "service"]
            assert changes == ["telnet", "www", "api"]
            api_change = router.events.index(("service", "api"))
            ssl_checks_before_api = sum(
                kind == "api-ssl-connect" for kind, _ in router.events[:api_change]
            )
            assert ssl_checks_before_api >= 2

            router.events.clear()
            repeated = _run_and_wait(client, "secure_services", [device_id], {})
            assert repeated["ok_count"] == 1
            assert not [event for event in router.events if event[0] == "service"]
        finally:
            ssh.stop()


def test_service_hardening_restores_plain_api_if_final_ssl_check_fails(
    client, monkeypatch,
):
    import tempfile

    from app.config import settings
    from tests.fake_ssh import FakeSSH

    monkeypatch.setattr(settings, "backup_transport", "auto")
    with FakeRouter(username="tikpilot", password="s3cret", api_ssl=True) as router:
        ssh = FakeSSH(root=tempfile.mkdtemp(prefix="service-hardening-rollback-"))
        original = router._handle

        def handle(cmd, attrs):  # noqa: ANN001
            result = original(cmd, attrs)
            if cmd == "/ip/service/set":
                service = next(row for row in router.services
                               if row[".id"] == attrs[".id"])
                if service["name"] == "api" and str(attrs["disabled"]).lower() == "yes":
                    router.reject_api_ssl_connections = True
            return result

        router._handle = handle  # type: ignore[method-assign]
        try:
            device_id = _add_device(
                client, router, "service-hardening-rollback",
                api_port=router.ssl_port, use_ssl=True, ssh_port=ssh.port,
            )

            job = _run_and_wait(client, "secure_services", [device_id], {})
            item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))

            assert job["fail_count"] == 1
            assert "The plain API was re-enabled" in item["result"]
            api = next(row for row in router.services if row["name"] == "api")
            assert api["disabled"] is False
        finally:
            ssh.stop()


def test_service_hardening_refuses_when_api_ssl_is_disabled(client, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "backup_transport", "auto")
    with FakeRouter(username="tikpilot", password="s3cret", api_ssl=True) as router:
        device_id = _add_device(
            client, router, "service-hardening-no-ssl",
            api_port=router.ssl_port, use_ssl=True,
        )
        next(row for row in router.services if row["name"] == "api-ssl")["disabled"] = True
        before = [dict(service) for service in router.services]

        # TLS принимает сессию, чтобы действие могло прочитать состояние
        # выключенной службы и отказаться до первой записи.
        job = _run_and_wait(client, "secure_services", [device_id], {})
        item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))

        assert job["fail_count"] == 1
        assert "api-ssl" in item["result"]
        assert router.services == before
        assert "/ip/service/set" not in router.executed


def test_service_hardening_refuses_when_api_ssl_port_does_not_match(
    client, monkeypatch,
):
    from app.config import settings

    monkeypatch.setattr(settings, "backup_transport", "auto")
    with FakeRouter(username="tikpilot", password="s3cret", api_ssl=True) as router:
        device_id = _add_device(
            client, router, "service-hardening-port",
            api_port=router.ssl_port, use_ssl=True,
        )
        ssl_service = next(row for row in router.services if row["name"] == "api-ssl")
        ssl_service["port"] = str(router.ssl_port + 1)
        before = [dict(service) for service in router.services]

        job = _run_and_wait(client, "secure_services", [device_id], {})
        item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))

        assert job["fail_count"] == 1
        assert "The API-SSL port in the device details does not match the router" in item["result"]
        assert router.services == before
        assert "/ip/service/set" not in router.executed


def test_service_hardening_refuses_when_sftp_is_unavailable(client, monkeypatch):
    import tempfile

    from app.config import settings
    from tests.fake_ssh import FakeSSH

    monkeypatch.setattr(settings, "backup_transport", "auto")
    with FakeRouter(username="tikpilot", password="s3cret", api_ssl=True) as router:
        ssh = FakeSSH(password="wrong", root=tempfile.mkdtemp(prefix="service-hardening-sftp-"))
        try:
            device_id = _add_device(
                client, router, "service-hardening-no-sftp",
                api_port=router.ssl_port, use_ssl=True, ssh_port=ssh.port,
            )
            before = [dict(service) for service in router.services]

            job = _run_and_wait(client, "secure_services", [device_id], {})
            item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))

            assert job["fail_count"] == 1
            assert "SFTP" in item["result"]
            assert router.services == before
            assert "/ip/service/set" not in router.executed
        finally:
            ssh.stop()


def test_service_hardening_refuses_ftp_only_backup_transport(client, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "backup_transport", "ftp")
    with FakeRouter(username="tikpilot", password="s3cret", api_ssl=True) as router:
        device_id = _add_device(
            client, router, "service-hardening-ftp-backups",
            api_port=router.ssl_port, use_ssl=True,
        )
        before = [dict(service) for service in router.services]

        job = _run_and_wait(client, "secure_services", [device_id], {})
        item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))

        assert job["fail_count"] == 1
        assert "BACKUP_TRANSPORT" in item["result"]
        assert router.services == before
        assert "/ip/service/set" not in router.executed


def test_unknown_action_rejected(client):
    r = client.post("/api/jobs", json={"action": "не-существует", "device_ids": [1]})
    assert r.status_code == 400


def test_csv_import(client):
    import io

    csv = ("name;host;username;password;group;comment\n"
           "imp-01;192.0.2.10;tikpilot;pw;Importé;first\n"
           "imp-02;192.0.2.11;tikpilot;pw;Importé;second\n")
    r = client.post(
        "/api/devices/import",
        files={"file": ("devices.csv", io.BytesIO(csv.encode()), "text/csv")},
        data={"default_group": ""},
    )
    assert r.status_code == 200 and r.json()["created"] == 2
    assert query_one("SELECT id FROM groups WHERE name = 'Importé'") is not None


def test_csv_import_enables_api_ssl_for_port_8729(client):
    import io

    csv = ("name;host;api_port\n"
           "ssl-router;192.0.2.12;8729\n"
           "plain-router;192.0.2.13;8728\n")
    response = client.post(
        "/api/devices/import",
        files={"file": ("devices.csv", io.BytesIO(csv.encode()), "text/csv")},
    )

    assert response.status_code == 200 and response.json()["created"] == 2
    assert query_one("SELECT use_ssl FROM devices WHERE name = ?", ("ssl-router",))["use_ssl"] == 1
    assert query_one("SELECT use_ssl FROM devices WHERE name = ?", ("plain-router",))["use_ssl"] == 0


def test_csv_import_honors_optional_use_ssl_column(client):
    import io

    csv = ("name;host;api_port;use_ssl\n"
           "custom-ssl;192.0.2.14;8728;yes\n"
           "plain-8729;192.0.2.15;8729;no\n"
           "fallback-ssl;192.0.2.16;8729;\n")
    response = client.post(
        "/api/devices/import",
        files={"file": ("devices.csv", io.BytesIO(csv.encode()), "text/csv")},
    )

    assert response.status_code == 200 and response.json()["created"] == 3
    assert query_one("SELECT use_ssl FROM devices WHERE name = ?", ("custom-ssl",))["use_ssl"] == 1
    assert query_one("SELECT use_ssl FROM devices WHERE name = ?", ("plain-8729",))["use_ssl"] == 0
    assert query_one("SELECT use_ssl FROM devices WHERE name = ?", ("fallback-ssl",))["use_ssl"] == 1

    exported = client.get("/api/devices/export/csv").content.decode("utf-8-sig")
    header, *rows = exported.splitlines()
    ssl_column = header.split(";").index("use_ssl")
    custom_ssl_row = next(row for row in rows if row.startswith("custom-ssl;"))
    assert custom_ssl_row.split(";")[ssl_column] == "1"
def _winbox_records(content):
    import struct

    assert content[:4] == bytes.fromhex("0df01dc0")
    records, pos = [], 4
    while pos < len(content):
        length = struct.unpack_from("<I", content, pos)[0]
        pos += 4
        record = content[pos:pos + length]
        assert len(record) == length and record.startswith(b"M2")
        records.append(record)
        pos += length
    assert pos == len(content)
    return records


def test_winbox_export_default_excludes_password_and_respects_scope(client, router):
    mine = _add_device(client, router, "winbox-visibile-è")
    _add_device(client, router, "winbox-non-visibile")
    _make_user(client, "winbox-viewer", [], scope_all=False, devices=[mine])
    with _as("winbox-viewer") as limited:
        page = limited.get("/devices").text
        assert "Export Winbox" in page
        assert 'name="include_password"' not in page
        response = limited.post("/api/devices/export/winbox")
        assert response.status_code == 200
        assert response.headers["content-disposition"].endswith('filename="Addresses.cdb"')
        assert "no-store" in response.headers["cache-control"]
        records = _winbox_records(response.content)
        assert len(records) == 1
        name = "winbox-visibile-è".encode()
        assert bytes.fromhex("04000021") + bytes([len(name)]) + name in records[0]
        assert b"winbox-non-visibile" not in response.content
        assert b"s3cret" not in response.content
        assert bytes.fromhex("0300002100") in records[0]


def test_winbox_export_password_requires_specific_permission(client, router):
    mine = _add_device(client, router, "winbox-password")
    _make_user(client, "winbox-denied", ["devices.edit"], scope_all=False, devices=[mine])
    _make_user(client, "winbox-allowed", ["devices.export_secrets"], scope_all=False, devices=[mine])
    with _as("winbox-denied") as limited:
        assert limited.post("/api/devices/export/winbox", data={"include_password": "1"}).status_code == 403
    with _as("winbox-allowed") as allowed:
        page = allowed.get("/devices").text
        assert 'name="include_password"' in page
        assert "plain text" in page
        response = allowed.post("/api/devices/export/winbox", data={"include_password": "1"})
        assert response.status_code == 200
        records = _winbox_records(response.content)
        assert len(records) == 1 and b"s3cret" in records[0]
        assert "no-store" in response.headers["cache-control"]
        audit = query_one("SELECT * FROM audit_log WHERE username = ? AND action = ? ORDER BY id DESC",
                          ("winbox-allowed", "Export Winbox"))
        assert audit is not None and "s3cret" not in str(dict(audit))
        allowed.get("/lang/en", follow_redirects=False)
        page = allowed.get("/devices").text
        assert "Export Winbox" in page
        assert "Include device passwords" in page
        assert "Passwords are stored in the file in plain text." in page


def test_winbox_export_refuses_undecipherable_password(client, router):
    from app.database import execute

    mine = _add_device(client, router, "winbox-corrupt")
    execute("UPDATE devices SET password_enc = ? WHERE id = ?", ("invalid", mine))
    _make_user(client, "winbox-corrupt-user", ["devices.export_secrets"], scope_all=False, devices=[mine])
    with _as("winbox-corrupt-user") as allowed:
        assert allowed.post("/api/devices/export/winbox").status_code == 200
        response = allowed.post("/api/devices/export/winbox", data={"include_password": "1"})
        assert response.status_code == 422
        assert not response.content.startswith(bytes.fromhex("0df01dc0"))
        allowed.get("/lang/en", follow_redirects=False)
        translated = allowed.post("/api/devices/export/winbox", data={"include_password": "1"})
        assert translated.json()["error"] == "Could not decrypt a device password."







def test_winbox_export_anonymous_is_denied():
    with _anon() as anon:
        assert anon.post("/api/devices/export/winbox").status_code == 401


def test_winbox_export_serializes_id_above_255():
    from app.winbox import export_cdb

    devices = [{"name": f"router-{i}", "host": "192.0.2.1", "username": "admin"}
               for i in range(256)]
    records = _winbox_records(export_cdb(devices))
    assert len(records) == 256
    assert bytes.fromhex("0100fe09ff") in records[254]
    assert bytes.fromhex("0100fe0800010000") in records[255]




def test_winbox_export_rejects_long_utf8_values(client, router):
    from app.database import execute

    mine = _add_device(client, router, "winbox-long")
    execute("UPDATE devices SET name = ? WHERE id = ?", ("è" * 128, mine))
    _make_user(client, "winbox-long-user", [], scope_all=False, devices=[mine])
    with _as("winbox-long-user") as limited:
        response = limited.post("/api/devices/export/winbox")
        assert response.status_code == 422
        assert not response.content.startswith(bytes.fromhex("0df01dc0"))


def test_backup_downloaded_over_ftp(client, router, monkeypatch):
    """Полный цикл действия «Снять бэкап»: создание файлов, FTP-скачивание, запись в БД."""
    payload_backup = b"\x88\xac\x00\x00FAKE-BINARY-BACKUP" * 16
    payload_export = "# feb/30/2026 test export\n/ip address\nadd address=10.0.0.1/24\n".encode()

    # Транспорт задан явно: при `auto` панель сначала постучится по SSH,
    # а на машине, где на 22 порту кто-то слушает, поведение теста зависело
    # бы от чужой настройки
    from app.config import settings as app_settings
    monkeypatch.setattr(app_settings, "backup_transport", "ftp")

    with FakeFtp({}, username="tikpilot", password="s3cret") as ftp:
        # Заглушка FTP отдаёт ровно те файлы, которые «создало» устройство
        original_save = router._handle

        def handle(cmd, attrs):
            result = original_save(cmd, attrs)
            if cmd == "/system/backup/save":
                ftp.files[attrs["name"] + ".backup"] = payload_backup
            elif cmd == "/export":
                ftp.files[attrs["file"] + ".rsc"] = payload_export
            return result

        router._handle = handle  # type: ignore[method-assign]

        r = client.post("/api/devices", data={
            "name": "backup-rtr", "host": "127.0.0.1", "api_port": str(router.port),
            "ftp_port": str(ftp.port), "username": "tikpilot", "password": "s3cret", "enabled": "1",
        })
        device_id = r.json()["id"]

        r = client.post("/api/jobs", json={
            "action": "backup", "device_ids": [device_id],
            "params": {"do_binary": "1", "do_export": "1", "cleanup": "1"},
        })
        job_id = r.json()["job_id"]

        for _ in range(80):
            job = client.get(f"/api/jobs/{job_id}").json()
            if job["status"] == "done":
                break
            time.sleep(0.25)

    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job_id,))
    assert item["status"] == "ok", item["result"]
    assert ".backup" in item["result"] and ".rsc" in item["result"]

    rows = query("SELECT * FROM backups WHERE device_id = ? ORDER BY kind", (device_id,))
    assert {r["kind"] for r in rows} == {"binary", "export"}
    assert dict((r["kind"], r["size"]) for r in rows)["binary"] == len(payload_backup)

    # Файлы действительно лежат на диске и отдаются по ссылке «Скачать»
    from app.config import settings
    for row in rows:
        assert (settings.backup_dir / row["filename"]).exists()
    r = client.get(f"/backups/{rows[0]['id']}/download")
    assert r.status_code == 200 and len(r.content) > 0

    # За собой убрали: временных файлов на устройстве не осталось
    assert router.files == []


def test_manual_backup_does_not_prune_old_backup_sets(
    client, router, monkeypatch,
):
    """A manual backup may temporarily exceed N until a scheduled rule runs."""
    from app.config import settings
    from app.database import execute, utcnow

    monkeypatch.setattr(settings, "backup_transport", "ftp")
    payload = b"new backup"

    original = router._handle
    with FakeFtp({}, username="tikpilot", password="s3cret") as ftp:
        response = client.post("/api/devices", data={
            "name": "retention-mixed",
            "host": "127.0.0.1",
            "api_port": str(router.port),
            "ftp_port": str(ftp.port),
            "username": "tikpilot",
            "password": "s3cret",
            "enabled": "1",
        })
        device_id = response.json()["id"]

        # Older sets come from different origins and contain different formats.
        source_sets = {
            101: (("binary", ".backup"), ("export", ".rsc")),
            102: (("export", ".rsc"),),
            103: (("binary", ".backup"),),
        }
        for source_job_id, files in source_sets.items():
            for kind, suffix in files:
                filename = f"retention-mixed-{source_job_id}{suffix}"
                (settings.backup_dir / filename).write_bytes(b"old")
                execute(
                    "INSERT INTO backups (device_id, device_name, job_id, kind, filename, size, created_at) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (device_id, "retention-mixed", source_job_id, kind, filename, 3, utcnow()),
                )

        def handle(command, attrs):
            result = original(command, attrs)
            if command == "/system/backup/save":
                ftp.files[attrs["name"] + ".backup"] = payload
            elif command == "/export":
                ftp.files[attrs["file"] + ".rsc"] = payload
            return result

        router._handle = handle  # type: ignore[method-assign]
        try:
            job = _run_and_wait(client, "backup", [device_id], {
                "do_binary": "1",
                "do_export": "1",
                "cleanup": "1",
            })
        finally:
            router._handle = original  # type: ignore[method-assign]

    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))
    assert item["status"] == "ok", item["result"]
    rows = query("SELECT * FROM backups WHERE device_id = ?", (device_id,))
    assert len(rows) == 6
    assert sum(row["kind"] == "binary" for row in rows) == 3
    assert sum(row["kind"] == "export" for row in rows) == 3
    assert {row["kind"] for row in query(
        "SELECT kind FROM backups WHERE job_id = ?", (job["id"],)
    )} == {"binary", "export"}


def test_one_off_scheduled_backup_does_not_trigger_retention(
    client, router, monkeypatch,
):
    """A deferred one-off job is not a recurring backup-schedule trigger."""
    from app import worker
    from app.config import settings
    from app.database import execute, query, utcnow

    monkeypatch.setattr(settings, "backup_transport", "ftp")
    original = router._handle

    with FakeFtp({}, username="tikpilot", password="s3cret") as ftp:
        response = client.post("/api/devices", data={
            "name": "retention-one-off",
            "host": "127.0.0.1",
            "api_port": str(router.port),
            "ftp_port": str(ftp.port),
            "username": "tikpilot",
            "password": "s3cret",
            "enabled": "1",
        })
        device_id = response.json()["id"]
        for old_copy in range(3):
            filename = f"retention-one-off-old-{old_copy}.backup"
            (settings.backup_dir / filename).write_bytes(b"old")
            execute(
                "INSERT INTO backups (device_id, device_name, job_id, kind, filename, size, created_at) "
                "VALUES (?,?,?, 'binary', ?,3,?)",
                (device_id, "retention-one-off", 400 + old_copy, filename, utcnow()),
            )

        def handle(command, attrs):
            result = original(command, attrs)
            if command == "/system/backup/save":
                ftp.files[attrs["name"] + ".backup"] = b"one-off"
            return result

        router._handle = handle  # type: ignore[method-assign]
        monkeypatch.setattr(worker, "notify", lambda: None)
        try:
            future = (
                _dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(days=1)
            ).strftime("%Y-%m-%d %H:%M:%S")
            job_id = worker.create_job(
                "backup",
                [device_id],
                {"do_binary": "1", "do_export": ""},
                "admin",
                scheduled_at=future,
            )
            worker._run_job(job_id)
        finally:
            router._handle = original  # type: ignore[method-assign]

    rows = query("SELECT * FROM backups WHERE device_id = ?", (device_id,))
    assert len(rows) == 4
    assert any(row["job_id"] == job_id for row in rows)


def test_upgrade_backup_does_not_prune_until_scheduled_run(
    client, router, monkeypatch,
):
    """An upgrade backup can exceed N until the next scheduled rule runs."""
    from app.config import settings
    from app.database import execute, utcnow

    monkeypatch.setattr(settings, "backup_transport", "ftp")
    router.latest_version = "7.20.1"

    def fail_download(self, timeout):
        raise DeviceError("test package download failure")

    monkeypatch.setattr(MikroTik, "download_update", fail_download)
    original = router._handle

    with FakeFtp({}, username="tikpilot", password="s3cret") as ftp:
        response = client.post("/api/devices", data={
            "name": "retention-upgrade-failure",
            "host": "127.0.0.1",
            "api_port": str(router.port),
            "ftp_port": str(ftp.port),
            "username": "tikpilot",
            "password": "s3cret",
            "enabled": "1",
        })
        device_id = response.json()["id"]

        for kind, suffix in (("binary", ".backup"), ("export", ".rsc")):
            for old_copy in range(2):
                filename = f"retention-old-{old_copy}{suffix}"
                (settings.backup_dir / filename).write_bytes(b"old")
                execute(
                    "INSERT INTO backups (device_id, device_name, job_id, kind, filename, size, created_at) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (device_id, "retention-upgrade-failure", 200 + old_copy,
                     kind, filename, 3, utcnow()),
                )

        def handle(command, attrs):
            result = original(command, attrs)
            if command == "/system/backup/save":
                ftp.files[attrs["name"] + ".backup"] = b"new binary"
            elif command == "/export":
                ftp.files[attrs["file"] + ".rsc"] = b"new export"
            return result

        router._handle = handle  # type: ignore[method-assign]
        try:
            job = _run_and_wait(client, "upgrade_ros", [device_id], {
                "channel": "",
                "make_backup": "1",
                "do_binary": "1",
                "do_export": "1",
                "show_sensitive": "",
                "wait_back": "0",
                "batch_size": "0",
            })
        finally:
            router._handle = original  # type: ignore[method-assign]

    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))
    assert item["status"] == "error"
    assert "test package download failure" in item["result"]
    assert router.rebooted is False
    rows = query("SELECT * FROM backups WHERE device_id = ?", (device_id,))
    assert len(rows) == 6
    assert {row["kind"] for row in rows} == {"binary", "export"}
    assert {row["job_id"] for row in rows} == {200, 201, job["id"]}


def test_scheduled_router_backup_uses_rule_set_limit(
    client, router, monkeypatch,
):
    """A scheduled backup prunes mixed-origin sets, counting paired formats once."""
    from app import worker
    from app.config import settings
    from app.database import execute, query, query_one, utcnow

    monkeypatch.setattr(settings, "backup_transport", "ftp")
    response = client.post("/api/backup-schedules", json={
        "target": "all",
        "at_time": "03:00",
        "keep": 1,
        "do_binary": True,
        "do_export": True,
    })
    assert response.status_code == 200, response.text
    rule = query_one("SELECT * FROM backup_schedules ORDER BY id DESC LIMIT 1")
    execute("UPDATE backup_schedules SET keep = 1 WHERE id = ?", (rule["id"],))
    rule = query_one("SELECT * FROM backup_schedules WHERE id = ?", (rule["id"],))

    original = router._handle
    with FakeFtp({}, username="tikpilot", password="s3cret") as ftp:
        response = client.post("/api/devices", data={
            "name": "retention-scheduled",
            "host": "127.0.0.1",
            "api_port": str(router.port),
            "ftp_port": str(ftp.port),
            "username": "tikpilot",
            "password": "s3cret",
            "enabled": "1",
        })
        device_id = response.json()["id"]
        source_sets = {
            301: (("binary", ".backup"), ("export", ".rsc")),
            302: (("export", ".rsc"),),
            303: (("binary", ".backup"),),
        }
        backup_subdir = settings.backup_dir / f"{device_id}-retention-scheduled"
        backup_subdir.mkdir(parents=True, exist_ok=True)
        for source_job_id, files in source_sets.items():
            for kind, suffix in files:
                filename = f"retention-scheduled-{source_job_id}{suffix}"
                path = backup_subdir / filename
                path.write_bytes(b"old")
                relative_filename = str(path.relative_to(settings.backup_dir))
                execute(
                    "INSERT INTO backups (device_id, device_name, job_id, kind, filename, size, created_at) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (device_id, "retention-scheduled", source_job_id, kind,
                     relative_filename, 3, utcnow()),
                )

        def handle(command, attrs):
            result = original(command, attrs)
            if command == "/system/backup/save":
                ftp.files[attrs["name"] + ".backup"] = b"new binary"
            elif command == "/export":
                ftp.files[attrs["file"] + ".rsc"] = b"new export"
            return result

        router._handle = handle  # type: ignore[method-assign]
        monkeypatch.setattr(worker, "notify", lambda: None)
        prune_statuses = []
        original_prune = worker.prune_backups

        def track_prune_status(device_ids, keep):
            status = query_one("SELECT status FROM jobs WHERE id = ?", (job_id,))
            prune_statuses.append((status["status"], keep))
            return original_prune(device_ids, keep)

        try:
            response = client.post(f"/api/backup-schedules/{rule['id']}/run")
            assert response.status_code == 200, response.text
            job = query_one(
                "SELECT * FROM jobs WHERE schedule_id = ? ORDER BY id DESC LIMIT 1",
                (rule["id"],),
            )
            job_id = int(job["id"])
            monkeypatch.setattr(worker, "prune_backups", track_prune_status)
            worker._run_job(job_id)
        finally:
            router._handle = original  # type: ignore[method-assign]

    rows = query("SELECT * FROM backups WHERE device_id = ?", (device_id,))
    assert len(rows) == 2
    assert sum(row["kind"] == "binary" for row in rows) == 1
    assert sum(row["kind"] == "export" for row in rows) == 1
    assert {row["job_id"] for row in rows} == {job_id}
    assert query_one(
        "SELECT keep FROM backup_schedules WHERE id = ?", (rule["id"],)
    )["keep"] == 1
    assert prune_statuses == [("running", 1)]


def test_scheduled_retention_prunes_successful_devices_only(
    client, router, monkeypatch,
):
    """A failed device keeps its history while successful devices are pruned."""
    from app import worker
    from app.config import settings
    from app.database import execute, query, query_one, utcnow

    successful_device = _add_device(client, router, "retention-success")
    failed_device = _add_device(client, router, "retention-failed")
    response = client.post("/api/backup-schedules", json={
        "target": "all",
        "at_time": "03:00",
        "keep": 1,
    })
    assert response.status_code == 200, response.text
    rule = query_one("SELECT id FROM backup_schedules ORDER BY id DESC LIMIT 1")

    monkeypatch.setattr(worker, "notify", lambda: None)
    job_id = worker.create_job(
        "backup",
        [successful_device, failed_device],
        {"_scheduled_keep": 1},
        "scheduler",
        schedule_id=int(rule["id"]),
    )

    paths = {}
    orphan_paths = {}
    unrelated_path = None
    for device_id, name, old_job_id, current_kind in (
        (successful_device, "retention-success", 501, "export"),
        (failed_device, "retention-failed", 502, "binary"),
    ):
        device_dir = settings.backup_dir / f"{device_id}-{name}"
        device_dir.mkdir(parents=True, exist_ok=True)
        old_path = device_dir / f"{name}-old.rsc"
        current_path = device_dir / f"{name}-current{'.rsc' if current_kind == 'export' else '.backup'}"
        orphan_path = device_dir / f"{name}_20261201-030000.rsc"
        old_path.write_bytes(b"old")
        current_path.write_bytes(b"current")
        orphan_path.write_bytes(b"orphaned legacy backup")
        if device_id == successful_device:
            os.utime(orphan_path, (1_600_000_000, 1_600_000_000))
        paths[name] = (old_path, current_path)
        orphan_paths[name] = orphan_path
        if device_id == successful_device:
            unrelated_path = device_dir / "operator-notes.rsc"
            unrelated_path.write_text("not a generated backup", encoding="utf-8")
        for backup_job_id, path, kind in (
            (old_job_id, old_path, "export"),
            (job_id, current_path, current_kind),
        ):
            execute(
                "INSERT INTO backups (device_id, device_name, job_id, kind, filename, size, created_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (
                    device_id,
                    name,
                    backup_job_id,
                    kind,
                    str(path.relative_to(settings.backup_dir)),
                    path.stat().st_size,
                    utcnow(),
                ),
            )

    def finish_item(job_id, action, item, params):
        status = "ok" if item["device_id"] == successful_device else "error"
        execute(
            "UPDATE job_items SET status = ?, finished_at = ? WHERE id = ?",
            (status, utcnow(), item["id"]),
        )

    monkeypatch.setattr(worker, "_run_item", finish_item)
    worker._run_job(job_id)

    successful_rows = query(
        "SELECT job_id FROM backups WHERE device_id = ?", (successful_device,)
    )
    failed_rows = query(
        "SELECT job_id FROM backups WHERE device_id = ?", (failed_device,)
    )
    assert [row["job_id"] for row in successful_rows] == [job_id]
    assert {row["job_id"] for row in failed_rows} == {502, job_id}
    assert paths["retention-success"][0].exists() is False
    assert all(path.exists() for path in paths["retention-failed"])
    assert orphan_paths["retention-success"].exists() is False
    assert orphan_paths["retention-failed"].exists()
    assert unrelated_path is not None and unrelated_path.exists()


def test_backup_downloaded_over_sftp(client, router, monkeypatch):
    """
    Бэкап забирается по SSH, когда FTP на точке выключен.

    Просьба из issue #3: FTP это отдельная служба с паролем в открытом виде,
    а SSH на точке включён и так. Проверяется настоящим сервером SFTP,
    а не моком: половина ошибок здесь в подсистеме и в правах на файл.
    """
    import tempfile
    from pathlib import Path

    from app.config import settings as app_settings
    from app.crypto import encrypt
    from app.database import execute
    from tests.fake_ssh import FakeSSH

    payload_backup = b"\x88\xac\x00\x00FAKE-BINARY-BACKUP" * 8
    payload_export = "# test export\n/ip address\nadd address=10.0.0.2/24\n".encode()

    monkeypatch.setattr(app_settings, "backup_transport", "sftp")
    ssh = FakeSSH(root=tempfile.mkdtemp(prefix="sftp-backup-"))
    original = router._handle

    def handle(cmd, attrs):  # noqa: ANN001
        result = original(cmd, attrs)
        # Заглушка роутера «создала» файлы, значит они должны появиться
        # и в хранилище, из которого их отдаёт SFTP
        if cmd == "/system/backup/save":
            ssh.put(attrs["name"] + ".backup", payload_backup)
        elif cmd == "/export":
            ssh.put(attrs["file"] + ".rsc", payload_export)
        return result

    router._handle = handle  # type: ignore[method-assign]
    try:
        device_id = execute(
            "INSERT INTO devices (name, host, api_port, ssh_port, username, "
            "password_enc, enabled, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,1,datetime('now'),datetime('now'))",
            ("sftp-backup-rtr", "127.0.0.1", router.port, ssh.port,
             "tikpilot", encrypt("s3cret")),
        )

        job_id = client.post("/api/jobs", json={
            "action": "backup", "device_ids": [device_id],
            "params": {"do_binary": "1", "do_export": "1", "cleanup": "1"},
        }).json()["job_id"]

        for _ in range(120):
            if client.get(f"/api/jobs/{job_id}").json()["status"] == "done":
                break
            time.sleep(0.25)
    finally:
        router._handle = original  # type: ignore[method-assign]
        ssh.stop()

    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job_id,))
    assert item["status"] == "ok", item["result"]

    rows = query("SELECT * FROM backups WHERE device_id = ? ORDER BY kind", (device_id,))
    assert {r["kind"] for r in rows} == {"binary", "export"}
    sizes = {r["kind"]: r["size"] for r in rows}
    assert sizes["binary"] == len(payload_backup)
    assert sizes["export"] == len(payload_export)

    # Содержимое доехало целым, а не обрезанным на первом блоке
    binary = next(r for r in rows if r["kind"] == "binary")
    assert Path(app_settings.backup_dir, binary["filename"]).read_bytes() == payload_backup


def test_backup_falls_back_to_ftp_when_ssh_is_closed(client, router, monkeypatch):
    """
    При `auto` недоступный SSH не ломает бэкап: панель уходит на FTP.

    Это условие совместимости. На парке, где SSH закрыт или у пользователя
    нет политики «ssh», обновление панели не должно отнимать работающие
    бэкапы.
    """
    import socket

    from app.config import settings as app_settings
    from app.crypto import encrypt
    from app.database import execute

    payload = b"FALLBACK" * 10
    monkeypatch.setattr(app_settings, "backup_transport", "auto")

    # Порт, который точно никто не слушает: заняли и сразу отпустили
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    dead_port = probe.getsockname()[1]
    probe.close()

    with FakeFtp({}, username="tikpilot", password="s3cret") as ftp:
        original = router._handle

        def handle(cmd, attrs):  # noqa: ANN001
            result = original(cmd, attrs)
            if cmd == "/system/backup/save":
                ftp.files[attrs["name"] + ".backup"] = payload
            return result

        router._handle = handle  # type: ignore[method-assign]
        try:
            device_id = execute(
                "INSERT INTO devices (name, host, api_port, ftp_port, ssh_port, "
                "username, password_enc, enabled, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?,1,datetime('now'),datetime('now'))",
                ("fallback-rtr", "127.0.0.1", router.port, ftp.port, dead_port,
                 "tikpilot", encrypt("s3cret")),
            )

            job_id = client.post("/api/jobs", json={
                "action": "backup", "device_ids": [device_id],
                "params": {"do_binary": "1", "do_export": "0", "cleanup": "1"},
            }).json()["job_id"]

            for _ in range(120):
                if client.get(f"/api/jobs/{job_id}").json()["status"] == "done":
                    break
                time.sleep(0.25)
        finally:
            router._handle = original  # type: ignore[method-assign]

    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job_id,))
    assert item["status"] == "ok", item["result"]
    row = query_one("SELECT size FROM backups WHERE device_id = ?", (device_id,))
    assert row["size"] == len(payload), "файл не забрали по FTP"


# ------------------------------------------------------ RouterOS updates
def test_check_updates_reports_available_version(router):
    router.latest_version = "7.20.1"
    with MikroTik(_device(router), "s3cret") as mt:
        info = mt.update_info()
    assert info["installed-version"] == "7.14.3"
    assert info["latest-version"] == "7.20.1"


@pytest.mark.slow
def test_wait_until_back_survives_reboot(router):
    """The client waits for the device to return after rebooting."""
    router.reboot_seconds = 2.0
    with MikroTik(_device(router), "s3cret") as mt:
        mt.cmd_fire_and_forget("/system/reboot")
        seconds = mt.wait_until_back(timeout=30)
        assert mt.system_info()["ros_version"].startswith("7.14")
    assert 0 <= seconds <= 30


@pytest.mark.slow
def test_wait_until_back_times_out(router):
    """A missing device produces a clear timeout error instead of hanging."""
    router.reboot_seconds = 60.0
    with MikroTik(_device(router), "s3cret") as mt:
        mt.cmd_fire_and_forget("/system/reboot")
        with pytest.raises(DeviceError) as exc:
            mt.wait_until_back(timeout=4)
    assert "did not come back after the reboot" in str(exc.value)


def test_version_parsing_and_comparison():
    """
    Versions cannot be compared as strings: "7.9" sorts above "7.21"
    lexically, but is lower numerically. This broke the update indicator.
    """
    from app.mikrotik import compare_versions, is_newer, parse_version

    assert parse_version("7.23.1 (stable)") == (7, 23, 1)
    assert parse_version("7.21.5") == (7, 21, 5)
    assert parse_version("7.24beta3") == (7, 24)
    assert parse_version("") == ()

    assert compare_versions("7.23.1", "7.21.5") == 1      # 23 is newer than 21
    assert compare_versions("7.9", "7.21") == -1          # compare numerically
    assert compare_versions("7.23", "7.23.0") == 0        # missing parts are zeroes
    assert compare_versions("7.23.1 (stable)", "7.23.1") == 0
    assert compare_versions("", "7.1") is None            # unknown versions are incomparable

    assert is_newer("7.21.5", "7.23.1") is False          # long-term is older
    assert is_newer("7.23.1", "7.21.5") is True


def test_downgrade_is_refused(client, router):
    """
    A downgrade is neither run nor presented as an upgrade.

    For example, a device on 7.23.1 (stable) may be switched to long-term,
    where only 7.21.5 is available. RouterOS ignores that install request, so
    waiting for a reboot would never finish.
    """
    router.version = "7.23.1"
    router.latest_version = "7.21.5"
    device_id = _add_device(client, router, "down-guard")

    job = _run_and_wait(client, "upgrade_ros", [device_id],
                        {"channel": "long-term", "make_backup": "", "wait_back": "40",
                         "batch_size": "0"})
    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))

    assert item["status"] == "ok"
    assert "This is a downgrade" in item["result"]
    assert router.install_count == 0            # the device was not modified
    assert router.version == "7.23.1"


def test_downgrade_not_shown_as_available_update(client, router):
    """Do not show a downgrade as an available update."""
    router.version = "7.23.1"
    router.latest_version = "7.21.5"
    device_id = _add_device(client, router, "down-badge")

    _run_and_wait(client, "check_updates", [device_id], {"channel": "long-term"})

    from app.routes.devices import _fetch_devices

    row = next(d for d in _fetch_devices() if d["id"] == device_id)
    assert row["update_available"] is False
    assert row["ahead_of_channel"] is True

    # The "update available" filter must not include it.
    assert "down-badge" not in client.get("/devices/rows?status=update").text
    # The full list shows the accurate status.
    assert "down-badge" in client.get("/devices/rows").text


def test_check_updates_explains_newer_than_channel(client, router):
    """The update check explains when the installed version is ahead of a channel."""
    router.version = "7.23.1"
    router.latest_version = "7.21.5"
    device_id = _add_device(client, router, "down-check")

    job = _run_and_wait(client, "check_updates", [device_id], {"channel": "long-term"})
    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))

    assert item["status"] == "ok"
    assert "is newer than" in item["result"]
    assert "would be a downgrade" in item["result"]


def test_upgrade_backup_defaults_preserve_both_formats_and_opt_out_of_secrets(client):
    """The upgrade form defaults to both formats without plaintext secrets."""
    actions = client.get("/api/actions").json()
    upgrade = next(action for action in actions if action["name"] == "upgrade_ros")
    params = {param["name"]: param for param in upgrade["params"]}

    assert params["do_binary"]["default"] == "1"
    assert params["do_export"]["default"] == "1"
    assert params["show_sensitive"]["default"] in ("", "0")
    assert "plain text" in params["show_sensitive"]["help"].lower()
    assert ".rsc" in params["do_export"]["label"]

    client.get("/lang/it", follow_redirects=False)
    localized_actions = client.get("/api/actions").json()
    localized_upgrade = next(
        action for action in localized_actions if action["name"] == "upgrade_ros"
    )
    localized_params = {param["name"]: param for param in localized_upgrade["params"]}
    assert "in chiaro" in localized_params["show_sensitive"]["help"]
    client.get("/lang/en", follow_redirects=False)


def test_upgrade_rejects_empty_backup_selection_before_queueing(client, router):
    """An enabled pre-upgrade backup must select at least one file format."""
    from app.database import query_one

    router.latest_version = None
    device_id = _add_device(client, router, "up-empty-backup")
    before = query_one("SELECT COUNT(*) AS total FROM jobs")["total"]

    response = client.post("/api/jobs", json={
        "action": "upgrade_ros",
        "device_ids": [device_id],
        "params": {
            "make_backup": "1",
            "do_binary": "",
            "do_export": "",
        },
    })

    assert response.status_code == 400, response.text
    assert query_one("SELECT COUNT(*) AS total FROM jobs")["total"] == before


def test_upgrade_can_take_only_a_text_export_before_install(client, router, monkeypatch):
    """Selecting only .rsc creates no binary backup before the upgrade."""
    from app.config import settings

    monkeypatch.setattr(settings, "backup_transport", "ftp")
    router.latest_version = "7.20.1"
    payload = b"# sensitive-free text export\n/system identity\n"
    original = router._handle

    with FakeFtp({}, username="tikpilot", password="s3cret") as ftp:
        def handle(command, attrs):
            result = original(command, attrs)
            if command == "/system/backup/save":
                ftp.files[attrs["name"] + ".backup"] = b"binary"
            elif command == "/export":
                ftp.files[attrs["file"] + ".rsc"] = payload
            return result

        router._handle = handle  # type: ignore[method-assign]
        try:
            response = client.post("/api/devices", data={
                "name": "up-rsc-only",
                "host": "127.0.0.1",
                "api_port": str(router.port),
                "ftp_port": str(ftp.port),
                "username": "tikpilot",
                "password": "s3cret",
                "enabled": "1",
            })
            device_id = response.json()["id"]
            job = _run_and_wait(client, "upgrade_ros", [device_id], {
                "channel": "",
                "make_backup": "1",
                "do_binary": "",
                "do_export": "1",
                "show_sensitive": "",
                "wait_back": "0",
                "batch_size": "0",
            })
        finally:
            router._handle = original  # type: ignore[method-assign]

    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))
    assert item["status"] == "ok", item["result"]
    rows = query("SELECT * FROM backups WHERE device_id = ?", (device_id,))
    assert {row["kind"] for row in rows} == {"export"}
    assert "/export" in router.executed
    assert "/system/backup/save" not in router.executed


def test_upgrade_aborts_when_sensitive_export_is_not_supported(client, router, monkeypatch):
    """Do not replace an explicitly requested sensitive export with a plain one."""
    from app.config import settings

    monkeypatch.setattr(settings, "backup_transport", "ftp")
    router.latest_version = "7.20.1"
    original = router._handle

    with FakeFtp({}, username="tikpilot", password="s3cret") as ftp:
        def handle(command, attrs):
            result = original(command, attrs)
            if command == "/export":
                ftp.files[attrs["file"] + ".rsc"] = b"# export without secrets"
            return result

        router._handle = handle  # type: ignore[method-assign]
        try:
            response = client.post("/api/devices", data={
                "name": "up-sensitive-unsupported",
                "host": "127.0.0.1",
                "api_port": str(router.port),
                "ftp_port": str(ftp.port),
                "username": "tikpilot",
                "password": "s3cret",
                "enabled": "1",
            })
            device_id = response.json()["id"]
            job = _run_and_wait(client, "upgrade_ros", [device_id], {
                "channel": "",
                "make_backup": "1",
                "do_binary": "",
                "do_export": "1",
                "show_sensitive": "1",
                "wait_back": "0",
                "batch_size": "0",
            })
        finally:
            router._handle = original  # type: ignore[method-assign]

    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))
    assert item["status"] == "error"
    assert "backup failed" in item["result"].lower()
    assert router.executed.count("/export") == 1
    assert router.install_count == 0


def test_upgrade_skipped_when_already_current(client, router):
    """Do not contact the device for an update when none is available."""
    router.latest_version = None
    device_id = _add_device(client, router, "up-current")

    job = _run_and_wait(client, "upgrade_ros", [device_id],
                        {"channel": "", "make_backup": "", "wait_back": "0", "batch_size": "0"})
    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))

    assert item["status"] == "ok"
    assert "already up to date" in item["result"].lower()
    assert router.install_count == 0
    assert router.rebooted is False


@pytest.mark.slow
def test_upgrade_installs_waits_and_verifies_version(client, router):
    """Exercise the full install, reboot, return, and version-verification cycle."""
    router.latest_version = "7.20.1"
    router.reboot_seconds = 2.0
    device_id = _add_device(client, router, "up-full")

    job = _run_and_wait(client, "upgrade_ros", [device_id],
                        {"channel": "long-term", "make_backup": "", "wait_back": "40",
                         "batch_size": "0"})
    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))

    assert item["status"] == "ok", item["result"]
    assert "7.14.3 → 7.20.1" in item["result"]
    assert "back online after" in item["result"]
    assert router.install_count == 1
    assert router.channel == "long-term"          # the channel was changed
    assert router.version == "7.20.1"

    # The device record now contains the updated version.
    device = query_one("SELECT * FROM devices WHERE id = ?", (device_id,))
    assert device["ros_version"].startswith("7.20.1")
    assert device["architecture"] == "arm64"


@pytest.mark.slow
def test_slow_link_download_does_not_reboot_early(client, router):
    """
    A slow download keeps the device online until it is complete.

    Previously, install downloaded packages before rebooting. The device still
    responded during the download, so the upgrade was incorrectly reported as
    failed while waiting for it to return.
    """
    router.latest_version = "7.20.1"
    router.download_seconds = 4.0        # simulate a slow link
    router.reboot_seconds = 2.0
    device_id = _add_device(client, router, "slow-link")

    job = _run_and_wait(client, "upgrade_ros", [device_id],
                        {"channel": "", "make_backup": "", "wait_back": "60",
                         "download_timeout": "60", "batch_size": "0"}, timeout=120)
    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))

    assert item["status"] == "ok", item["result"]
    assert "packages downloaded in" in item["result"]
    assert "reboot started after" in item["result"]
    assert router.download_count == 1
    assert router.version == "7.20.1"


def test_upgrade_does_not_use_install_command(client, router):
    """
    Upgrade uses download followed by reboot, not the combined install command.

    The install command combines download and reboot into one operation.
    """
    router.latest_version = "7.20.1"
    router.reboot_seconds = 1.0
    device_id = _add_device(client, router, "no-install-cmd")

    router.executed.clear()
    _run_and_wait(client, "upgrade_ros", [device_id],
                  {"channel": "", "make_backup": "", "wait_back": "0",
                   "download_timeout": "30", "batch_size": "0"})

    assert "/system/package/update/install" not in router.executed
    assert "/system/package/update/download" in router.executed
    assert "/system/reboot" in router.executed


@pytest.mark.slow
def test_failed_download_leaves_device_untouched(client, router):
    """Do not reboot the device when its update download fails."""
    router.latest_version = "7.20.1"
    router.download_seconds = 60.0       # не успеет за отведённое время
    device_id = _add_device(client, router, "slow-fail")

    job = _run_and_wait(client, "upgrade_ros", [device_id],
                        {"channel": "", "make_backup": "", "wait_back": "30",
                         "download_timeout": "3", "batch_size": "0"}, timeout=90)
    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))

    assert item["status"] == "error"
    assert "did not finish downloading" in item["result"]
    assert "still on its previous version" in item["result"]
    assert router.rebooted is False
    assert router.version == "7.14.3"


@pytest.mark.slow
def test_delayed_reboot_is_awaited(client, router):
    """
    The device may not disconnect immediately after the reboot command.

    Do not mistake a device that is still online for one that has rebooted.
    """
    router.latest_version = "7.20.1"
    router.reboot_delay = 3.0            # связь пропадёт только через 3 с
    router.reboot_seconds = 2.0
    device_id = _add_device(client, router, "slow-reboot")

    job = _run_and_wait(client, "upgrade_ros", [device_id],
                        {"channel": "", "make_backup": "", "wait_back": "60",
                         "download_timeout": "30", "batch_size": "0"}, timeout=120)
    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))

    assert item["status"] == "ok", item["result"]
    assert "7.14.3 → 7.20.1" in item["result"]
    assert router.version == "7.20.1"


def test_small_flash_device_is_not_blocked_in_advance(client, router):
    """
    Do not reject an update in advance on devices with little flash storage.

    A hAP ac lite with 16 MiB of flash can have less than two megabytes free
    and still update successfully. A previous 15 MiB threshold rejected many
    such devices unnecessarily. RouterOS knows the actual space requirement.
    """
    router.latest_version = "7.20.1"
    router.reboot_seconds = 1.0
    device_id = _add_device(client, router, "small-flash")

    # The router stub is shared for the test run, so restore the modified
    # storage values. Otherwise later tests inherit a nearly full device and
    # may fail depending on test ordering or partitioning.
    was_free, was_total = router.free_space, router.total_space
    router.free_space = 1_500_000      # about 1.4 MiB on a 16 MiB device
    router.total_space = 16 * 1024 * 1024
    try:
        job = _run_and_wait(client, "upgrade_ros", [device_id],
                            {"channel": "", "make_backup": "", "wait_back": "0",
                             "download_timeout": "20", "batch_size": "0"})
        item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))

        assert item["status"] == "ok", item["result"]
        assert router.version == "7.20.1"
    finally:
        router.free_space, router.total_space = was_free, was_total


def test_disk_space_error_explains_what_to_do(client, router):
    """Explain how to recover when the device really runs out of disk space."""
    router.latest_version = "7.20.1"
    original = router._handle

    def handle(cmd, attrs):
        if cmd == "/system/package/update/print":
            rows = original(cmd, attrs)
            if router.downloaded or router._download_done_at:
                rows[0]["status"] = (
                    "ERROR: not enough disk space, 7.3MiB is required and only 0.3MiB is free"
                )
            return rows
        return original(cmd, attrs)

    router._handle = handle  # type: ignore[method-assign]
    device_id = _add_device(client, router, "no-flash-space")

    job = _run_and_wait(client, "upgrade_ros", [device_id],
                        {"channel": "", "make_backup": "", "wait_back": "20",
                         "download_timeout": "15", "batch_size": "0"})
    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))

    assert item["status"] == "error"
    # Preserve the figures reported by the device.
    assert "7.3MiB is required" in item["result"]
    assert "Not enough flash space" in item["result"]
    assert "netinstall" in item["result"]
    assert router.rebooted is False


def test_upgrade_aborts_when_backup_fails(client, router):
    """Без резервной копии обновление не начинается."""
    router.latest_version = "7.20.1"
    # FTP-порт заведомо нерабочий -> скачать бэкап не выйдет
    device_id = _add_device(client, router, "up-nobackup", ftp_port=1)

    job = _run_and_wait(client, "upgrade_ros", [device_id],
                        {"channel": "", "make_backup": "1", "wait_back": "0", "batch_size": "0"})
    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))

    assert item["status"] == "error"
    assert "backup failed" in item["result"].lower()
    assert router.install_count == 0              # устройство не тронуто


def test_upgrade_reports_unexpected_version(client, router):
    """Вернулась не та версия, что ожидали — это ошибка, а не успех."""
    router.latest_version = "7.20.1"
    # Устройство «соврало»: обещает 7.20.1, но после перезагрузки версия прежняя
    original = router._handle

    def handle(cmd, attrs):
        if cmd == "/system/reboot":
            router.rebooted = True
            router._go_offline()
            return []                              # версия не меняется
        return original(cmd, attrs)

    router._handle = handle  # type: ignore[method-assign]
    router.reboot_seconds = 1.0
    device_id = _add_device(client, router, "up-mismatch")

    job = _run_and_wait(client, "upgrade_ros", [device_id],
                        {"channel": "", "make_backup": "", "wait_back": "30",
                         "download_timeout": "20", "batch_size": "0"})
    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))

    assert item["status"] == "error"
    assert "expected 7.20.1" in item["result"]


def test_batches_are_processed_with_pause(client, router):
    """Пачки: 4 устройства по 2 штуки с паузой — задача занимает заметное время."""
    router.latest_version = None                   # обновлять нечего, проверяем только разбиение
    ids = [_add_device(client, router, f"batch-{i}") for i in range(4)]

    started = time.time()
    job = _run_and_wait(client, "upgrade_ros", ids,
                        {"channel": "", "make_backup": "", "wait_back": "0",
                         "batch_size": "2", "batch_pause": "2"}, timeout=60)
    elapsed = time.time() - started

    assert job["ok_count"] == 4
    # Две паузы между тремя... точнее: 2 пачки -> 1 пауза по 2 секунды
    assert elapsed >= 2, f"пауза между пачками не выдержана ({elapsed:.1f} с)"


@pytest.mark.slow
def test_routerboard_upgraded_after_ros(client, router):
    router.latest_version = "7.20.1"
    router.upgrade_firmware = "7.20.1"
    router.reboot_seconds = 1.0
    device_id = _add_device(client, router, "up-rb")

    job = _run_and_wait(client, "upgrade_ros", [device_id],
                        {"channel": "", "make_backup": "", "wait_back": "40",
                         "upgrade_routerboard": "1", "batch_size": "0"})
    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))

    assert item["status"] == "ok", item["result"]
    assert "RouterBOOT: 7.14.3 → 7.20.1" in item["result"]
    assert router.current_firmware == "7.20.1"


def test_routerboard_upgraded_when_ros_already_current(client, router):
    """RouterBOOT viene aggiornato anche senza un aggiornamento RouterOS."""
    router.version = "7.25.1"
    router.latest_version = router.version
    router.current_firmware = "7.25"
    router.upgrade_firmware = "7.25.1"
    # The test checks the refreshed firmware value, not reboot timing.
    router.reboot_seconds = 0.0
    device_id = _add_device(client, router, "up-rb-current-ros")

    job = _run_and_wait(client, "upgrade_ros", [device_id],
                        {"channel": "", "make_backup": "", "wait_back": "40",
                         "upgrade_routerboard": "1", "batch_size": "0"})
    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))

    assert item["status"] == "ok", item["result"]
    assert "RouterBOOT: 7.25 → 7.25.1" in item["result"]
    assert router.current_firmware == "7.25.1"
    assert router.download_count == 0
    assert "/system/routerboard/upgrade" in router.executed
    assert router.rebooted is True
    assert query_one(
        "SELECT current_firmware FROM devices WHERE id=?", (device_id,)
    )["current_firmware"] == "7.25.1"


def test_routerboard_can_upgrade_when_routeros_is_ahead_of_selected_channel(client, router):
    router.version = "7.25.1"
    router.latest_version = "7.20.1"
    router.current_firmware = "7.25"
    router.upgrade_firmware = "7.25.1"
    device_id = _add_device(client, router, "up-rb-ahead-channel")

    job = _run_and_wait(
        client, "upgrade_ros", [device_id],
        {"channel": "", "make_backup": "", "wait_back": "0",
         "upgrade_routerboard": "1", "batch_size": "0"},
    )
    item = query_one("SELECT * FROM job_items WHERE job_id=?", (job["id"],))

    assert item["status"] == "ok", item["result"]
    assert router.current_firmware == "7.25.1"
    assert "/system/routerboard/upgrade" in router.executed


def test_device_detail_shows_routerboard_versions_and_preselects_update(client, router):
    from app.database import execute

    device_id = _add_device(client, router, "detail-routerboard")
    execute(
        "UPDATE devices SET current_firmware=?, upgrade_firmware=? WHERE id=?",
        ("7.24", "7.25", device_id),
    )

    page = client.get(f"/devices/{device_id}").text

    assert "RouterBOOT" in page
    assert "7.24" in page
    assert "7.25" in page
    assert "upgrade_routerboard" in page
    script = client.get("/static/app.js").text
    assert "field.type === 'checkbox'" in script
    assert "field.checked" in script


def test_device_detail_does_not_offer_routerboard_update_when_firmware_matches(client, router):
    from app.database import execute

    device_id = _add_device(client, router, "detail-routerboard-current")
    execute(
        "UPDATE devices SET current_firmware=?, upgrade_firmware=? WHERE id=?",
        ("7.25", "7.25", device_id),
    )

    page = client.get(f"/devices/{device_id}").text

    assert "7.25" in page
    assert "upgrade_ros" not in page


def test_routerboard_update_runs_when_routeros_update_check_has_no_latest(router):
    from app.actions import act_upgrade_ros

    router.current_firmware = "7.24"
    router.upgrade_firmware = "7.25"
    with MikroTik(_device(router), "s3cret") as mt:
        mt.update_info = lambda **_kwargs: {
            "latest-version": "", "status": "update check unavailable",
        }
        result = act_upgrade_ros(
            mt, {"_info": {}}, {"upgrade_routerboard": "1", "wait_back": "0"},
        )

    assert "Could not check for updates" in result
    assert "RouterBOOT: 7.24 → 7.25" in result
    assert router.current_firmware == "7.25"
    assert "/system/routerboard/upgrade" in router.executed


def test_save_device_info_preserves_routerboard_values_when_optional_fields_missing(
    client, router,
):
    from app.database import execute, save_device_info

    device_id = _add_device(client, router, "cache-routerboard")
    execute(
        "UPDATE devices SET current_firmware=?, upgrade_firmware=? WHERE id=?",
        ("7.24", "7.25", device_id),
    )
    save_device_info(device_id, {"ros_version": "7.25.1"})

    cached = query_one(
        "SELECT current_firmware, upgrade_firmware FROM devices WHERE id=?",
        (device_id,),
    )
    assert cached["current_firmware"] == "7.24"
    assert cached["upgrade_firmware"] == "7.25"


def test_routerboard_upgrade_with_zero_return_wait_does_not_fail(client, router):
    """Con attesa zero il riavvio RouterBOOT viene inviato senza verificarne il ritorno."""
    router.version = "7.25.1"
    router.latest_version = router.version
    router.current_firmware = "7.25"
    router.upgrade_firmware = "7.25.1"
    device_id = _add_device(client, router, "up-rb-no-wait")

    job = _run_and_wait(client, "upgrade_ros", [device_id],
                        {"channel": "", "make_backup": "", "wait_back": "0",
                         "upgrade_routerboard": "1", "batch_size": "0"})
    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))

    assert item["status"] == "ok", item["result"]
    assert "return not checked" in item["result"]
    assert "/system/routerboard/upgrade" in router.executed
    assert router.rebooted is True


def test_update_badge_shown_in_device_list(client, router):
    """После проверки обновлений в списке появляется метка с новой версией."""
    router.latest_version = "7.20.1"
    device_id = _add_device(client, router, "up-badge")
    _run_and_wait(client, "check_updates", [device_id], {"channel": ""})

    html = client.get("/devices/rows").text
    assert "7.20.1" in html

    # И фильтр «есть обновление» его находит
    filtered = client.get("/devices/rows?status=update").text
    assert "up-badge" in filtered


# ------------------------------------------------------------- помощники
def _add_device(client, router: FakeRouter, name: str, ftp_port: int = 21,
                known_for_days: int = 400, *, api_port: int | None = None,
                use_ssl: bool = False, ssh_port: int = 22) -> int:
    """
    Добавить устройство, указывающее на заглушку.

    Дата заведения отодвигается назад, потому что почти каждый тест
    изображает точку, которая в панели давно: подкладывает события
    прошлой недели, считает доступность за месяц. Доступность считается
    только за время наблюдения, и точка, заведённая секунду назад, честно
    не наблюдалась ни в одном из этих окон.

    `known_for_days=0` оставляет её новой: это отдельный случай, и тесты
    про него просят его явно.
    """
    r = client.post("/api/devices", data={
        "name": name, "host": "127.0.0.1",
        "api_port": str(api_port if api_port is not None else router.port),
        "ftp_port": str(ftp_port), "ssh_port": str(ssh_port),
        "use_ssl": "1" if use_ssl else "",
        "username": "tikpilot", "password": "s3cret", "enabled": "1",
    })
    device_id = r.json()["id"]
    if known_for_days:
        from app.database import execute
        execute("UPDATE devices SET created_at = datetime('now', ?) WHERE id = ?",
                (f"-{int(known_for_days)} days", device_id))
    return device_id


def _run_and_wait(client, action: str, device_ids: list, params: dict, timeout: int = 90) -> dict:
    """Start a job and wait for it to finish."""
    r = client.post("/api/jobs", json={"action": action, "device_ids": device_ids, "params": params})
    assert r.status_code == 200, r.json()
    job_id = r.json()["job_id"]

    deadline = time.time() + timeout
    while time.time() < deadline:
        job = client.get(f"/api/jobs/{job_id}").json()
        if job["status"] in ("done", "cancelled"):
            job["id"] = job_id
            return job
        time.sleep(0.05)
    raise AssertionError(f"Job {job_id} did not finish within {timeout} s")


@contextlib.contextmanager
def _only_enabled_devices(device_ids: list[int]):
    """Temporarily scope shared test data to the devices a case exercises."""
    from app.database import execute_changes

    allowed = set(device_ids)
    enabled_ids = [
        row["id"] for row in query(
            "SELECT id FROM devices WHERE enabled = 1"
        )
        if row["id"] not in allowed
    ]
    try:
        for offset in range(0, len(enabled_ids), 500):
            batch = enabled_ids[offset:offset + 500]
            placeholders = ",".join("?" for _ in batch)
            execute_changes(
                f"UPDATE devices SET enabled = 0 WHERE id IN ({placeholders})", batch
            )
        yield
    finally:
        for offset in range(0, len(enabled_ids), 500):
            batch = enabled_ids[offset:offset + 500]
            placeholders = ",".join("?" for _ in batch)
            execute_changes(
                f"UPDATE devices SET enabled = 1 WHERE id IN ({placeholders})", batch
            )


def _run_monitor_cycle_for_device(device_id: int, *, full: bool = True) -> dict[str, int]:
    """Poll one test device without scanning rows accumulated by the shared client fixture."""
    from app import monitor

    with _only_enabled_devices([device_id]):
        return monitor.run_cycle(full=full)


def _run_latency_checks_for_device(device_id: int, cycles: int) -> None:
    """Repeat only the latency collector when a test does not need full polls."""
    from app import monitor

    device = dict(query_one("SELECT * FROM devices WHERE id = ?", (device_id,)))
    with monitor.pool.borrow(device) as mt:
        for _ in range(cycles):
            monitor._check_latency(device, mt)


# ------------------------------------------------------------- monitoring
def test_monitoring_reuses_one_session(client, router):
    """
    The key requirement: many checks use one connection and one login.

    Otherwise the router log fills with "user logged in" entries, and a stream
    of short TCP connections can trigger "possible SYN flooding on tcp port
    8728" warnings on low-end models.
    """
    from app.sessions import SessionPool

    device_id = _add_device(client, router, "mon-session")
    device = dict(query_one("SELECT * FROM devices WHERE id = ?", (device_id,)))

    router.connections = 0
    router.logins = 0
    local_pool = SessionPool()
    try:
        for _ in range(10):
            alive, error = local_pool.check(device)
            assert alive is True, error
    finally:
        local_pool.close_all()

    assert router.connections == 1, f"expected one connection, got {router.connections}"
    assert router.logins == 1, f"expected one login, got {router.logins}"


def test_session_recovers_after_reboot(client, router):
    """Reopen the session after reboot with exactly one additional login."""
    from app.sessions import SessionPool

    device_id = _add_device(client, router, "mon-session-reboot")
    device = dict(query_one("SELECT * FROM devices WHERE id = ?", (device_id,)))

    local_pool = SessionPool()
    try:
        assert local_pool.check(device)[0] is True
        router.connections = 0
        router.logins = 0

        # Simulate a reboot that breaks the existing session.
        router.reboot_seconds = 0
        local_pool._sessions[device_id].close()

        alive, error = local_pool.check(device)
        assert alive is True, error
        assert router.logins == 1, "reconnecting should require exactly one login"

        # Reuse the session for subsequent checks.
        router.logins = 0
        for _ in range(5):
            assert local_pool.check(device)[0] is True
        assert router.logins == 0
    finally:
        local_pool.close_all()


def test_full_poll_uses_the_same_session(client, router):
    """A full poll reuses the open session instead of creating another."""
    from app.sessions import SessionPool

    device_id = _add_device(client, router, "mon-session-full")
    device = dict(query_one("SELECT * FROM devices WHERE id = ?", (device_id,)))

    local_pool = SessionPool()
    try:
        local_pool.check(device)
        router.connections = 0
        router.logins = 0

        alive, error, info = local_pool.poll(device)
        assert alive is True, error
        assert info["ros_version"].startswith("7.")
        assert router.connections == 0 and router.logins == 0
    finally:
        local_pool.close_all()


def test_bad_credentials_are_not_retried_every_cycle(client, router):
    """
    Do not retry failed logins every minute when credentials are invalid.

    Repeated failures would flood the router's log with authentication errors.
    """
    from app.sessions import SessionPool

    r = client.post("/api/devices", data={
        "name": "mon-badpass", "host": "127.0.0.1", "api_port": str(router.port),
        "ftp_port": "21", "username": "tikpilot", "password": "wrong-password", "enabled": "1",
    })
    device = dict(query_one("SELECT * FROM devices WHERE id = ?", (r.json()["id"],)))

    router.connections = 0
    local_pool = SessionPool()
    try:
        first_alive, first_error = local_pool.check(device)
        assert first_alive is False
        assert "username or password" in first_error

        for _ in range(5):
            alive, error = local_pool.check(device)
            assert alive is False
            assert "retries are backed off" in error
    finally:
        local_pool.close_all()

    assert router.connections == 1, f"unexpected login retries: {router.connections}"


def test_mass_action_does_not_create_new_logins(client, router):
    """
    A bulk action uses the existing session.

    Previously, each job reset the session and the monitor logged in again.
    One "Check all" action therefore caused two logins per device.
    """
    from app import sessions

    device_id = _add_device(client, router, "job-reuse")
    device = dict(query_one("SELECT * FROM devices WHERE id = ?", (device_id,)))
    sessions.pool.check(device)                    # the monitor opened the session

    router.connections = 0
    router.logins = 0

    job = _run_and_wait(client, "check", [device_id], {})
    assert job["ok_count"] == 1

    assert router.logins == 0, f"задача потребовала входов: {router.logins}"
    assert router.connections == 0, f"задача открыла подключений: {router.connections}"
    # Сессия осталась в пуле и пригодна для следующей проверки
    assert device_id in sessions.pool._sessions


def test_rebooting_action_drops_the_session(client, router):
    """После перезагрузки соединение переиспользовать нельзя — оно закрывается."""
    from app import sessions

    device_id = _add_device(client, router, "job-reboot")
    device = dict(query_one("SELECT * FROM devices WHERE id = ?", (device_id,)))
    sessions.pool.check(device)
    assert device_id in sessions.pool._sessions

    _run_and_wait(client, "reboot", [device_id], {})

    assert device_id not in sessions.pool._sessions
    assert router.rebooted is True


def test_failed_command_keeps_the_session(client, router):
    """
    Отказ RouterOS выполнить команду не рвёт соединение.

    Иначе каждая ошибка вроде «скрипт не найден» стоила бы лишнего входа.
    """
    from app import sessions

    device_id = _add_device(client, router, "job-trap")
    device = dict(query_one("SELECT * FROM devices WHERE id = ?", (device_id,)))
    sessions.pool.check(device)

    router.logins = 0
    job = _run_and_wait(client, "run_script", [device_id], {"script_name": "нет-такого"})

    item = query_one("SELECT * FROM job_items WHERE job_id = ?", (job["id"],))
    assert item["status"] == "error"
    assert router.logins == 0
    assert device_id in sessions.pool._sessions


def test_session_dropped_when_device_edited(client, router):
    """После правки устройства старая сессия закрывается."""
    from app import sessions

    device_id = _add_device(client, router, "mon-edit")
    device = dict(query_one("SELECT * FROM devices WHERE id = ?", (device_id,)))
    sessions.pool.check(device)
    assert device_id in sessions.pool._sessions

    client.post(f"/api/devices/{device_id}/update", data={
        "name": "mon-edit-2", "host": "127.0.0.1", "api_port": str(router.port),
        "ftp_port": "21", "username": "tikpilot", "password": "", "enabled": "1",
    })
    assert device_id not in sessions.pool._sessions


def test_tcp_probe_still_available_as_fallback(client, router):
    """Запасной режим проверки порта работает, если сессии держать нельзя."""
    from app import monitor

    device_id = _add_device(client, router, "mon-probe")
    device = dict(query_one("SELECT * FROM devices WHERE id = ?", (device_id,)))

    router.executed.clear()
    alive, error = monitor._tcp_probe(device)

    assert alive is True and error == ""
    assert router.executed == [], f"устройство получило команды: {router.executed}"


def test_probe_detects_dead_host():
    from app import monitor

    alive, error = monitor._tcp_probe({"host": "127.0.0.1", "api_port": 1})
    assert alive is False
    assert error


def test_offline_requires_several_misses(client, router):
    """Одиночный промах не роняет статус — нужна выдержка."""
    from app import monitor
    from app.config import settings

    device_id = _add_device(client, router, "mon-hysteresis")
    # Помечаем устройство работающим, как после успешной проверки
    monitor.apply_result(dict(query_one("SELECT * FROM devices WHERE id=?", (device_id,))), alive=True)

    for miss in range(1, settings.monitor_fail_threshold):
        device = dict(query_one("SELECT * FROM devices WHERE id=?", (device_id,)))
        monitor.apply_result(device, alive=False, error="Таймаут подключения")
        row = query_one("SELECT status, fail_streak FROM devices WHERE id=?", (device_id,))
        assert row["status"] == "online", f"упало раньше времени на {miss}-м промахе"
        assert row["fail_streak"] == miss

    # Промах, достигший порога
    device = dict(query_one("SELECT * FROM devices WHERE id=?", (device_id,)))
    monitor.apply_result(device, alive=False, error="Таймаут подключения")
    assert query_one("SELECT status FROM devices WHERE id=?", (device_id,))["status"] == "offline"

    # Один успешный ответ возвращает онлайн сразу
    device = dict(query_one("SELECT * FROM devices WHERE id=?", (device_id,)))
    monitor.apply_result(device, alive=True)
    row = query_one("SELECT status, fail_streak FROM devices WHERE id=?", (device_id,))
    assert row["status"] == "online" and row["fail_streak"] == 0


def test_status_changes_are_recorded(client, router):
    """Падение и подъём попадают в историю, простой считается."""
    from app import monitor

    device_id = _add_device(client, router, "mon-events")
    monitor.apply_result(dict(query_one("SELECT * FROM devices WHERE id=?", (device_id,))), alive=True)

    device = dict(query_one("SELECT * FROM devices WHERE id=?", (device_id,)))
    monitor.apply_result(device, alive=False, error="Host unreachable", threshold=1)

    device = dict(query_one("SELECT * FROM devices WHERE id=?", (device_id,)))
    monitor.apply_result(device, alive=True)

    events = query(
        "SELECT * FROM status_events WHERE device_id = ? ORDER BY id", (device_id,)
    )
    statuses = [e["status"] for e in events]
    assert statuses[-2:] == ["offline", "online"]
    assert events[-2]["reason"] == "Host unreachable"
    assert events[-1]["downtime"] is not None      # простой посчитан


def test_cycle_skips_devices_busy_with_a_job(client, router):
    """Устройство, которое сейчас перезагружает задача, монитор не трогает."""
    from app import monitor
    from app.database import execute

    device_id = _add_device(client, router, "mon-busy")
    job_id = execute(
        "INSERT INTO jobs (action, action_label, status, total, created_at) "
        "VALUES ('reboot','Перезагрузить','running',1,datetime('now'))"
    )
    execute(
        "INSERT INTO job_items (job_id, device_id, device_name, status) "
        "VALUES (?,?,?,'running')",
        (job_id, device_id, "mon-busy"),
    )
    try:
        result = _run_monitor_cycle_for_device(device_id, full=False)
        assert result["skipped"] >= 1
    finally:
        execute("UPDATE job_items SET status='ok' WHERE job_id=?", (job_id,))
        execute("UPDATE jobs SET status='done' WHERE id=?", (job_id,))


@pytest.mark.slow
def test_full_cycle_updates_device_info(client, router):
    """Полный опрос заполняет версию и архитектуру."""
    from app import monitor
    from app.database import execute

    device_id = _add_device(client, router, "mon-full")
    # Остальные устройства из прошлых тестов не мешают — проверяем только своё
    execute("UPDATE devices SET ros_version='', architecture='' WHERE id=?", (device_id,))

    _run_monitor_cycle_for_device(device_id, full=True)

    row = query_one("SELECT * FROM devices WHERE id=?", (device_id,))
    assert row["ros_version"].startswith("7.")
    assert row["architecture"] == "arm64"
    assert row["status"] == "online"
    assert row["last_seen"]


def test_manual_cycle_works_even_when_monitor_stopped(client, router):
    """
    Ручной проход должен отрабатывать, даже если фоновый поток остановлен.

    Раньше run_cycle молча ничего не делал: он смотрел на общий флаг остановки,
    который взводился при завершении любого экземпляра приложения.
    """
    from app import monitor

    monitor.stop()                                  # имитируем остановленный монитор
    device_id = _add_device(client, router, "mon-stopped")
    _run_monitor_cycle_for_device(device_id, full=True)

    row = query_one("SELECT ros_version, status FROM devices WHERE id=?", (device_id,))
    assert row["status"] == "online"
    assert row["ros_version"].startswith("7.")


def test_availability_counts_downtime(client, router):
    """Процент доступности считается по журналу событий."""
    from app import monitor
    from app.database import execute

    device_id = _add_device(client, router, "avail-calc")
    # Точка лежала два часа и поднялась час назад
    execute(
        "INSERT INTO status_events (device_id, device_name, status, reason, ts) "
        "VALUES (?,?,'offline','Таймаут подключения', datetime('now','-3 hours'))",
        (device_id, "avail-calc"),
    )
    execute(
        "INSERT INTO status_events (device_id, device_name, status, downtime, ts) "
        "VALUES (?,?,'online', ?, datetime('now','-1 hours'))",
        (device_id, "avail-calc", 2 * 3600),
    )
    monitor.apply_result(dict(query_one("SELECT * FROM devices WHERE id=?", (device_id,))), alive=True)

    row = next(r for r in monitor.availability(24) if r["id"] == device_id)
    # Два часа простоя из двадцати четырёх — примерно 91,7 %
    assert 91.0 <= row["uptime_percent"] <= 92.0
    assert row["down_seconds"] == 2 * 3600
    assert row["outages"] == 1


def test_availability_clips_downtime_to_window(client, router):
    """Простой, начавшийся до начала окна, обрезается по его границе."""
    from app import monitor
    from app.database import execute

    device_id = _add_device(client, router, "avail-clip")
    # Поднялась 30 минут назад после десятичасового простоя, окно — 1 час
    execute(
        "INSERT INTO status_events (device_id, device_name, status, downtime, ts) "
        "VALUES (?,?,'online', ?, datetime('now','-30 minutes'))",
        (device_id, "avail-clip", 10 * 3600),
    )
    monitor.apply_result(dict(query_one("SELECT * FROM devices WHERE id=?", (device_id,))), alive=True)

    row = next(r for r in monitor.availability(1) if r["id"] == device_id)
    # В окно попали только последние 30 минут простоя, а не все десять часов
    # (допуск в пару секунд — время в БД и в Python берётся не одномоментно)
    assert abs(row["down_seconds"] - 30 * 60) <= 5
    assert 49.0 <= row["uptime_percent"] <= 51.0


def test_availability_counts_ongoing_outage(client, router):
    """Точка, которая лежит прямо сейчас, тоже попадает в простой."""
    from app import monitor
    from app.database import execute

    device_id = _add_device(client, router, "avail-ongoing")
    execute(
        "UPDATE devices SET status='offline', status_changed_at=datetime('now','-2 hours') "
        "WHERE id=?",
        (device_id,),
    )

    row = next(r for r in monitor.availability(24) if r["id"] == device_id)
    assert row["down_seconds"] >= 2 * 3600 - 60
    assert row["status"] == "offline"


def test_monitoring_page_renders(client, router):
    """Страница мониторинга открывается и показывает карту с доступностью."""
    device_id = _add_device(client, router, "mon-page")
    from app import monitor

    _run_monitor_cycle_for_device(device_id, full=True)

    html = client.get("/monitoring").text
    assert "Fleet map" in html
    assert "map-cell" in html
    assert "Availability over 24 hours" in html

    # Периоды переключаются
    assert "Availability over week" in client.get("/monitoring?hours=168").text
    # Фрагмент карты отдаётся отдельно — им обновляется страница
    assert client.get("/monitoring/map").status_code == 200




def test_status_map_puts_problem_groups_first(client, router):
    """Группы с недоступными точками показываются первыми."""
    from app import monitor
    from app.database import execute

    healthy_name = f"healthy-{router.port}"
    problem_name = f"problem-{router.port}"
    good = client.post("/api/groups", data={"name": healthy_name}).json()["id"]
    bad = client.post("/api/groups", data={"name": problem_name}).json()["id"]
    ok_id = _add_device(client, router, "map-ok")
    bad_id = _add_device(client, router, "map-bad")
    execute("UPDATE devices SET group_id=?, status='online' WHERE id=?", (good, ok_id))
    execute("UPDATE devices SET group_id=?, status='offline' WHERE id=?", (bad, bad_id))

    names = [g["name"] for g in monitor.status_map()]
    assert names.index(problem_name) < names.index(healthy_name)


def test_status_map_count_labels_use_invariant_offline_word():
    """Подписи карты статусов не зависят от формы слова после числа."""
    from app import i18n
    from app.routes.deps import templates

    i18n.load_catalogs()
    group = {
        "name": "Test",
        "color": "slate",
        "devices": [],
        "online": 224,
        "offline": 15,
    }
    template = templates.env.get_template("partials/status_map.html")

    english = template.render(groups=[group], lang="en")
    assert "online 224" in english
    assert "not responding 15" in english
    assert "not responding for 15" not in english

    italian = template.render(groups=[group], lang="it")
    assert "online 224" in italian
    assert "not responding 15" in italian

    group["offline"] = 1
    italian = template.render(groups=[group], lang="it")
    assert "not responding 1" in italian






# ------------------------------------------------------- проверки задержки
def test_ping_parses_rtt_and_loss(router):
    """Ответ RouterOS на /ping разбирается в задержку и потери."""
    router.ping_rtt_ms = 18
    router.ping_lost = 1
    with MikroTik(_device(router), "s3cret") as mt:
        result = mt.ping("8.8.8.8", count=5)

    assert result["sent"] == 5
    assert result["received"] == 4
    assert result["loss"] == 20
    assert result["rtt_avg"] == 18.0
    assert router.pinged == ["8.8.8.8"]


def test_rtt_formats_are_understood():
    """RouterOS отдаёт время в разных единицах — разбираем все."""
    from app.mikrotik import _parse_rtt

    assert _parse_rtt("1ms") == 1.0
    assert _parse_rtt("1ms500us") == 1.5
    assert _parse_rtt("980us") == 0.98
    assert _parse_rtt("12s") == 12000.0
    assert _parse_rtt("") is None


def test_default_gateway_ignores_interface_names(router):
    """Шлюзом через имя интерфейса пинговать нечего — такой маршрут пропускаем."""
    with MikroTik(_device(router), "s3cret") as mt:
        assert mt.default_gateway() == "10.0.0.254"

        router.gateway = "wg1"           # туннель вместо адреса
        assert mt.default_gateway() == ""


def test_latency_samples_are_stored(client, router):
    """Полный опрос записывает замеры задержки в базу."""
    from app import monitor
    from app.config import settings

    device_id = _add_device(client, router, "lat-store")
    router.ping_rtt_ms = 25
    router.ping_lost = 1

    # Настройки задаём явно: тест не должен зависеть от .env конкретной установки
    original = settings.latency_targets, settings.latency_ping_gateway
    settings.latency_targets = ["1.1.1.1"]
    settings.latency_ping_gateway = True
    try:
        _run_monitor_cycle_for_device(device_id, full=True)
    finally:
        settings.latency_targets, settings.latency_ping_gateway = original

    rows = query("SELECT * FROM latency_samples WHERE device_id = ?", (device_id,))
    targets = {r["target"] for r in rows}
    assert "1.1.1.1" in targets
    assert "10.0.0.254" in targets, "шлюз должен пинговаться автоматически"

    sample = next(r for r in rows if r["target"] == "1.1.1.1")
    assert sample["rtt_avg"] == 25.0
    assert sample["loss"] == 20

    # Шлюз запомнился в карточке устройства
    assert query_one("SELECT gateway FROM devices WHERE id=?", (device_id,))["gateway"] == "10.0.0.254"


def test_device_own_targets_override_common(client, router):
    """Свои цели устройства перекрывают общий список."""
    from app import monitor

    device_id = _add_device(client, router, "lat-own")
    execute_sql = "UPDATE devices SET latency_targets = ? WHERE id = ?"
    from app.database import execute

    execute(execute_sql, ("192.0.2.77", device_id))

    device = dict(query_one("SELECT * FROM devices WHERE id=?", (device_id,)))
    targets = [t for t, _ in monitor._latency_targets(device)]
    assert "192.0.2.77" in targets
    assert "8.8.8.8" not in targets


def test_gateway_detection_skips_inactive_routes(router):
    """
    Из нескольких маршрутов по умолчанию берётся активный с меньшей метрикой.

    На точках с резервным каналом маршрутов несколько, и запасной обычно
    неактивен — его шлюз ни о чём не говорит.
    """
    original = router._handle

    def handle(cmd, attrs):
        if cmd == "/ip/route/print":
            return [
                {"dst-address": "0.0.0.0/0", "gateway": "10.9.9.1",
                 "distance": "1", "active": "false", "disabled": "false"},
                {"dst-address": "0.0.0.0/0", "gateway": "10.8.8.1",
                 "distance": "10", "active": "true", "disabled": "false"},
                {"dst-address": "0.0.0.0/0", "gateway": "10.7.7.1",
                 "distance": "5", "active": "true", "disabled": "false"},
            ]
        return original(cmd, attrs)

    router._handle = handle  # type: ignore[method-assign]
    with MikroTik(_device(router), "s3cret") as mt:
        assert mt.default_gateway() == "10.7.7.1"


def test_mute_targets_that_never_answer(client, router):
    """
    Цель, которая не ответила ни разу, перестаёт опрашиваться.

    Провайдеры часто блокируют ICMP до своего шлюза: такая цель показывает
    ровно 100% потерь всегда. Это не деградация канала, а молчащий адрес —
    и он не должен забивать таблицу, заслоняя настоящие проблемы.
    """
    from app import monitor
    from app.config import settings

    device_id = _add_device(client, router, "lat-mute")
    router.ping_lost = 5              # ни один пакет не доходит
    router.ping_rtt_ms = 0

    original = settings.latency_targets
    settings.latency_targets = ["192.0.2.200"]
    try:
        _run_latency_checks_for_device(device_id, monitor.MUTE_AFTER_FAILURES + 2)

        rows = query(
            "SELECT * FROM latency_samples WHERE device_id = ? AND target = '192.0.2.200'",
            (device_id,),
        )
        assert len(rows) == monitor.MUTE_AFTER_FAILURES, (
            f"после {monitor.MUTE_AFTER_FAILURES} неудач опрос должен прекратиться, "
            f"а замеров {len(rows)}"
        )

        # В сводке такая цель идёт отдельно от настоящих проблем
        summary = monitor.latency_summary(24)
        mute_targets = {r["target"] for r in summary["mute"]}
        problem_targets = {r["target"] for r in summary["problems"]}
        assert "192.0.2.200" in mute_targets
        assert "192.0.2.200" not in problem_targets
    finally:
        settings.latency_targets = original


@pytest.mark.slow
def test_target_with_partial_loss_stays_monitored(client, router):
    """А вот цель с частичными потерями — настоящая проблема, её продолжаем опрашивать."""
    from app import monitor
    from app.config import settings

    device_id = _add_device(client, router, "lat-partial")
    router.ping_lost = 2              # 2 из 5 теряются, но ответы есть
    router.ping_rtt_ms = 40

    original = settings.latency_targets
    settings.latency_targets = ["192.0.2.201"]
    try:
        _run_latency_checks_for_device(device_id, 4)

        rows = query(
            "SELECT * FROM latency_samples WHERE device_id = ? AND target = '192.0.2.201'",
            (device_id,),
        )
        assert len(rows) == 4, "цель отвечает — опрос прекращать нельзя"

        summary = monitor.latency_summary(24)
        problem = next(r for r in summary["problems"] if r["target"] == "192.0.2.201")
        assert problem["loss"] == 40
        assert problem["rtt"] == 40
    finally:
        settings.latency_targets = original


def test_targets_can_carry_labels(client, router):
    """Цель можно подписать: «адрес=подпись» — подпись видна в интерфейсе."""
    from app import monitor
    from app.config import settings

    device_id = _add_device(client, router, "lat-label")
    device = dict(query_one("SELECT * FROM devices WHERE id=?", (device_id,)))

    original = settings.latency_targets
    settings.latency_targets = ["10.0.0.1=хаб", "8.8.8.8=интернет"]
    try:
        targets = monitor._latency_targets(device)
    finally:
        settings.latency_targets = original

    assert targets == [("10.0.0.1", "хаб"), ("8.8.8.8", "интернет")]

    # Цель без подписи тоже работает
    assert monitor._split_target("1.1.1.1") == ("1.1.1.1", "")


def test_gateway_can_be_disabled(client, router):
    """Если шлюзы не отвечают на ICMP, их добавление можно отключить."""
    from app import monitor
    from app.config import settings

    device_id = _add_device(client, router, "lat-nogw")
    from app.database import execute

    execute("UPDATE devices SET gateway = '10.0.0.254' WHERE id = ?", (device_id,))
    device = dict(query_one("SELECT * FROM devices WHERE id=?", (device_id,)))

    original_gw, original_targets = settings.latency_ping_gateway, settings.latency_targets
    settings.latency_targets = ["10.0.0.1=хаб"]
    try:
        settings.latency_ping_gateway = True
        assert "10.0.0.254" in [t for t, _ in monitor._latency_targets(device)]

        settings.latency_ping_gateway = False
        assert [t for t, _ in monitor._latency_targets(device)] == ["10.0.0.1"]
    finally:
        settings.latency_ping_gateway = original_gw
        settings.latency_targets = original_targets


def test_removed_targets_disappear_from_reports(client, router):
    """
    Цель, убранная из настроек, сразу пропадает из отчётов.

    Раньше отключение пинга шлюзов не убирало их из таблицы: она строится
    по истории замеров, и старые записи висели там ещё сутки — выглядело так,
    будто настройка не сработала.
    """
    from app import monitor
    from app.config import settings
    from app.database import execute

    device_id = _add_device(client, router, "lat-removed")
    execute("UPDATE devices SET gateway = '10.0.0.254' WHERE id = ?", (device_id,))

    original = settings.latency_targets, settings.latency_ping_gateway
    settings.latency_targets = ["1.1.1.1"]
    settings.latency_ping_gateway = True
    try:
        _run_monitor_cycle_for_device(device_id, full=True)          # замерили и шлюз, и общую цель
        targets = {
            r["target"] for r in monitor.latency_summary(24)["problems"]
            if r["device_id"] == device_id
        } | {
            r["target"] for r in monitor.latency_summary(24)["mute"]
            if r["device_id"] == device_id
        }
        assert {"10.0.0.254", "1.1.1.1"} <= targets

        # Выключаем пинг шлюзов — он должен исчезнуть из отчёта немедленно
        settings.latency_ping_gateway = False
        summary = monitor.latency_summary(24)
        shown = {r["target"] for r in summary["problems"] + summary["mute"]
                 if r["device_id"] == device_id}
        assert "10.0.0.254" not in shown, "убранная цель всё ещё в отчёте"
        assert "1.1.1.1" in shown

        # И с графиков тоже
        history = monitor.latency_history(device_id, 24)
        assert not any("10.0.0.254" in key for key in history)
        assert any("1.1.1.1" in key for key in history)
    finally:
        settings.latency_targets, settings.latency_ping_gateway = original


def test_metrics_are_recorded(client, router):
    """Загрузка CPU и память попадают во временной ряд."""
    from app import monitor

    device_id = _add_device(client, router, "metrics-1")
    _run_monitor_cycle_for_device(device_id, full=True)

    rows = query("SELECT * FROM device_metrics WHERE device_id = ?", (device_id,))
    assert rows, "метрики не записались"
    assert rows[-1]["cpu_load"] == 7.0
    assert rows[-1]["free_memory"] == 1073741824


# --------------------------------------------------------------- графики
def test_chart_renders_svg_and_breaks_on_gaps():
    """График рисуется в SVG, а пропуски разрывают линию, а не тянут её к нулю."""
    from app import charts

    series = charts.Series(
        "тест",
        [("2026-08-04 10:00:00", 10), ("2026-08-04 10:05:00", None), ("2026-08-04 10:10:00", 30)],
        "var(--accent)",
    )
    svg = charts.line_chart([series], unit=" мс")

    assert svg.startswith("<svg")
    # Два отрезка вместо одного — значит пропуск действительно разорвал линию
    assert svg.count("<path") == 2
    assert "04.08" in svg


def test_chart_without_data_says_so():
    from app import charts

    assert "No data yet" in charts.line_chart([])


# ------------------------------------------------- отложенный запуск задач
@pytest.mark.slow
def test_scheduled_job_waits_for_its_time(client, router):
    """Задача с будущим временем не запускается сразу."""
    device_id = _add_device(client, router, "sched-wait")

    r = client.post("/api/jobs", json={
        "action": "check", "device_ids": [device_id],
        "scheduled_at": "2099-01-01T02:00",
    })
    assert r.status_code == 200
    job_id = r.json()["job_id"]

    time.sleep(2)
    job = client.get(f"/api/jobs/{job_id}").json()
    assert job["status"] == "pending", "отложенная задача не должна стартовать сразу"
    assert job["done"] == 0

    # И в списке видно, когда она сработает
    assert "starts" in client.get("/jobs").text


@pytest.mark.slow
def test_scheduled_job_runs_when_time_comes(client, router):
    """Наступило время — задача выполняется."""
    from app.database import execute

    device_id = _add_device(client, router, "sched-run")
    r = client.post("/api/jobs", json={
        "action": "check", "device_ids": [device_id],
        "scheduled_at": "2099-01-01T02:00",
    })
    job_id = r.json()["job_id"]

    # Переводим время запуска в прошлое — диспетчер должен подхватить
    execute("UPDATE jobs SET scheduled_at = datetime('now','-1 minute') WHERE id = ?", (job_id,))

    deadline = time.time() + 30
    while time.time() < deadline:
        job = client.get(f"/api/jobs/{job_id}").json()
        if job["status"] == "done":
            break
        time.sleep(0.25)
    assert job["status"] == "done"
    assert job["ok_count"] == 1


@pytest.mark.slow
def test_cancelling_a_scheduled_job_closes_it_at_once(client, router):
    """
    Отложенная задача отменяется сразу, а не ждёт своего часа.

    Раньше отмена только ставила флаг, и задача, поставленная на 02:00,
    висела в списке ожидающих до двух ночи: человек нажимал «отменить»,
    видел «отмена запрошена» и не понимал, отменилось ли что-нибудь.
    """
    device_id = _add_device(client, router, "sched-cancel")
    job_id = client.post("/api/jobs", json={
        "action": "check", "device_ids": [device_id],
        "scheduled_at": "2099-01-01T02:00",
    }).json()["job_id"]

    r = client.post(f"/api/jobs/{job_id}/cancel")
    assert r.status_code == 200
    assert r.json()["status"] == "cancelled"

    job = client.get(f"/api/jobs/{job_id}").json()
    assert job["status"] == "cancelled"
    assert job["done"] == job["total"]

    from app.database import execute, query

    rows = query("SELECT status, result FROM job_items WHERE job_id = ?", (job_id,))
    assert [r["status"] for r in rows] == ["skipped"]
    assert rows[0]["result"] == "Job cancelled"

    # И когда время придёт, задача не оживёт
    execute("UPDATE jobs SET scheduled_at = datetime('now','-1 minute') WHERE id = ?", (job_id,))
    time.sleep(2)
    assert client.get(f"/api/jobs/{job_id}").json()["status"] == "cancelled"


def test_schedule_converts_local_time_to_utc():
    """Браузер присылает местное время — в базе должно лежать UTC."""
    from datetime import datetime, timezone

    from app.routes.jobs import _parse_schedule

    local = datetime(2026, 8, 4, 2, 0).astimezone()
    expected = local.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    assert _parse_schedule("2026-08-04T02:00") == expected
    assert _parse_schedule("") is None
    assert _parse_schedule("nonsense") is None


def test_device_timeline_merges_sources(client, router):
    """Хронология сводит статусы, операции и бэкапы в одну ленту."""
    from app import monitor
    from app.database import execute

    device_id = _add_device(client, router, "timeline-1")
    _run_and_wait(client, "check", [device_id], {})
    execute(
        "INSERT INTO status_events (device_id, device_name, status, reason, ts) "
        "VALUES (?,?,'offline','Таймаут подключения', datetime('now','-10 minutes'))",
        (device_id, "timeline-1"),
    )
    execute(
        "INSERT INTO backups (device_id, device_name, kind, filename, size, created_at) "
        "VALUES (?,?,'binary','x/y.backup', 1024, datetime('now','-5 minutes'))",
        (device_id, "timeline-1"),
    )

    kinds = {e["kind"] for e in monitor.device_timeline(device_id)}
    assert kinds == {"status", "job", "backup"}

    html = client.get(f"/devices/{device_id}").text
    assert "Timeline" in html
    assert "Latency and loss" in html




def test_dashboard_shows_events_fragment(client):
    r = client.get("/dashboard/events")
    assert r.status_code == 200


def test_panel_can_live_on_a_phone_home_screen(client):
    """
    Панель добавляется на домашний экран и открывается как приложение.

    Проверяем не оформление, а то, без чего кнопка «На экран Домой» даёт
    ярлык на страницу в браузере: манифест, значки нужных размеров,
    метки для iOS и нижние вкладки в разметке.
    """
    from pathlib import Path

    from app.config import BASE_DIR

    answer = client.get("/manifest.webmanifest")
    assert answer.status_code == 200
    assert answer.headers["content-type"].startswith("application/manifest+json")

    manifest = answer.json()
    assert manifest["display"] == "standalone"
    assert manifest["name"] == "Tikpilot²"
    assert manifest["short_name"] == "Tikpilot²"
    # Область действия и стартовый адрес это корень, а не папка статики:
    # иначе приложением объявляется одна папка с картинками
    assert manifest["start_url"] == "/" and manifest["scope"] == "/"

    sizes = {icon["sizes"] for icon in manifest["icons"]}
    assert {"192x192", "512x512"} <= sizes
    assert any(icon.get("purpose") == "maskable" for icon in manifest["icons"])
    for icon in manifest["icons"]:
        assert Path(BASE_DIR, icon["src"].lstrip("/")).exists(), icon["src"]

    page = client.get("/").text
    assert 'content="Tikpilot²"' in page
    assert "Dashboard · Tikpilot²" in page
    # iOS манифест почти не читает, ему нужны свои метки
    assert 'rel="apple-touch-icon"' in page
    assert 'name="apple-mobile-web-app-capable"' in page
    assert "viewport-fit=cover" in page, "без этого вырез и полоска «домой» съедят края"
    assert Path(BASE_DIR, "static", "icon-180.png").exists()

    # Нижние вкладки и лист со всеми разделами
    assert 'class="tabbar"' in page
    assert "toggleMenu()" in page


def test_monitor_settings_visible(client):
    html = client.get("/settings/collect").text
    assert "Availability monitoring" in html


def test_settings_are_split_into_tabs(client):
    """
    Настройки живут вкладками, у каждой свой адрес.

    Раньше это была одна страница на шестьсот строк, где вперемешку
    лежали люди, интервалы опроса, справочники и диагностика. Проверяем
    не оформление, а главное: каждая вкладка открывается по своему
    адресу, показывает своё и не тянет чужое.
    """
    from app.routes.auth_routes import SETTINGS_TABS, TAB_PREFS

    # Адрес без вкладки уводит на первую
    root = client.get("/settings", follow_redirects=False)
    assert root.status_code == 303
    assert root.headers["location"] == "/settings/access"

    # Неизвестная вкладка не показывает случайную страницу
    unknown = client.get("/settings/погода", follow_redirects=False)
    assert unknown.status_code == 303

    pages = {tab["key"]: client.get(f"/settings/{tab['key']}") for tab in SETTINGS_TABS}
    for key, page in pages.items():
        assert page.status_code == 200, key
        # На каждой вкладке видна вся полоска: перейти можно в один клик
        for tab in SETTINGS_TABS:
            assert f'href="/settings/{tab["key"]}"' in page.text, (key, tab["key"])

    assert "Change your own password" in pages["access"].text
    assert "Availability monitoring" in pages["collect"].text
    assert "Rules" in pages["alerts"].text
    assert "Vendors by MAC" in pages["reference"].text
    assert "About" in pages["system"].text
    assert 'href="https://github.com/maximdr86/tikpilot"' in pages["system"].text
    assert "Tikpilot by maximdr86" in pages["system"].text
    assert 'href="https://github.com/rollopack/mikrotik-wireguard"' in pages["system"].text
    assert "MikroTik WireGuard Peer Manager" in pages["system"].text

    switched = client.get("/lang/it?next=/settings/system", follow_redirects=False)
    assert switched.status_code == 303
    about_it = client.get("/settings/system").text
    assert "Tikpilot di maximdr86" in about_it
    assert "La gestione dei peer client WireGuard deriva da" in about_it

    # Параметры разложены по вкладкам и не повторяются
    seen: set[str] = set()
    for key, groups in TAB_PREFS.items():
        for group in groups:
            assert group not in seen, group
            seen.add(group)
        for group in groups:
            assert group in pages[key].text, (key, group)

    # Все разделы параметров куда-то попали: забытый раздел иначе
    # просто исчезает из интерфейса, и заметить это некому
    from app import prefs

    assert {field.group for field in prefs.FIELDS} == seen


def test_saving_one_tab_does_not_switch_off_the_others(client):
    """
    Форма параметров на вкладке не трогает чужие флажки.

    Невыбранный флажок браузер не отправляет вовсе, и обработчик,
    не знающий границ формы, погасил бы всё, чего в ней нет: сохранение
    порогов выключало бы сбор трафика.
    """
    from app import prefs
    from app.config import settings

    assert settings.traffic_enabled, "тест ждёт, что сбор трафика включён"

    # Вкладка порогов шлёт только свой раздел
    r = client.post("/settings/prefs", data={
        "tab": "alerts", "pref_group": "Notifications",
        "NOTIFY_DIGEST_MINUTES": "7",
    })
    assert r.status_code == 200
    assert settings.notify_digest_minutes == 7
    assert settings.traffic_enabled, "чужой флажок погас"

    # А форма без пометок ведёт себя как раньше, целиком
    client.post("/settings/prefs", data={"tab": "collect", "TRAFFIC_ENABLED": "1"})
    prefs.reset("admin")


def test_old_database_is_migrated(tmp_path):
    """База, созданная прошлой версией программы, дополняется новыми колонками."""
    import sqlite3

    from app import database

    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    # Схема «до» появления сведений об обновлениях
    conn.executescript(
        "CREATE TABLE devices (id INTEGER PRIMARY KEY, name TEXT, host TEXT, "
        "ros_version TEXT DEFAULT '');"
        "INSERT INTO devices (name, host) VALUES ('старое', '10.0.0.1');"
    )
    conn.commit()
    conn.close()

    # Подсовываем эту базу слою доступа и запускаем миграцию
    original_path, database._local.conn = database.settings.db_path, None
    database.settings.db_path = db
    try:
        database._migrate()
        columns = {r["name"] for r in database.get_conn().execute("PRAGMA table_info(devices)")}
        assert {"architecture", "latest_version", "update_status", "update_channel"} <= columns
        # Данные на месте
        assert database.query_one("SELECT name FROM devices")["name"] == "старое"
    finally:
        database.get_conn().close()
        database.settings.db_path = original_path
        database._local.conn = None


# ------------------------------------------------- поиск и сортировка таблиц
def test_backup_search_and_filters(client, router):
    """Поиск по бэкапам идёт на сервере, а не по видимым строкам."""
    from app.database import execute

    dev_a = _add_device(client, router, "Magazin Pekarnya")
    dev_b = _add_device(client, router, "Site 253")
    execute(
        "INSERT INTO backups (device_id, device_name, kind, filename, size, created_at) "
        "VALUES (?,?,'binary','x/pekarnya_20260804.backup', 120000, datetime('now'))",
        (dev_a, "Magazin Pekarnya"),
    )
    execute(
        "INSERT INTO backups (device_id, device_name, kind, filename, size, created_at) "
        "VALUES (?,?,'export','x/nv253_20260804.rsc', 30000, datetime('now'))",
        (dev_b, "Site 253"),
    )

    # Поиск по имени устройства
    html = client.get("/backups?q=Pekarnya").text
    assert "pekarnya_20260804.backup" in html
    assert "nv253_20260804.rsc" not in html

    # Поиск по имени файла
    assert "nv253_20260804.rsc" in client.get("/backups?q=nv253").text

    # Фильтр по типу
    only_export = client.get("/backups?kind=export").text
    assert "nv253_20260804.rsc" in only_export
    assert "pekarnya_20260804.backup" not in only_export

    client.get("/lang/it", follow_redirects=False)
    only_binary = client.get("/backups?kind=binary").text
    assert "pekarnya_20260804.backup" in only_binary
    assert "nv253_20260804.rsc" not in only_binary
    assert 'value="binary" selected' in only_binary
    assert "Binario" in only_binary
    client.get("/lang/en", follow_redirects=False)

    # Фильтр по устройству
    assert "pekarnya" in client.get(f"/backups?device_id={dev_a}").text

    # Пустой результат объясняется словами
    assert "Found: 0" in client.get("/backups?q=definitely-not-found").text


def test_backup_search_shows_found_summary(client, router):
    """Под заголовком видно, сколько найдено и сколько всего."""
    html = client.get("/backups?q=Pekarnya").text
    assert "Found:" in html
    assert "of" in html


def test_backup_search_result_links_to_device_and_respects_scope(client, router):
    """A search result links to the authorized device detail page."""
    from app.config import settings
    from app.database import execute, utcnow

    device_id = _add_device(client, router, "search-link-device")
    filename = f"search-link/{device_id}.rsc"
    path = settings.backup_dir / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("/system identity\nset name search-link-marker\n", encoding="utf-8")
    execute(
        "INSERT INTO backups (device_id, device_name, kind, filename, size, created_at) "
        "VALUES (?,?,'export',?,?,?)",
        (device_id, "search-link-device", filename, path.stat().st_size, utcnow()),
    )

    page = client.get("/backups/search?q=search-link-marker").text
    assert f'<a href="/devices/{device_id}">search-link-device</a>' in page

    _make_user(
        client,
        "search-link-limited",
        ["backups.view", "backups.download"],
        scope_all=False,
    )
    with _as("search-link-limited") as limited:
        scoped_page = limited.get("/backups/search?q=search-link-marker").text
        assert f'href="/devices/{device_id}"' not in scoped_page


def test_tables_are_sortable_with_correct_keys(client, router):
    """
    В таблицах проставлены ключи сортировки для чисел и дат.

    Без них «7.9» оказалась бы больше «7.21», а «сегодня 14:31» сортировалось
    бы по алфавиту.
    """
    device_id = _add_device(client, router, "sortable-dev")
    from app import monitor

    _run_monitor_cycle_for_device(device_id, full=True)

    devices_html = client.get("/devices").text
    assert 'class="sortable"' in devices_html
    assert "data-sort=" in devices_html
    # Служебные колонки из сортировки исключены
    assert 'class="no-sort"' in devices_html

    for path in ("/jobs", "/history", "/groups", "/monitoring", "/backups"):
        assert 'class="sortable"' in client.get(path).text, path


def test_version_sort_key_is_numeric():
    """7.9 меньше 7.21 — как число, а не как строка."""
    from app.routes.deps import sort_version

    assert sort_version("7.9") < sort_version("7.21")
    assert sort_version("7.21.5") < sort_version("7.23.1")
    assert sort_version("7.23.1 (stable)") == sort_version("7.23.1")
    assert sort_version("") == 0


def test_uptime_sort_key_is_seconds():
    """Uptime RouterOS превращается в секунды."""
    from app.routes.deps import uptime_seconds

    assert uptime_seconds("1d") == 86400
    assert uptime_seconds("3w2d10:15:42") == 3 * 604800 + 2 * 86400 + 10 * 3600 + 15 * 60 + 42
    assert uptime_seconds("5m30s") == 330
    assert uptime_seconds("") == 0
    # Час работы меньше недели — проверяем именно порядок
    assert uptime_seconds("1h") < uptime_seconds("1w")


def test_uptime_display_is_compact_and_localized():
    from app.routes.deps import format_uptime

    assert format_uptime("2w1d4h15m51s", "it") == "2 sett 1 g 4h 15min 51s"
    assert format_uptime("1w", "en") == "1 w"


def test_status_sort_puts_problems_first():
    from app.routes.deps import status_rank

    assert status_rank("offline") < status_rank("unknown") < status_rank("online")


def test_latency_table_shows_all_devices(client, router):
    """
    В таблице задержки видны все устройства, а не «худшие N».

    Раньше стоял предел в 25 строк: на парке из 49 точек половина просто
    не показывалась, и об этом нигде не говорилось.
    """
    from app import monitor
    from app.config import settings
    from app.database import execute

    ids = [_add_device(client, router, f"many-{i}") for i in range(30)]
    now_targets = settings.latency_targets
    settings.latency_targets = ["4.4.4.4=тест"]
    try:
        for index, device_id in enumerate(ids):
            execute(
                "INSERT INTO latency_samples (device_id, target, label, ts, sent, received, "
                "loss, rtt_avg) VALUES (?,'4.4.4.4','тест', datetime('now'), 5, 5, ?, ?)",
                (device_id, index % 5, 20 + index),
            )
        shown = {
            r["device_id"] for r in monitor.latency_summary(24)["problems"]
            if r["device_id"] in ids
        }
        assert len(shown) == len(ids), f"показано {len(shown)} из {len(ids)} устройств"
    finally:
        settings.latency_targets = now_targets


def test_label_comes_from_settings_not_old_samples(client, router):
    """
    Подпись цели берётся из текущих настроек, а не из старых замеров.

    Иначе один и тот же адрес выглядел бы в таблице по-разному: замеры,
    сделанные до появления подписи, показывали бы голый адрес.
    """
    from app import monitor
    from app.config import settings
    from app.database import execute

    device_id = _add_device(client, router, "label-fix")
    # Старый замер — сделан, когда подписи ещё не было
    execute(
        "INSERT INTO latency_samples (device_id, target, label, ts, sent, received, loss, rtt_avg) "
        "VALUES (?,'9.9.9.9','', datetime('now'), 5, 5, 0, 20)",
        (device_id,),
    )

    original = settings.latency_targets
    settings.latency_targets = ["9.9.9.9=хаб"]
    try:
        summary = monitor.latency_summary(24)
        row = next(r for r in summary["problems"] if r["device_id"] == device_id)
        assert row["label"] == "хаб", "подпись должна браться из настроек"
    finally:
        settings.latency_targets = original


def test_settings_show_configured_targets(client):
    """Настроенные цели видны в интерфейсе — пропажу заметно сразу."""
    from app.config import settings

    original = settings.latency_targets
    settings.latency_targets = ["10.0.0.1=хаб", "8.8.8.8=интернет"]
    try:
        html = client.get("/settings/collect").text
        assert "Ping targets" in html
        assert "10.0.0.1=хаб" in html
        assert "8.8.8.8=интернет" in html
    finally:
        settings.latency_targets = original


def test_settings_warn_when_no_targets(client):
    """Если целей нет вовсе — об этом говорится прямо."""
    from app.config import settings

    original = settings.latency_targets, settings.latency_ping_gateway
    settings.latency_targets = []
    settings.latency_ping_gateway = False
    try:
        assert "no targets configured" in client.get("/settings/collect").text
    finally:
        settings.latency_targets, settings.latency_ping_gateway = original


def test_audit_log_records_actions(client):
    username = f"audit-login-{time.time_ns()}"
    _make_user(client, username, [])
    before = query_one("SELECT COALESCE(MAX(id), 0) AS id FROM audit_log")["id"]

    with _anon() as guest:
        response = guest.post("/login", data={
            "username": username, "password": "s3cret1",
        }, follow_redirects=False)

    assert response.status_code == 303
    event = query_one(
        "SELECT username, action, details FROM audit_log "
        "WHERE id > ? ORDER BY id DESC LIMIT 1", (before,),
    )
    assert event is not None
    assert event["username"] == username
    assert event["action"] == "Signed in"
    assert event["details"] == ""


def test_percent_sign_does_not_break_substitution():
    """
    Одиночный процент в тексте не ломает подстановку.

    Найдено на живой странице задачи: вместо «3 из 49 (6%)» там висело
    «%(p0)s из %(p1)s (%(p2)s%)». Причина в том, что перевод подставляется
    %-форматированием, а `%)` для него это битый спецификатор.

    Требовать от того, кто пишет интерфейс, помнить про это, значит
    расставлять мины: «готово 35%» нормальный человеческий текст.
    Поэтому чинится в слое перевода, а не в каждом шаблоне.
    """
    from app import i18n

    i18n.load_catalogs()

    assert i18n.translate("%(p0)s of %(p1)s (%(p2)s%)", "en",
                          p0=3, p1=49, p2=6) == "3 of 49 (6%)"
    assert i18n.translate("Scale at %(p0)s%, still visible", "en",
                          p0=99) == "Scale at 99%, still visible"
    # Уже удвоенный процент остаётся одним, как и было
    assert i18n.translate("100%% and %(p0)s", "en", p0="yes") == "100% and yes"
    # Текст без подстановок не трогается вовсе
    assert i18n.translate("plain 50%", "en") == "plain 50%"


def test_plural_filter_english_forms():
    """English source plurals use singular only for one."""
    from app.i18n import plural as _plural

    forms = ("device", "devices")
    cases = {
        0: "devices", 1: "device", 2: "devices", 4: "devices",
        5: "devices", 11: "devices", 12: "devices", 14: "devices",
        21: "devices", 22: "devices", 25: "devices",
        101: "devices", 112: "devices",
    }
    for number, expected in cases.items():
        assert _plural(number, forms, "en") == expected, number

    # Мусор на входе не должен ронять страницу
    assert _plural(None, forms, "en") == "devices"
    assert _plural("—", forms, "en") == "devices"


# --------------------------------------------------------------- переводы








def test_italian_catalog_uses_english_keys_and_dynamic_patterns():
    """Current Italian translations are keyed by English source messages."""
    import json
    from pathlib import Path

    from app import i18n

    assert not Path("app/locales/en.json").exists()
    catalog_path = Path("app/locales/it.json")
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    assert all(isinstance(key, str) and key for key in catalog)
    assert {"Sign in", "Devices", "Connection timeout"} <= set(catalog)
    patterns = catalog[i18n.PATTERNS_KEY]
    assert patterns
    assert all(len(item) == 2 for item in patterns)

    i18n.load_catalogs()
    source = (
        "The device did not answer /system/script/run within 120 s. "
        "The command itself is most likely still running on the device."
    )
    assert i18n.translate_text(source, "it") == (
        "Il dispositivo non ha risposto a /system/script/run entro 120 s. "
        "È probabile che il comando sia ancora in esecuzione sul dispositivo."
    )


def test_device_action_buttons_preserve_apostrophes_in_device_name(client, router):
    """Все действия карточки получают имя с апострофом как одну JS-строку."""
    name = "D'ambrosio Marco"
    device_id = _add_device(client, router, name)
    from app.database import execute

    execute(
        "UPDATE devices SET ros_version = ?, latest_version = ? WHERE id = ?",
        ("7.19.1", "7.20.1", device_id),
    )
    page = client.get(f"/devices/{device_id}").text

    class ActionButtonParser(HTMLParser):
        def __init__(self):
            super().__init__()
            self.onclick_values = []

        def handle_starttag(self, tag, attrs):
            if tag == "button":
                onclick = dict(attrs).get("onclick", "")
                if "openActionModal" in onclick:
                    self.onclick_values.append(onclick)

    parser = ActionButtonParser()
    parser.feed(page)

    assert len(parser.onclick_values) == 5
    for onclick in parser.onclick_values:
        match = re.search(
            r"openActionModal\(\{device_ids: \[\d+\]\},\s*(\"(?:\\.|[^\"\\])*\")",
            onclick,
        )
        assert match is not None, onclick
        assert name in json.loads(match.group(1))


def test_ui_texts_have_no_em_dash():
    """
    В текстах, которые видит пользователь, длинных тире быть не должно.

    Требование заказчика: тире раздражает и выдаёт машинное происхождение
    текста. Комментарии в коде под правило не попадают, их пользователь
    не видит. Единственное разрешённое употребление — одиночный прочерк
    вместо отсутствующего значения в таблице: там это не пунктуация,
    а знак «данных нет».

    Проверка нужна именно автоматическая: тире возвращается незаметно,
    по одному на каждую новую строку интерфейса.
    """
    import ast
    import pathlib

    root = pathlib.Path(__file__).resolve().parent.parent
    dash = "—"
    problems = []

    # --- шаблоны: убираем комментарии Jinja и разрешённые прочерки
    for path in sorted((root / "templates").rglob("*.html")):
        text = re.sub(r"\{#.*?#\}", "", path.read_text(encoding="utf-8"), flags=re.S)
        text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)   # комментарии в скриптах
        text = re.sub(r"^\s*//.*$", "", text, flags=re.M)
        for allowed in ("'%s'" % dash, ">%s<" % dash, "%%}%s" % dash):
            text = text.replace(allowed, "")
        for line in text.splitlines():
            if dash in line:
                problems.append(f"{path.name}: {line.strip()[:90]}")

    # --- python: только строковые литералы, но не документация и не комментарии
    for path in sorted((root / "app").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        docs = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef,
                                 ast.AsyncFunctionDef)) and node.body:
                first = node.body[0]
                if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                    docs.add(id(first.value))
        for node in ast.walk(tree):
            if (not isinstance(node, ast.Constant) or not isinstance(node.value, str)
                    or id(node) in docs or node.value.strip() == dash):
                continue
            # в схеме БД встречаются комментарии SQL: они тоже не текст панели
            value = re.sub(r"--.*$", "", node.value, flags=re.M)
            if dash in value:
                problems.append(f"{path.name}:{node.lineno}: {value.strip()[:90]}")

    # --- браузер: только то, что обёрнуто в T('...')
    js = (root / "static" / "app.js").read_text(encoding="utf-8")
    for found in re.findall(r"T\('([^']*)'\)", js):
        if dash in found:
            problems.append("app.js: " + found[:90])

    assert not problems, "длинные тире в текстах панели:\n  " + "\n  ".join(problems)




def test_english_is_the_default_language():
    """
    По умолчанию интерфейс английский.

    Тесты идут с DEFAULT_LANG=ru, поэтому значение по умолчанию проверяем
    здесь напрямую: иначе никто бы не заметил, если оно однажды поменяется.
    """
    import os

    from app.config import Settings

    saved = os.environ.pop("DEFAULT_LANG", None)
    try:
        assert Settings().default_lang == "en"
    finally:
        if saved is not None:
            os.environ["DEFAULT_LANG"] = saved


def _add_stored_backup(device_id: int | None, device_name: str, filename: str) -> tuple[int, object]:
    """Создать запись и файл бэкапа для тестов страницы резервных копий."""
    from app.config import settings
    from app.database import execute, utcnow

    settings.backup_dir.mkdir(parents=True, exist_ok=True)
    path = settings.backup_dir / filename
    path.write_bytes(b"test backup")
    backup_id = execute(
        "INSERT INTO backups (device_id, device_name, kind, filename, size, created_at)"
        " VALUES (?,?,?,?,?,?)",
        (device_id, device_name, "export" if filename.endswith(".rsc") else "binary",
         filename, path.stat().st_size, utcnow()),
    )
    return backup_id, path


def test_bulk_delete_backups_removes_selected_files_and_records(client):
    """Удаляются только выбранные файлы и их строки в БД."""
    stamp = time.time_ns()
    first_id, first_path = _add_stored_backup(
        None, "bulk-delete", f"bulk-delete-{stamp}-1.rsc")
    second_id, second_path = _add_stored_backup(
        None, "bulk-delete", f"bulk-delete-{stamp}-2.backup")
    keep_id, keep_path = _add_stored_backup(
        None, "bulk-delete", f"bulk-delete-{stamp}-keep.rsc")

    response = client.post("/api/backups/bulk-delete", json={
        "backup_ids": [first_id, second_id, first_id],
    })

    assert response.status_code == 200
    assert response.json()["deleted"] == 2
    assert not first_path.exists()
    assert not second_path.exists()
    assert keep_path.exists()
    assert query_one("SELECT id FROM backups WHERE id = ?", (first_id,)) is None
    assert query_one("SELECT id FROM backups WHERE id = ?", (second_id,)) is None
    assert query_one("SELECT id FROM backups WHERE id = ?", (keep_id,)) is not None


def test_bulk_delete_backups_validates_all_ids_before_deleting(client):
    """Неверный идентификатор не должен приводить к частичному удалению."""
    backup_id, path = _add_stored_backup(
        None, "bulk-delete-invalid", f"bulk-delete-invalid-{time.time_ns()}.rsc")

    response = client.post("/api/backups/bulk-delete", json={
        "backup_ids": [backup_id, 2_147_483_647],
    })

    assert response.status_code == 404
    assert response.json()["error"] == "One or more files were not found"
    assert path.exists()
    assert query_one("SELECT id FROM backups WHERE id = ?", (backup_id,)) is not None


def test_bulk_delete_backups_enforces_permission_and_scope(client, router):
    """Для массового удаления нужны право и доступ ко всем выбранным устройствам."""
    from app.database import query_one

    mine = _add_device(client, router, "bulk-bk-mine")
    theirs = _add_device(client, router, "bulk-bk-theirs")
    mine_id, mine_path = _add_stored_backup(
        mine, "bulk-bk-mine", f"bulk-bk-mine-{time.time_ns()}.rsc")
    theirs_id, theirs_path = _add_stored_backup(
        theirs, "bulk-bk-theirs", f"bulk-bk-theirs-{time.time_ns()}.rsc")
    _make_user(
        client, "bulk-bk-limited", ["backups.view", "backups.delete"],
        scope_all=False, devices=[mine])
    _make_user(client, "bulk-bk-viewer", ["backups.view"])

    with _as("bulk-bk-limited") as limited:
        denied = limited.post("/api/backups/bulk-delete", json={
            "backup_ids": [mine_id, theirs_id],
        })
        assert denied.status_code == 403
        assert mine_path.exists() and theirs_path.exists()

        allowed = limited.post("/api/backups/bulk-delete", json={
            "backup_ids": [mine_id],
        })
        assert allowed.status_code == 200
        assert not mine_path.exists()
        assert query_one("SELECT id FROM backups WHERE id = ?", (mine_id,)) is None
        assert theirs_path.exists()

    with _as("bulk-bk-viewer") as viewer:
        denied = viewer.post("/api/backups/bulk-delete", json={
            "backup_ids": [theirs_id],
        })
        assert denied.status_code == 403
        assert theirs_path.exists()


def test_bulk_delete_controls_require_delete_permission(client):
    """Выбор и действие массового удаления видны только тем, у кого есть право."""
    _make_user(client, "bulk-bk-ui-viewer", ["backups.view"])

    admin_page = client.get("/backups").text
    assert 'id="backup-select-all"' in admin_page
    assert 'id="backup-bulk-delete"' in admin_page

    with _as("bulk-bk-ui-viewer") as viewer:
        page = viewer.get("/backups").text
        assert 'id="backup-select-all"' not in page
        assert 'id="backup-bulk-delete"' not in page
        assert 'onclick="deleteBackup(' not in page



def test_english_template_scanner_preserves_comparisons_in_attributes(monkeypatch):
    """A `>` inside a quoted Jinja attribute expression is not an HTML tag end."""
    from jinja2 import Environment

    from app import i18n

    monkeypatch.setattr(i18n, "SOURCE_LANG", "en")
    source = (
        '<strong style="color:{{ \'var(--err)\' if value > 5 '
        'else \'var(--warn)\' }}">{{ value }}%</strong>'
    )

    Environment().parse(i18n.mark_translatable(source))


def test_old_database_is_picked_up_after_rename(tmp_path, caplog):
    """
    База от прежнего имени проекта подхватывается автоматически.

    Проект назывался ROSmanager. Если после обновления просто создать рядом
    новую пустую базу, человек увидит пустой список устройств и решит, что
    потерял всё. Такое поведение недопустимо, поэтому файл переименовывается.
    """
    import os

    from app.config import Settings

    legacy = tmp_path / "rosmanager.db"
    legacy.write_bytes(b"SQLite format 3\x00")
    (tmp_path / "rosmanager.db-wal").write_bytes(b"wal")

    saved = os.environ.get("DATA_DIR")
    os.environ["DATA_DIR"] = str(tmp_path)
    try:
        caplog.set_level("INFO", logger="tikpilot")
        settings = Settings()
        assert settings.db_path.name == "tikpilot.db"
        assert settings.db_path.exists()
        assert (tmp_path / "tikpilot.db-wal").exists()
        assert not legacy.exists()
        assert "Migrated database from previous project name" in caplog.text
    finally:
        if saved is None:
            os.environ.pop("DATA_DIR", None)
        else:
            os.environ["DATA_DIR"] = saved


def test_new_database_wins_over_the_old_one(tmp_path):
    """Если новая база уже есть, старую не трогаем: она может быть от копии."""
    import os

    from app.config import Settings

    (tmp_path / "rosmanager.db").write_bytes(b"old")
    (tmp_path / "tikpilot.db").write_bytes(b"new")

    saved = os.environ.get("DATA_DIR")
    os.environ["DATA_DIR"] = str(tmp_path)
    try:
        Settings()
        assert (tmp_path / "rosmanager.db").read_bytes() == b"old"
        assert (tmp_path / "tikpilot.db").read_bytes() == b"new"
    finally:
        if saved is None:
            os.environ.pop("DATA_DIR", None)
        else:
            os.environ["DATA_DIR"] = saved



def test_orphan_cleanup_log_uses_english_source(monkeypatch, caplog):
    import logging

    from app import database
    from app.config import settings

    database.init_db()
    monkeypatch.setattr(settings, "job_retention_days", 1)
    monkeypatch.setattr(settings, "metrics_retention_days", 0)
    monkeypatch.setattr(settings, "client_retention_days", 0)
    monkeypatch.setattr(database, "cleanup_orphan_rows", lambda: 3)
    caplog.set_level(logging.INFO, logger="tikpilot.audit")

    database.cleanup_old_jobs()

    assert "Removed rows belonging to deleted devices: 3" in caplog.text



def test_empty_form_field_answers_like_a_form_not_like_a_protocol(client):
    """
    Пустое поле формы получает человеческий ответ, а не JSON от FastAPI.

    Обязательное поле, пришедшее пустым, часть версий Starlette считает
    отсутствующим и отвечает страницей `{"detail": [... "Field required"]}`.
    Это ответ протокола на человеческую ошибку: в панели такое должно
    возвращаться подсказкой в форме.
    """
    page = client.post("/settings/users", data={"new_username": "", "password": "123456"})
    assert page.status_code == 200
    assert "Enter a user name" in page.text
    assert "Field required" not in page.text

    # И вход с пустыми полями тоже отвечает страницей входа, а не JSON:
    # 401 здесь правильный код, важно, что тело человеческое
    with _anon() as anon:
        answer = anon.post("/login", data={"username": "", "password": ""},
                           follow_redirects=False)
        assert answer.status_code == 401
        assert "Field required" not in answer.text
        assert "<form" in answer.text


def test_old_database_gets_every_column_the_code_reads():
    """
    Обновление на старой базе доводит её до нужной схемы.

    Проверка нужна вот почему. Тесты всегда начинают с чистой базы,
    а там таблицы создаются по SCHEMA со всеми колонками сразу, поэтому
    сломанную миграцию они не видят в упор. У живой панели база наоборот
    старая, и недостающая колонка кладёт её целиком: код читает поле,
    которого в строке нет.

    Ровно так и вышло с `session_epoch`: в списке миграций оказалось два
    ключа `users`, второй молча затёр первый, на свежей базе всё работало,
    а на рабочей панели каждая страница отвечала ошибкой.
    """
    import sqlite3

    from app import database

    # База, какой она была до появления прав и поколения сессий
    old = sqlite3.connect(":memory:")
    old.row_factory = sqlite3.Row
    old.executescript(
        "CREATE TABLE users ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT,"
        " username TEXT NOT NULL UNIQUE,"
        " password_hash TEXT NOT NULL,"
        " is_active INTEGER NOT NULL DEFAULT 1,"
        " created_at TEXT NOT NULL);"
        "INSERT INTO users (username, password_hash, created_at)"
        " VALUES ('старожил', 'x', '2020-01-01 00:00:00');"
    )

    for name, definition in database.MIGRATIONS["users"]:
        existing = {r["name"] for r in old.execute("PRAGMA table_info(users)")}
        if name not in existing:
            old.execute(f"ALTER TABLE users ADD COLUMN {name} {definition}")

    row = old.execute("SELECT * FROM users").fetchone()
    for column in ("lang", "permissions", "scope_all", "session_epoch"):
        assert column in row.keys(), f"после обновления нет колонки {column}"

    # Значения по умолчанию должны быть безопасными: доступ не отнимаем,
    # поколение сессий совпадает с тем, что кладётся в свежие cookie
    assert row["permissions"] == "full"
    assert row["session_epoch"] == 0


def test_old_backup_schedule_gets_sensitive_export_disabled():
    """Existing scheduled backups must not start exporting passwords after upgrade."""
    import sqlite3

    from app import database

    old = sqlite3.connect(":memory:")
    old.row_factory = sqlite3.Row
    old.executescript(
        "CREATE TABLE backup_schedules ("
        " id INTEGER PRIMARY KEY, name TEXT NOT NULL DEFAULT '',"
        " do_binary INTEGER NOT NULL DEFAULT 1, do_export INTEGER NOT NULL DEFAULT 1);"
        "INSERT INTO backup_schedules (name) VALUES ('старое правило');"
    )

    for name, definition in database.MIGRATIONS["backup_schedules"]:
        existing = {row["name"] for row in old.execute("PRAGMA table_info(backup_schedules)")}
        if name not in existing:
            old.execute(f"ALTER TABLE backup_schedules ADD COLUMN {name} {definition}")

    row = old.execute("SELECT show_sensitive FROM backup_schedules").fetchone()
    assert row["show_sensitive"] == 0


def test_password_button_has_a_working_handler(client, router):
    """
    У кнопки «Пароль» есть обработчик, и он не в шаблоне, а в app.js.

    Кнопка была, форма была, а функции не было: onclick звал то, чего
    в браузере нет, и нажатие не делало ровно ничего, молча. Проверка
    сверяет разметку страницы с содержимым скрипта.
    """
    from pathlib import Path

    from app.config import BASE_DIR

    _make_user(client, "с-паролем", ["settings.view"])
    page = client.get("/settings").text
    assert "togglePassword(" in page, "кнопки «Пароль» нет на странице"
    assert 'id="user-pass-' in page, "формы сброса нет на странице"

    script = Path(BASE_DIR, "static", "app.js").read_text(encoding="utf-8")
    assert "function togglePassword" in script, "onclick зовёт несуществующую функцию"
    assert "user-pass-" in script, "функция ищет не тот элемент"


def test_admin_resets_another_password_and_kicks_that_person_out(client, router):
    """
    Сброс пароля админом: пароль меняется, прежние входы завершаются.

    Второе не менее важно первого. Сессия у нас это подписанная cookie,
    сервер её не хранит и поштучно отозвать не может, поэтому у каждого
    есть номер поколения. Без него сброшенный пароль ничего не решал бы:
    чужая открытая вкладка продолжала бы работать.
    """
    _make_user(client, "забывчивый", ["settings.view"])

    with _as("забывчивый") as forgetful:
        assert forgetful.get("/settings").status_code == 200

        target = query_one("SELECT id FROM users WHERE username = ?", ("забывчивый",))
        page = client.post(f"/settings/users/{target['id']}/password",
                           data={"password": "новый-пароль-1"})
        assert page.status_code == 200
        assert "existing sessions were ended" in page.text

        # Старая вкладка того человека больше не работает
        assert forgetful.get("/settings", follow_redirects=False).status_code == 303

    # А с новым паролем вход проходит
    with _anon() as fresh:
        answer = fresh.post("/login", data={"username": "забывчивый",
                                            "password": "новый-пароль-1"},
                            follow_redirects=False)
        assert answer.status_code == 303, "новый пароль не работает"

    # И в журнале это видно
    row = query_one("SELECT target, details FROM audit_log WHERE action = ?"
                    " ORDER BY id DESC LIMIT 1", ("Administrator password reset",))
    assert row is not None, "сброс не записан в журнал"
    assert row["target"] == "забывчивый"
    assert "existing sessions ended" in row["details"]


def test_password_reset_needs_the_right_and_is_not_for_yourself(client, router):
    """
    Сброс доступен только тому, кто и так заводит администраторов.

    И только чужой: свой пароль меняют формой, которая спрашивает текущий.
    Разница не формальная — перехваченная сессия не должна давать
    закрепиться в панели, не зная прежнего пароля.
    """
    _make_user(client, "посторонний", ["settings.view"])
    victim = query_one("SELECT id FROM users WHERE username = ?", ("admin",))
    outsider = query_one("SELECT id FROM users WHERE username = ?", ("посторонний",))

    with _as("посторонний") as guest:
        assert guest.post(f"/settings/users/{victim['id']}/password",
                          data={"password": "чужой-пароль"}).status_code == 403

    mine = query_one("SELECT id FROM users WHERE username = ?", ("admin",))
    page = client.post(f"/settings/users/{mine['id']}/password",
                       data={"password": "как-нибудь-так"})
    assert "Change your own password" in page.text

    # Короткий пароль не принимается
    short = client.post(f"/settings/users/{outsider['id']}/password",
                        data={"password": "12345"})
    assert "The password must be at least 6 characters" in short.text


def test_settings_tabs_use_english_source_labels():
    from app.routes.auth_routes import SETTINGS_TABS, TAB_PREFS

    assert [tab["name"] for tab in SETTINGS_TABS] == [
        "Access", "Data collection", "Thresholds", "Reference lists", "System",
    ]
    assert TAB_PREFS["collect"] == (
        "Monitoring", "Latency and loss", "Traffic", "Operators", "Retention",
    )


def test_browser_validation_hint_follows_the_page(client):
    """
    Подсказку о незаполненном поле рисует браузер на своём языке.

    У человека с русским браузером на английской странице всплывало
    «Заполните это поле». Наш текст тут ни при чём, но выглядит это как
    недоделанный перевод, поэтому сообщение подменяется на язык страницы.
    Проверяем и страницу входа: она не подключает app.js и словарь
    получает отдельно.
    """
    client.get("/lang/en", follow_redirects=False)
    try:
        assert "Fill in this field." in client.get("/settings").text
        client.get("/logout", follow_redirects=False)
        assert "Fill in this field." in client.get("/login").text
    finally:
        client.post("/login", data={"username": "admin", "password": "admin"},
                    follow_redirects=False)
        client.get("/lang/ru", follow_redirects=False)


# ------------------------------------------------------------------- права
def _make_user(client, username: str, permissions: list[str], *,
               scope_all: bool = True, groups=(), devices=()) -> int:
    """Создать пользователя с заданными правами и вернуть его id."""
    from app import permissions as perms
    from app.database import query_one

    client.post("/settings/users", data={"new_username": username, "password": "s3cret1"})
    user_id = query_one("SELECT id FROM users WHERE username = ?", (username,))["id"]
    perms.save(user_id, permissions, scope_all, groups, devices)
    return user_id


@contextlib.contextmanager
def _anon():
    """
    Клиент без входа, для публичных страниц.

    Тоже свой менеджер контекста, и по той же причине, что у `_as`:
    `with TestClient(app)` на выходе гасит приложение целиком вместе
    с фоновым воркером, общим на весь процесс. После такого выхода
    любая следующая задача в любом следующем тесте висела до таймаута,
    а искали её потом где угодно, только не здесь.
    """
    client = TestClient(app)
    try:
        yield client
    finally:
        client.close()


@contextlib.contextmanager
def _as(username: str):
    """
    Отдельный клиент, вошедший под указанным пользователем.

    Именно свой менеджер контекста, а не `with TestClient(app)`. Тот на
    входе поднимает приложение, а на выходе гасит его целиком: останавливает
    фоновый воркер и монитор, общие для всего процесса. Дальше задачи
    в следующих тестах повисали навсегда, а искать причину приходилось
    в совершенно другом месте.
    """
    client = TestClient(app)
    r = client.post("/login", data={"username": username, "password": "s3cret1"},
                    follow_redirects=False)
    assert r.status_code == 303, "не удалось войти"
    try:
        yield client
    finally:
        client.close()


def test_remember_me_outlives_the_usual_session(client):
    """
    Отмеченный вход переживает обычный срок сессии, неотмеченный нет.

    Короткая сессия защищает чужой компьютер, но на своём рабочем месте
    вход по три раза в день заканчивается паролем на бумажке. Проверяем
    обе стороны: галочка держит, отсутствие галочки не держит.
    """
    from app.config import settings

    _make_user(client, "усидчивый", ["devices.view"])
    was = settings.session_max_age
    try:
        with _anon() as long_client:
            long_client.post("/login", follow_redirects=False, data={
                "username": "усидчивый", "password": "s3cret1", "remember": "1"})
            assert long_client.cookies.get(settings.session_cookie), "сессия не выдана"

            # Обычный срок вышел, а отмеченная сессия должна работать
            settings.session_max_age = 0
            assert long_client.get("/devices").status_code == 200

        with _anon() as short_client:
            short_client.post("/login", follow_redirects=False, data={
                "username": "усидчивый", "password": "s3cret1"})
            assert short_client.get("/devices", follow_redirects=False)\
                .status_code == 303, "неотмеченный вход пережил свой срок"
    finally:
        settings.session_max_age = was

    # Признак лежит внутри подписанного значения, а не отдельной cookie:
    # подделать его в браузере нельзя
    assert "remember" not in " ".join(client.cookies.keys())


def test_remember_me_is_offered_on_the_login_page(client):
    """Галочка есть на самой форме входа, а не только в коде."""
    with _anon() as anon:
        body = anon.get("/login").text
    assert 'name="remember"' in body
    assert "Remember me" in body


def test_new_user_starts_with_no_rights(client):
    """
    Новая учётная запись создаётся без прав.

    Обратное было бы опасным сюрпризом: администратор завёл человека
    «посмотреть», а тот может перезагрузить весь парк.
    """
    _make_user(client, "nobody", [])
    with _as("nobody") as guest:
        assert guest.get("/settings").status_code == 403
        assert guest.get("/backups").status_code == 403
        assert guest.get("/history").status_code == 403
        # Дашборд остаётся доступным: это просто состояние своей области
        assert guest.get("/").status_code == 200


def test_password_change_answers_with_a_page(client):
    """
    Смена своего пароля отвечает страницей, а не ошибкой сервера.

    Роут собирал ответ по имени, которого в модуле не было, и падал уже
    после записи нового пароля в базу: человек видел Internal Server Error
    и не понимал, сменился пароль или нет. Проверка простая до неприличия,
    но её не было вовсе, поэтому поломка дожила до живой панели.
    """
    from app.auth import authenticate

    _make_user(client, "changer", ["settings.view"])
    with _as("changer") as person:
        wrong = person.post("/settings/password", data={
            "old_password": "не тот", "new_password": "s3cret2",
            "new_password2": "s3cret2"})
        assert wrong.status_code == 200
        assert "current password is wrong" in wrong.text
        assert authenticate("changer", "s3cret1"), "пароль сменился при неверном старом"

        short = person.post("/settings/password", data={
            "old_password": "s3cret1", "new_password": "123",
            "new_password2": "123"})
        assert short.status_code == 200

        ok = person.post("/settings/password", data={
            "old_password": "s3cret1", "new_password": "s3cret2",
            "new_password2": "s3cret2"})
        assert ok.status_code == 200
        assert "Password changed" in ok.text

    assert authenticate("changer", "s3cret2"), "новый пароль не работает"
    assert authenticate("changer", "s3cret1") is None, "старый пароль всё ещё принимается"


def test_password_change_without_settings_view_shows_no_accounts(client):
    """
    Свой пароль меняет кто угодно, но чужие учётки при этом не показываются.

    Ответ на смену пароля это та же страница настроек. Без проверки она
    выдала бы список всех учётных записей тому, кому саму страницу
    открывать нельзя.
    """
    _make_user(client, "changer2", ["settings.view"])
    _make_user(client, "quiet", [])

    with _as("quiet") as person:
        r = person.post("/settings/password", data={
            "old_password": "s3cret1", "new_password": "s3cret3",
            "new_password2": "s3cret3"})
        assert r.status_code == 200
        assert "Password changed" in r.text
        assert "changer2" not in r.text, "показаны чужие учётные записи"


def _invite(client, note: str = "подрядчик", hours: int = 48) -> str:
    """Выписать приглашение и вернуть его токен."""
    from app.database import query_one

    r = client.post("/settings/invites", data={"note": note, "hours": hours})
    assert r.status_code == 200
    row = query_one("SELECT token FROM invites ORDER BY id DESC LIMIT 1")
    return str(row["token"])


def test_invited_person_registers_and_gets_no_rights(client, router):
    """
    По приглашению человек заводит вход сам, но доступа это ему не даёт.

    Регистрация и права это два разных события. Если бы новая учётная
    запись получала хоть что-нибудь, ссылка в переписке становилась бы
    ключом от парка, а не от пустого кабинета.
    """
    from app.database import query_one

    token = _invite(client, "новый инженер")

    with _anon() as guest:
        page = guest.get(f"/invite/{token}")
        assert page.status_code == 200
        assert "новый инженер" in page.text

        done = guest.post(f"/invite/{token}", data={
            "username": "invited", "password": "s3cret9", "password2": "s3cret9"},
            follow_redirects=False)
        assert done.status_code == 303, "после регистрации не пустили внутрь"

        # Вошёл сразу, но панель для него пустая
        home = guest.get("/")
        assert home.status_code == 200
        assert "it has no rights yet" in home.text
        assert guest.get("/settings").status_code == 403
        assert guest.get("/backups").status_code == 403

    row = query_one("SELECT permissions FROM users WHERE username = ?", ("invited",))
    assert row and row["permissions"] == "", "новая запись получила права"


def test_invite_link_works_once(client, router):
    """
    Ссылка одноразовая.

    Иначе приглашение, оставшееся в чате, заводит второго человека через
    месяц, и в списке учётных записей появляется кто-то, кого никто не звал.
    """
    token = _invite(client, "разовый")

    with _anon() as first:
        first.post(f"/invite/{token}", data={
            "username": "once-one", "password": "s3cret9", "password2": "s3cret9"},
            follow_redirects=False)

    with _anon() as second:
        page = second.get(f"/invite/{token}")
        assert page.status_code == 404
        second.post(f"/invite/{token}", data={
            "username": "once-two", "password": "s3cret9", "password2": "s3cret9"})

    from app.database import query_one

    assert query_one("SELECT id FROM users WHERE username = ?", ("once-two",)) is None


def test_expired_and_revoked_invites_are_refused(client, router):
    """
    Просроченное и отозванное приглашение не работает, и отвечают они одинаково.

    Разные ответы подсказали бы перебирающему, что токен существует.
    Человеку с настоящей ссылкой разница не помогла бы: ему в любом случае
    нужна новая.
    """
    from app.database import execute, query_one

    stale = _invite(client, "просроченный")
    execute("UPDATE invites SET expires_at = datetime('now','-1 hour') WHERE token = ?",
            (stale,))

    revoked = _invite(client, "отозванный")
    invite_id = query_one("SELECT id FROM invites WHERE token = ?", (revoked,))["id"]
    assert client.post(f"/settings/invites/{invite_id}/revoke").status_code == 200

    with _anon() as guest:
        for token in (stale, revoked, "z" * 32):
            assert guest.get(f"/invite/{token}").status_code == 404
            guest.post(f"/invite/{token}", data={
                "username": "sneaky", "password": "s3cret9", "password2": "s3cret9"})

    assert query_one("SELECT id FROM users WHERE username = ?", ("sneaky",)) is None


def test_invite_cannot_take_over_an_existing_account(client, router):
    """
    Занятое имя не перехватывается.

    Иначе приглашённый набрал бы «admin» с новым паролем и получил бы чужую
    учётную запись. Проверка на сервере, а не в форме.
    """
    from app.database import query_one

    before = query_one("SELECT password_hash FROM users WHERE username = ?", ("admin",))
    token = _invite(client, "самозванец")

    with _anon() as guest:
        answer = guest.post(f"/invite/{token}", data={
            "username": "admin", "password": "s3cret9", "password2": "s3cret9"})
        assert answer.status_code == 400
        assert "already taken" in answer.text

    after = query_one("SELECT password_hash FROM users WHERE username = ?", ("admin",))
    assert after["password_hash"] == before["password_hash"], "чужой пароль переписан"

    # Приглашение при этом не потрачено: человек попробует ещё раз
    assert query_one("SELECT used_at FROM invites WHERE token = ?", (token,))["used_at"] is None


def test_only_user_manager_can_invite(client, router):
    """Выписывать приглашения может только тот, кто и так управляет людьми."""
    _make_user(client, "notmanager", ["settings.view"])

    with _as("notmanager") as guest:
        assert guest.post("/settings/invites", data={"note": "нельзя"}).status_code == 403


def test_invite_token_is_not_written_to_the_audit_log(client, router):
    """
    Токен приглашения в журнал действий не попадает.

    Это пароль от входа в систему. В журнале он пережил бы и отзыв ссылки,
    и увольнение того, кому её выписали.
    """
    from app.database import query

    token = _invite(client, "без следа")
    rows = query("SELECT * FROM audit_log WHERE action = 'Invitation created'")
    assert rows, "создание приглашения не записано вовсе"
    for row in rows:
        assert token not in " ".join(str(v) for v in dict(row).values())


def test_action_without_permission_is_refused_by_the_api(client, router):
    """
    Запрет на действие проверяется на сервере, а не в интерфейсе.

    Спрятанная кнопка это удобство. Запрос можно отправить и curl-ом,
    поэтому проверка обязана стоять в самом роуте.
    """
    device_id = _add_device(client, router, "perm-device")
    _make_user(client, "checker", ["action.check"])

    with _as("checker") as operator:
        ok = operator.post("/api/jobs", json={
            "action": "check", "device_ids": [device_id], "params": {}})
        assert ok.status_code == 200

        denied = operator.post("/api/jobs", json={
            "action": "reboot", "device_ids": [device_id], "params": {}})
        assert denied.status_code == 403
        assert "reboot" not in [a["name"] for a in operator.get("/api/actions").json()]


def test_scope_hides_other_devices(client, router):
    """Устройства вне области не видны ни на страницах, ни в API."""
    from app.database import execute

    mine = _add_device(client, router, "scope-mine")
    theirs = _add_device(client, router, "scope-theirs")
    _make_user(client, "narrow", ["action.check"], scope_all=False, devices=[mine])

    with _as("narrow") as limited:
        page = limited.get("/devices?status=").text
        assert "scope-mine" in page
        assert "scope-theirs" not in page

        # Чужая карточка для этого пользователя просто не существует
        assert limited.get(f"/devices/{theirs}").status_code == 403

        # И задачу на неё поставить нельзя, даже зная идентификатор
        r = limited.post("/api/jobs", json={
            "action": "check", "device_ids": [theirs], "params": {}})
        assert r.status_code == 403

        # «Все устройства» означает всё, что видит он, а не весь парк
        r = limited.post("/api/jobs", json={"action": "check", "all": True, "params": {}})
        assert r.status_code == 200
        from app.database import query
        items = query("SELECT device_id FROM job_items WHERE job_id = ?", (r.json()["job_id"],))
        assert {i["device_id"] for i in items} == {mine}


def test_device_rows_can_be_filtered_by_operator_and_model(client, router):
    """Оператор и модель фильтруют строки по отдельности и вместе."""
    from app.database import execute

    devices = {
        "filter-device-a": ("filter-operator-a", "filter-model-a"),
        "filter-device-b": ("filter-operator-a", "filter-model-b"),
        "filter-device-c": ("filter-operator-b", "filter-model-a"),
    }
    for name in devices:
        device_id = _add_device(client, router, name)
        execute("UPDATE devices SET operator = ?, board_name = ? WHERE id = ?",
                (*devices[name], device_id))

    by_operator = client.get("/devices/rows?operator=filter-operator-a&status=").text
    assert "filter-device-a" in by_operator
    assert "filter-device-b" in by_operator
    assert "filter-device-c" not in by_operator

    by_model = client.get("/devices/rows?model=filter-model-a&status=").text
    assert "filter-device-a" in by_model
    assert "filter-device-c" in by_model
    assert "filter-device-b" not in by_model

    combined = client.get(
        "/devices/rows?operator=filter-operator-a&model=filter-model-a&status=").text
    assert "filter-device-a" in combined
    assert "filter-device-b" not in combined
    assert "filter-device-c" not in combined

    page = client.get(
        "/devices?operator=filter-operator-a&model=filter-model-a&status=").text
    assert 'value="filter-operator-a"' in page
    assert 'value="filter-model-a"' in page
    assert re.search(r'<option value="filter-operator-a"\s+selected>', page)
    assert re.search(r'<option value="filter-model-a"\s+selected>', page)


def test_device_list_hides_api_port_marks_plain_api_and_removes_check_column(client, router):
    from app.database import execute

    plain_id = _add_device(client, router, "list-plain-api", api_port=8728)
    ssl_id = _add_device(client, router, "list-ssl-api", api_port=8729, use_ssl=True)
    execute("UPDATE devices SET host=? WHERE id=?", ("192.0.2.10", plain_id))
    execute("UPDATE devices SET host=? WHERE id=?", ("192.0.2.11", ssl_id))

    rows = (
        client.get("/devices/rows?q=list-plain-api&status=").text
        + client.get("/devices/rows?q=list-ssl-api&status=").text
    )
    page = client.get("/devices?q=list-plain-api&status=").text
    headers = page.split("<thead>", 1)[1].split("</thead>", 1)[0]

    assert "192.0.2.10" in rows
    assert "192.0.2.11" in rows
    assert "192.0.2.10:8728" not in rows
    assert "192.0.2.11:8729" not in rows
    assert rows.count('class="api-ssl-warning"') == 1


def test_device_list_defaults_to_online_and_preserves_explicit_any(client, router):
    from app.database import execute

    online = _add_device(client, router, "default-online-device")
    offline = _add_device(client, router, "default-offline-device")
    unknown = _add_device(client, router, "default-unknown-device")
    disabled_online = _add_device(client, router, "default-disabled-online-device")
    execute("UPDATE devices SET status='online' WHERE id=?", (online,))
    execute("UPDATE devices SET status='offline' WHERE id=?", (offline,))
    execute("UPDATE devices SET status='unknown' WHERE id=?", (unknown,))
    execute(
        "UPDATE devices SET status='online', enabled=0 WHERE id=?",
        (disabled_online,),
    )

    page = client.get("/devices").text
    rows = client.get("/devices/rows").text
    all_page = client.get("/devices?status=").text
    all_rows = client.get("/devices/rows?status=").text

    assert "default-online-device" in page and "default-online-device" in rows
    assert "default-offline-device" not in page and "default-offline-device" not in rows
    assert "default-unknown-device" not in page and "default-unknown-device" not in rows
    assert "default-disabled-online-device" not in page
    assert 'option value="online"  selected' in page
    assert all(name in all_page and name in all_rows for name in (
        "default-online-device", "default-offline-device", "default-unknown-device",
        "default-disabled-online-device",
    ))


def test_device_list_separates_routeros_and_routerboot_updates(client, router):
    from app.database import execute

    routeros_id = _add_device(client, router, "list-routeros-update")
    routerboot_id = _add_device(client, router, "list-routerboot-update")
    no_update_id = _add_device(client, router, "list-no-update")
    for device_id in (routeros_id, routerboot_id, no_update_id):
        execute("UPDATE devices SET status='online' WHERE id=?", (device_id,))
    execute(
        "UPDATE devices SET ros_version='7.14.3', latest_version='7.20.1', "
        "update_channel='stable', current_firmware='7.14.3', upgrade_firmware='7.14.3' "
        "WHERE id=?",
        (routeros_id,),
    )
    execute(
        "UPDATE devices SET ros_version='7.14.3', latest_version='7.14.3', "
        "current_firmware='7.14.3', upgrade_firmware='7.15.0' WHERE id=?",
        (routerboot_id,),
    )
    execute(
        "UPDATE devices SET ros_version='7.14.3', latest_version='7.14.3', "
        "current_firmware='7.14.3', upgrade_firmware='7.14.3' WHERE id=?",
        (no_update_id,),
    )

    page = client.get("/devices?q=list-").text
    routeros_rows = client.get("/devices?status=update&q=list-").text
    routerboot_rows = client.get("/devices?status=routerboard_update&q=list-").text

    assert "RouterOS" in page and "7.20.1" in page
    assert "RouterBOOT" in page and "7.15.0" in page
    rows = page.split('<tr class="device-row">')[1:]
    routeros_row = next(row for row in rows if "list-routeros-update" in row)
    routerboot_row = next(row for row in rows if "list-routerboot-update" in row)
    routeros_cell = routeros_row.split(
        '<td class="mono nowrap" data-sort=', 1)[1].split("</td>", 1)[0]
    routerboot_cell = routerboot_row.split(
        '<td class="mono nowrap" data-sort=', 1)[1].split("</td>", 1)[0]
    assert routeros_cell.index("7.14.3") < routeros_cell.index('<div class="small">')
    assert '<div class="small">' in routeros_cell and "RouterOS" in routeros_cell
    assert '<div class="small">' in routerboot_cell and "RouterBOOT" in routerboot_cell
    assert "list-routeros-update" in routeros_rows
    assert "list-routerboot-update" not in routeros_rows
    assert "list-routerboot-update" in routerboot_rows
    assert "list-routeros-update" not in routerboot_rows

    client.get("/lang/it", follow_redirects=False)
    italian_page = client.get("/devices").text
    assert "Aggiornamento RouterOS disponibile" in italian_page
    assert "Aggiornamento RouterBOOT disponibile" in italian_page
    client.get("/lang/ru", follow_redirects=False)


def test_device_list_shows_count_for_active_filters_and_refreshes_it(client, router):
    _add_device(client, router, "filtered-count-alpha")
    _add_device(client, router, "filtered-count-beta")

    page = client.get("/devices?q=filtered-count&status=").text
    filtered_page = client.get("/devices?q=filtered-count-alpha&status=").text
    script = client.get("/static/app.js").text

    assert 'id="device-result-count">2</span>' in page
    assert 'id="device-result-count">1</span>' in filtered_page
    assert "device-result-count" in script
    assert "tbody.querySelectorAll('.row-check').length" in script


def test_device_detail_returns_to_filtered_device_list(client, router):
    from urllib.parse import quote, urlencode

    name = "return-filter-device"
    device_id = _add_device(client, router, name)
    from app.database import execute
    execute("UPDATE devices SET status='online' WHERE id=?", (device_id,))
    filters = urlencode({"q": name, "status": "online"})
    return_to = f"/devices?{filters}"
    encoded_return_to = quote(return_to, safe="/")

    rows = client.get("/devices/rows", params={"q": name, "status": "online"}).text
    detail = client.get(f"/devices/{device_id}", params={"return_to": return_to}).text
    unsafe_detail = client.get(
        f"/devices/{device_id}", params={"return_to": "https://example.com"}).text

    assert f'href="/devices/{device_id}?return_to={encoded_return_to}"' in rows
    assert f'href="{return_to}"' in unescape(detail)
    assert 'href="/devices">Back to list</a>' in unescape(unsafe_detail)


def test_device_detail_preserves_explicit_any_status_filter(client, router):
    from urllib.parse import quote

    device_id = _add_device(client, router, "return-any-status-device")
    return_to = f"/devices?q=return-any-status&status="
    encoded_return_to = quote(return_to, safe="/")

    rows = client.get("/devices/rows?q=return-any-status&status=").text
    detail = unescape(client.get(
        f"/devices/{device_id}", params={"return_to": return_to}).text)

    assert f'href="/devices/{device_id}?return_to={encoded_return_to}"' in rows
    assert f'href="{return_to}"' in detail


def test_device_detail_renders_without_waiting_for_router_queries(client, router, monkeypatch):
    import app.routes.devices as devices_route

    device_id = _add_device(client, router, "detail-does-not-wait")

    def unexpected_borrow(*_args, **_kwargs):
        pytest.fail("device detail should read cached network snapshots, not RouterOS")

    monkeypatch.setattr(devices_route.sessions.pool, "borrow", unexpected_borrow)

    response = client.get(f"/devices/{device_id}")

    assert response.status_code == 200


def test_device_detail_formats_uptime_for_selected_language(client, router):
    from app.database import execute
    from app.routes.deps import format_uptime

    device_id = _add_device(client, router, "detail-uptime-format")
    execute(
        "UPDATE devices SET uptime=? WHERE id=?",
        ("2w1d4h15m51s", device_id),
    )

    default_page = client.get(f"/devices/{device_id}").text
    assert format_uptime("2w1d4h15m51s", "en") in default_page

    client.get("/lang/it", follow_redirects=False)

    page = client.get(f"/devices/{device_id}").text

    assert format_uptime("2w1d4h15m51s", "it") in page
    client.get("/lang/ru", follow_redirects=False)


def test_device_detail_localizes_last_check_and_last_response(client, router):
    device_id = _add_device(client, router, "detail-last-response")
    client.get("/lang/it", follow_redirects=False)

    page = client.get(f"/devices/{device_id}").text

    assert "Ultima verifica" in page
    assert "Ultima risposta" in page
    assert "Ultimo contatto" not in page
    client.get("/lang/ru", follow_redirects=False)


def test_device_detail_shows_enabled_secondary_router_addresses(client, router):
    device_id = _add_device(client, router, "detail-ip-addresses")
    router.ip_addresses = [
        {"address": "127.0.0.1/8", "interface": "BRIDGE-LAN", "disabled": "false"},
        {"address": "192.168.10.249/24", "interface": "BRIDGE-LAN", "disabled": False},
        {"address": "192.168.10.250/24", "interface": "BRIDGE-LAN", "disabled": True},
        {"address": "192.168.10.251/24", "interface": "BRIDGE-LAN",
         "disabled": "false", "invalid": "true"},
    ]

    _run_and_wait(client, "check", [device_id], {})
    page = client.get(f"/devices/{device_id}").text

    assert "127.0.0.1" in page
    assert "192.168.10.249/24" in page
    assert "BRIDGE-LAN" in page
    assert "192.168.10.250/24" not in page
    assert "192.168.10.251/24" not in page


def test_device_detail_links_managed_wireguard_peer_with_search_prefilled(client, router):
    server_id = _wireguard_peer_device(client, router, "detail-wg-server")
    device_id = _add_device(client, router, "detail-wg-client")
    router.wg_peers.append({
        ".id": "*detail-wg-client", "interface": "wg-hub", "name": "Branch router",
        "allowed-address": "127.0.0.1/32", "disabled": "false",
    })
    _run_and_wait(client, "check", [server_id], {})

    page = client.get(f"/devices/{device_id}").text
    wireguard_row = unescape(page).split(
        '<td class="muted">WireGuard</td>', 1)[1].split("</tr>", 1)[0]
    assert wireguard_row.index("wg-hub") < wireguard_row.index("Branch router")
    assert wireguard_row.index("Branch router") < wireguard_row.index("not connected")
    assert (
        f'href="/wireguard/peers?device_id={server_id}&interface=wg-hub&q=127.0.0.1"'
        in unescape(page)
    )
    peer_page = client.get(
        f"/wireguard/peers?device_id={server_id}&interface=wg-hub&q=127.0.0.1"
    ).text
    assert 'id="wg-peer-search" type="search"' in peer_page
    assert 'value="127.0.0.1"' in peer_page


def test_device_detail_does_not_expose_wireguard_peers_outside_user_scope(client, router):
    server_id = _wireguard_peer_device(client, router, "detail-wg-private-server")
    device_id = _add_device(client, router, "detail-wg-private-client")
    router.wg_peers.append({
        ".id": "*detail-wg-private-client", "interface": "wg-hub",
        "name": "Private branch", "allowed-address": "127.0.0.1/32",
        "disabled": "false",
    })
    _run_and_wait(client, "check", [server_id], {})
    _make_user(
        client, "wg-detail-limited", ["wireguard.peers.manage"],
        scope_all=False, devices=[device_id],
    )

    with _as("wg-detail-limited") as limited:
        page = limited.get(f"/devices/{device_id}").text

    assert f"device_id={server_id}" not in page


def test_device_filter_options_respect_user_scope(client, router):
    """В списках фильтров нет операторов и моделей скрытых устройств."""
    from app.database import execute

    mine = _add_device(client, router, "filter-scope-mine")
    theirs = _add_device(client, router, "filter-scope-theirs")
    execute("UPDATE devices SET operator = ?, board_name = ? WHERE id = ?",
            ("scope-filter-visible-operator", "scope-filter-visible-model", mine))
    execute("UPDATE devices SET operator = ?, board_name = ? WHERE id = ?",
            ("scope-filter-hidden-operator", "scope-filter-hidden-model", theirs))
    _make_user(client, "filter-scoped", ["action.check"], scope_all=False, devices=[mine])

    with _as("filter-scoped") as limited:
        page = limited.get("/devices").text
        assert 'value="scope-filter-visible-operator"' in page
        assert 'value="scope-filter-visible-model"' in page
        assert 'value="scope-filter-hidden-operator"' not in page
        assert 'value="scope-filter-hidden-model"' not in page


def test_scope_by_group(client, router):
    """Область можно задать группой, а не перечислением устройств."""
    from app.database import execute, query_one, utcnow

    execute("INSERT INTO groups (name, created_at) VALUES ('Регион-1', ?)", (utcnow(),))
    group_id = query_one("SELECT id FROM groups WHERE name='Регион-1'")["id"]

    inside = _add_device(client, router, "grp-inside")
    outside = _add_device(client, router, "grp-outside")
    execute("UPDATE devices SET group_id = ? WHERE id = ?", (group_id, inside))

    _make_user(client, "regional", ["action.check"], scope_all=False, groups=[group_id])
    with _as("regional") as limited:
        page = limited.get("/devices?status=").text
        assert "grp-inside" in page and "grp-outside" not in page


def test_backups_respect_permissions_and_scope(client, router):
    """
    Бэкапы отдаются только с правом и только по своим устройствам.

    В текстовом export лежит вся конфигурация, поэтому скачивание вынесено
    в отдельное право: видеть список и забирать файлы это разные вещи.
    """
    from app.database import execute, query_one, utcnow

    mine = _add_device(client, router, "bk-mine")
    theirs = _add_device(client, router, "bk-theirs")
    for device_id, name in ((mine, "bk-mine"), (theirs, "bk-theirs")):
        execute(
            "INSERT INTO backups (device_id, device_name, kind, filename, size, created_at)"
            " VALUES (?,?,?,?,?,?)",
            (device_id, name, "binary", f"{name}.backup", 100, utcnow()),
        )

    _make_user(client, "bkviewer", ["backups.view"], scope_all=False, devices=[mine])
    with _as("bkviewer") as viewer:
        page = viewer.get("/backups").text
        assert "bk-mine" in page and "bk-theirs" not in page

        theirs_backup = query_one(
            "SELECT id FROM backups WHERE device_id = ?", (theirs,))["id"]
        mine_backup = query_one(
            "SELECT id FROM backups WHERE device_id = ?", (mine,))["id"]

        # Права на скачивание нет вообще
        assert viewer.get(f"/backups/{mine_backup}/download").status_code == 403

    _make_user(client, "bkdownloader", ["backups.view", "backups.download"],
               scope_all=False, devices=[mine])
    with _as("bkdownloader") as downloader:
        # Своё скачать нельзя только потому, что файла нет на диске, а вот
        # чужое отбивается раньше — по области видимости
        assert downloader.get(f"/backups/{theirs_backup}/download").status_code == 403


def test_editing_devices_needs_permission(client, router):
    """Без права на правку устройств запрещены и создание, и удаление."""
    device_id = _add_device(client, router, "ro-device")
    _make_user(client, "readonly", ["action.check"])

    with _as("readonly") as viewer:
        assert viewer.post("/api/devices", json={
            "name": "sneaky", "host": "10.0.0.77", "username": "api"}).status_code == 403
        assert viewer.post(f"/api/devices/{device_id}/delete").status_code == 403
        assert viewer.post("/api/devices/bulk-delete",
                           json={"device_ids": [device_id]}).status_code == 403


def test_user_cannot_change_own_permissions(client):
    """
    Свои права менять нельзя.

    Иначе первым же неверным нажатием можно запереть себя снаружи,
    и чинить придётся правкой базы на сервере.
    """
    from app.database import query_one

    admin_id = query_one("SELECT id FROM users WHERE username='admin'")["id"]
    page = client.post(f"/settings/users/{admin_id}/permissions", data={"perm": []}).text
    assert "cannot change your own" in page.lower()

    fresh = query_one("SELECT permissions FROM users WHERE id = ?", (admin_id,))
    assert "full" in fresh["permissions"]


def test_existing_admins_keep_full_access_after_upgrade(tmp_path):
    """
    Обновление программы не должно отнимать доступ у существующих учёток.

    До появления прав все были администраторами, поэтому колонка заполняется
    значением «full». Иначе после обновления никто не смог бы войти в настройки.
    """
    import sqlite3

    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    conn.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, "
        "password_hash TEXT, is_active INTEGER DEFAULT 1, created_at TEXT)"
    )
    conn.execute("INSERT INTO users (username, password_hash, created_at) VALUES ('old','x','')")
    conn.commit()
    conn.close()

    conn = sqlite3.connect(db)
    conn.execute("ALTER TABLE users ADD COLUMN permissions TEXT NOT NULL DEFAULT 'full'")
    row = conn.execute("SELECT permissions FROM users WHERE username='old'").fetchone()
    conn.close()
    assert row[0] == "full"


def test_reality_check_asks_only_for_reading():
    """
    Сверка с настоящим роутером не может ничего изменить.

    Скрипт наводят на рабочую точку парка, поэтому право на ошибку тут
    нулевое. Разрешены только `print`, `monitor` и `export`, и список
    команд проверяется этим же правилом до отправки. Тест следит, чтобы
    в список не заехало что-то с `set`, `add` или `remove`.
    """
    import importlib.util
    from pathlib import Path

    spec = importlib.util.spec_from_file_location(
        "reality_check", Path("tools/reality_check.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert module.COMMANDS, "список команд пуст"
    # Сравниваем последнее слово пути, а не вхождение: «/ip/address/print»
    # содержит «add» внутри слова «address», и наивная проверка ловит его
    doing = {"set", "add", "remove", "run", "reboot", "upgrade", "load", "save"}
    for command, _args in module.COMMANDS:
        assert module.READ_ONLY.match(command), command
        assert command.rsplit("/", 1)[-1] not in doing, command

    # И само правило не должно пропускать изменяющие команды
    for danger in ("/system/reboot", "/ip/address/add", "/system/script/run",
                   "/system/identity/set", "/file/remove"):
        assert not module.READ_ONLY.match(danger), danger


def test_reality_check_takes_the_fleet_from_the_panel(client, router):
    """
    Обход парка берёт точки из базы и расшифровывает пароли на месте.

    Смысл режима в том, чтобы не задавать три переменные на каждую из
    полусотни точек: адреса, логины и пароли у панели уже есть. Выключенные
    точки пропускаются, их и панель не опрашивает.
    """
    import importlib.util
    from pathlib import Path

    from app.database import execute

    spec = importlib.util.spec_from_file_location(
        "reality_check_fleet", Path("tools/reality_check.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    alive = _add_device(client, router, "обход-живая")
    sleeping = _add_device(client, router, "обход-выключенная")
    execute("UPDATE devices SET enabled = 0 WHERE id = ?", (sleeping,))

    fleet = {row["name"]: row for row in module.fleet_from_db()}
    assert "обход-живая" in fleet
    assert "обход-выключенная" not in fleet, "выключенную точку опрашивать незачем"

    # Пароль расшифрован тем же ключом, что и везде: скрипт ходит
    # настоящей учёткой, а не просит вводить её руками
    assert fleet["обход-живая"]["password"] == "s3cret"
    assert "password_enc" not in fleet["обход-живая"]


def test_every_permission_is_actually_checked():
    """
    Каждое право из списка где-то проверяется.

    Галочка, которая ничего не запрещает, хуже отсутствующей: человек
    снимает её и уходит уверенный, что доступ закрыт. Так было
    с `devices.secrets`: право обещало спрятать пароли устройств
    и не упоминалось в коде ни разу.

    Тест грубый, ищет вхождение ключа по исходникам и шаблонам. Этого
    достаточно: право проверяют либо через `require`, либо через `has`,
    либо через `can` в шаблоне, и во всех трёх случаях ключ написан
    строкой рядом.

    Права вида `action.имя` из проверки исключены: их ключ собирается
    из имени действия в `can_run`, буквально в коде его нет. Что сам
    `can_run` вызывается перед постановкой задачи, проверяет отдельный
    тест про запуск действия без права.
    """
    from pathlib import Path

    from app import permissions

    haystack = ""
    for path in list(Path("app").rglob("*.py")) + list(Path("templates").rglob("*.html")):
        if path.name == "permissions.py":
            continue        # объявление это не проверка
        haystack += path.read_text(encoding="utf-8")

    idle = [key for key, *_ in permissions.all_permissions()
            if not key.startswith("action.") and key not in haystack]
    assert not idle, "право объявлено, но нигде не проверяется: " + ", ".join(idle)


def test_deferring_a_job_needs_its_own_permission(client, router):
    """
    Отложенный запуск закрыт правом, и не только в разметке.

    Поле «когда выполнить» можно спрятать, но запрос уходит из браузера,
    и подделать его ничего не стоит. Проверка обязана быть на сервере.
    """
    device_id = _add_device(client, router, "отложенный-запуск")
    _make_user(client, "nodelay", ["action.check"])

    with _as("nodelay") as limited:
        # Немедленный запуск разрешён: право на само действие есть
        answer = limited.post("/api/jobs", json={
            "action": "check", "device_ids": [device_id], "params": {}})
        assert answer.status_code == 200, answer.text

        # А отложенный нет
        answer = limited.post("/api/jobs", json={
            "action": "check", "device_ids": [device_id], "params": {},
            "scheduled_at": "2030-01-01T02:00"})
        assert answer.status_code == 403, answer.text

        # И поля в окне действия он не видит
        assert "action-schedule" not in limited.get(f"/devices/{device_id}").text

    # У того, кому право выдано, всё работает
    assert "action-schedule" in client.get(f"/devices/{device_id}").text










































# ------------------------------------------------ публичный лист состояния
def _group_with_devices(client, router, group_name: str) -> tuple[int, int]:
    """Создать группу с одной живой и одной упавшей точкой."""
    from app.database import execute, query_one, utcnow

    execute("INSERT INTO groups (name, created_at) VALUES (?,?)", (group_name, utcnow()))
    group_id = query_one("SELECT id FROM groups WHERE name = ?", (group_name,))["id"]

    now = utcnow()
    # Заведены давно: точки изображают давно живущие площадки, а простой
    # считается только за время наблюдения
    known = (_dt.datetime.now(_dt.timezone.utc)
             - _dt.timedelta(days=400)).strftime("%Y-%m-%d %H:%M:%S")
    for name, host, status in ((f"{group_name}-up", "10.44.0.1", "online"),
                               (f"{group_name}-down", "10.44.0.2", "offline")):
        execute(
            "INSERT INTO devices (name, host, username, password_enc, enabled, group_id,"
            " status, status_changed_at, ros_version, last_error, created_at, updated_at)"
            " VALUES (?,?,?,?,1,?,?,?,?,?,?,?)",
            (name, host, "api", "x", group_id, status, now,
             "7.21.5", "Host unreachable", known, now),
        )
    return group_id, 2


def test_public_page_shows_only_names_and_status(client, router):
    """
    Публичная страница отдаёт минимум: имя, статус, время.

    Ссылку дают подрядчикам, то есть людям вне периметра. Адреса это карта
    сети, версия RouterOS подсказывает, чем воспользоваться, а текст ошибки
    рассказывает о внутренностях системы. Ничего этого там быть не должно.
    """
    group_id, _ = _group_with_devices(client, router, "public-a")
    url = client.post(f"/api/groups/{group_id}/public-link",
                      json={"enabled": True}).json()["url"]
    token = url.rsplit("/", 1)[-1]

    with _anon() as anon:
        page = anon.get(f"/status/{token}")
        assert page.status_code == 200

        body = page.text
        assert "public-a-up" in body and "public-a-down" in body
        assert "10.44.0.1" not in body and "10.44.0.2" not in body
        assert "7.21.5" not in body
        assert "Host unreachable" not in body
        italian = anon.get(f"/status/{token}?lang=it")
        assert "Stato della rete · aggiornato ogni minuto" in italian.text
        assert "public-a-up" in italian.text

        # Поисковикам такую ссылку индексировать нельзя: она секретна ровно
        # до тех пор, пока не попала в выдачу
        assert "noindex" in page.headers.get("x-robots-tag", "")
        assert "no-store" in page.headers.get("cache-control", "")




def test_public_page_shows_downtime_for_the_day(client, router):
    """
    Публичная страница показывает простой за сутки.

    Состояние «сейчас» отвечает не на тот вопрос, который задают чаще:
    людям нужно знать, как точка вела себя за смену. Цифра считается тем
    же кодом, что и в панели, чтобы подрядчик и администратор не смотрели
    на разные числа.
    """
    from app.database import execute, query_one, utcnow

    group_id, _ = _group_with_devices(client, router, "public-down")
    device_id = query_one(
        "SELECT id FROM devices WHERE name = ?", ("public-down-up",))["id"]

    # Точка полежала полчаса и поднялась
    execute(
        "INSERT INTO status_events (device_id, device_name, device_host, status,"
        " reason, downtime, ts) VALUES (?,?,?,?,?,?,?)",
        (device_id, "public-down-up", "10.44.0.1", "online", "", 1800, utcnow()),
    )

    url = client.post(f"/api/groups/{group_id}/public-link",
                      json={"enabled": True}).json()["url"]
    token = url.rsplit("/", 1)[-1]

    with _anon() as anon:
        body = anon.get(f"/status/{token}?lang=en").text

    assert "Total downtime in the last 24 hours:" in body
    assert "30 min" in body
    # Лежащая точка тоже считается, поэтому итог больше получаса
    assert "No outages in the last 24 hours" not in body


def test_public_link_uses_the_external_address(client, router):
    """
    Ссылка строится по PUBLIC_BASE_URL, если он задан.

    Панель открывают изнутри по локальному адресу, и без этой настройки
    в ссылке оказывался бы он. Понять ошибку можно было бы только после
    того, как подрядчик ответит «не открывается».
    """
    from app.config import settings

    group_id, _ = _group_with_devices(client, router, "public-url")

    saved = settings.public_base_url
    settings.public_base_url = "http://example.net:6060"
    try:
        url = client.post(f"/api/groups/{group_id}/public-link",
                          json={"enabled": True}).json()["url"]
    finally:
        settings.public_base_url = saved

    assert url.startswith("http://example.net:6060/status/")

    # Без настройки остаётся адрес, по которому пришёл запрос
    url = client.post(f"/api/groups/{group_id}/public-link",
                      json={"enabled": True}).json()["url"]
    assert "/status/" in url and "example.net" not in url


def test_public_page_speaks_the_visitors_language(client, router):
    """
    Язык публичной страницы: выбор в адресе, потом язык браузера.

    Ссылку открывает человек со стороны, о котором известен только
    заголовок Accept-Language. В самой панели он намеренно не учитывается:
    там язык выбирает владелец учётной записи.
    """
    group_id, _ = _group_with_devices(client, router, "public-lang")
    url = client.post(f"/api/groups/{group_id}/public-link",
                      json={"enabled": True}).json()["url"]
    token = url.rsplit("/", 1)[-1]

    with _anon() as anon:
        unsupported = anon.get(f"/status/{token}?lang=ru")
        assert "Network status" in unsupported.text
        # An unsupported saved choice falls back to English.
        assert "Network status" in anon.get(f"/status/{token}").text

    with _anon() as other:
        page = other.get(f"/status/{token}",
                         headers={"Accept-Language": "ru-RU,ru;q=0.9,it;q=0.8"})
        assert "Stato della rete" in page.text

    with _anon() as english:
        page = english.get(f"/status/{token}",
                           headers={"Accept-Language": "en-GB,en;q=0.9"})
        assert "Network status" in page.text
        assert "Stato della rete" not in page.text


def test_public_page_is_read_only_for_anonymous(client, router):
    """С публичной страницы нельзя ни попасть внутрь, ни что-то запустить."""
    group_id, _ = _group_with_devices(client, router, "public-b")
    client.post(f"/api/groups/{group_id}/public-link", json={"enabled": True})

    with _anon() as anon:
        # Ни одна страница панели без входа не открывается
        assert anon.get("/devices", follow_redirects=False).status_code in (302, 303)
        assert anon.get("/api/stats").status_code == 401
        assert anon.post("/api/jobs", json={"action": "reboot", "all": True}).status_code == 401


def test_public_link_can_be_revoked(client, router):
    """Отзыв ссылки выключает старый адрес сразу."""
    group_id, _ = _group_with_devices(client, router, "public-c")
    url = client.post(f"/api/groups/{group_id}/public-link",
                      json={"enabled": True}).json()["url"]
    token = url.rsplit("/", 1)[-1]

    with _anon() as anon:
        assert anon.get(f"/status/{token}").status_code == 200

    client.post(f"/api/groups/{group_id}/public-link", json={"enabled": False})
    with _anon() as anon:
        assert anon.get(f"/status/{token}").status_code == 404

    # Повторное включение выдаёт другой токен, старый не воскресает
    new_url = client.post(f"/api/groups/{group_id}/public-link",
                          json={"enabled": True}).json()["url"]
    assert new_url != url
    with _anon() as anon:
        assert anon.get(f"/status/{token}").status_code == 404
        assert anon.get(f"/status/{new_url.rsplit('/', 1)[-1]}").status_code == 200


def test_unknown_token_is_indistinguishable_from_disabled(client):
    """
    Неизвестный и отозванный токен отвечают одинаково.

    Разница в ответах подсказала бы перебирающему, что он на верном пути.
    """
    with _anon() as anon:
        short = anon.get("/status/abc")
        long_wrong = anon.get("/status/" + "z" * 32)
        assert short.status_code == long_wrong.status_code == 404
        assert short.text == long_wrong.text
        assert "Page not found" in short.text
        italian = anon.get("/status/abc?lang=it")
        assert italian.status_code == 404
        assert "Pagina non trovata" in italian.text


def test_public_link_needs_group_permission(client):
    """Выдать публичную ссылку может только тот, кто управляет группами."""
    from app.database import execute, query_one, utcnow

    execute("INSERT INTO groups (name, created_at) VALUES ('perm-group', ?)", (utcnow(),))
    group_id = query_one("SELECT id FROM groups WHERE name='perm-group'")["id"]

    _make_user(client, "nolinks", ["action.check"])
    with _as("nolinks") as limited:
        r = limited.post(f"/api/groups/{group_id}/public-link", json={"enabled": True})
        assert r.status_code == 403

    assert query_one("SELECT public_token FROM groups WHERE id = ?", (group_id,))["public_token"] == ""


def test_group_route_errors_use_english_source_messages(client):
    from app import i18n

    i18n.load_catalogs()
    unnamed = client.post("/api/groups", data={"name": " "})
    assert unnamed.status_code == 400
    assert unnamed.json()["error"] == "A group name is required"

    missing = client.post("/api/groups/999999/public-link", json={"enabled": True})
    assert missing.status_code == 404
    assert missing.json()["error"] == "Group not found"
    assert i18n.translate_text("A group name is required", "it") == (
        "Il nome del gruppo è obbligatorio"
    )
    assert i18n.translate_text("Group not found", "it") == "Gruppo non trovato"


def test_public_visits_count_people_not_requests(client, router):
    """
    Счётчик считает открытия людьми, а не запросы.

    Страница обновляется сама раз в минуту, поэтому забытая открытой вкладка
    дала бы полторы тысячи «посещений» в сутки, и число перестало бы что-либо
    значить. Отличаем по короткоживущей cookie.
    """
    from app.database import query_one

    group_id, _ = _group_with_devices(client, router, "visits-a")
    token = client.post(f"/api/groups/{group_id}/public-link",
                        json={"enabled": True}).json()["url"].rsplit("/", 1)[-1]

    def hits() -> int:
        row = query_one("SELECT SUM(hits) AS c FROM public_visits WHERE group_id = ?",
                        (group_id,))
        return (row["c"] if row else 0) or 0

    with _anon() as one_person:
        for _ in range(6):
            one_person.get(f"/status/{token}")
    assert hits() == 1, "автообновление накрутило счётчик"

    with _anon() as another_person:
        another_person.get(f"/status/{token}")
    assert hits() == 2

    # Время последнего открытия видно администратору
    group = query_one("SELECT public_last_seen FROM groups WHERE id = ?", (group_id,))
    assert group["public_last_seen"]


def test_visits_are_not_counted_for_wrong_token(client, router):
    """Неверный токен ничего не считает: иначе перебор накрутил бы счётчик."""
    from app.database import query_one

    group_id, _ = _group_with_devices(client, router, "visits-b")
    client.post(f"/api/groups/{group_id}/public-link", json={"enabled": True})

    with _anon() as anon:
        for _ in range(3):
            anon.get("/status/" + "q" * 32)

    row = query_one("SELECT SUM(hits) AS c FROM public_visits WHERE group_id = ?", (group_id,))
    assert ((row["c"] if row else 0) or 0) == 0


# --------------------------------------------------- библиотека команд
def test_snippet_marker_is_guessed_from_the_text():
    """
    Имя создаваемого скрипта угадывается из текста.

    Угадывается только самый частый случай, `add name=X`. Умнее не надо:
    ошибка здесь молча испортит счётчик «где раскатано», а поле всё равно
    правится руками.
    """
    from app import snippets

    assert snippets.guess_marker(
        "/system script\nadd name=lte-watchdog policy=read source={}") == "lte-watchdog"
    assert snippets.guess_marker(
        '/system scheduler add name=wd-sched interval=1m') == "wd-sched"
    assert snippets.guess_marker("/ip service set api address=10.0.0.0/8") == ""




def test_snippet_routes_use_english_source_messages(client):
    from app import i18n
    from app.database import query_one

    i18n.load_catalogs()
    invalid = client.post("/api/snippets", json={"name": "", "body": ""})
    assert invalid.status_code == 400
    assert invalid.json()["error"] == "A name and the command text are required"
    client.get("/lang/it")
    invalid_italian = client.post("/api/snippets", json={"name": "", "body": ""})
    assert invalid_italian.json()["error"] == (
        "Sono necessari il nome e il testo dei comandi"
    )

    assert i18n.translate_text("Entry not found", "it") == "Record non trovato"
    assert i18n.translate_text("Saved command to library", "it") == (
        "Comando salvato nella libreria"
    )
    assert i18n.translate_text("Deleted command from library", "it") == (
        "Comando eliminato dalla libreria"
    )

    missing = client.post("/api/snippets/999999/delete")
    assert missing.status_code == 404
    assert missing.json()["error"] == "Entry not found"

    saved = client.post("/api/snippets", json={
        "name": "locale-check",
        "body": "/system script add name=locale-check",
    })
    assert saved.status_code == 200, saved.text
    assert query_one(
        "SELECT id FROM audit_log WHERE action = ? ORDER BY id DESC LIMIT 1",
        ("Saved command to library",),
    )

    deleted = client.post(f"/api/snippets/{saved.json()['id']}/delete")
    assert deleted.status_code == 200, deleted.text
    assert query_one(
        "SELECT id FROM audit_log WHERE action = ? ORDER BY id DESC LIMIT 1",
        ("Deleted command from library",),
    )
    client.get("/lang/en", follow_redirects=False)


def test_library_shows_where_a_snippet_is_deployed(client, router):
    """
    «Где раскатано» считается по паспорту точек, а не по журналу запусков.

    Разница принципиальная. Журнал говорит «мы отправляли это в среду»,
    а паспорт отвечает на настоящий вопрос: «оно там сейчас есть?».
    Скрипт могли удалить руками, точку могли перезалить из бэкапа,
    задача могла упасть на середине парка.
    """
    from app import snippets
    from app.database import execute, query_one, utcnow

    with_script = _add_device(client, router, "с-watchdog")
    without = _add_device(client, router, "без-watchdog")

    execute("INSERT INTO device_scripts (device_id, kind, name, updated_at)"
            " VALUES (?, 'script', ?, ?)", (with_script, "lte-watchdog", utcnow()))

    snippet_id = snippets.save("Сторож LTE", "/system script\nadd name=lte-watchdog",
                               username="admin")
    assert query_one("SELECT marker FROM snippets WHERE id = ?",
                     (snippet_id,))["marker"] == "lte-watchdog"

    rows = {row["name"]: row for row in snippets.listing()}
    deployed = rows["Сторож LTE"]["devices"]
    assert [d["id"] for d in deployed] == [with_script]
    assert without not in [d["id"] for d in deployed]

    # И обратная сторона, ради которой всё и затевалось: где ещё нет
    assert without in [d["id"] for d in rows["Сторож LTE"]["missing"]]
    assert with_script not in [d["id"] for d in rows["Сторож LTE"]["missing"]]

    page = client.get("/scripts")
    assert page.status_code == 200
    assert "Сторож LTE" in page.text and "с-watchdog" in page.text






def test_where_deployed_window_gets_the_list_it_shows(client, router):
    """
    Окно «Где стоит» получает точки, а не пустоту.

    Список точек лежит в словаре, который страница отдаёт в браузер.
    Рядом с ним лежал `missing`, а самих точек не было, и оттого соседняя
    ссылка «Где ещё нет» работала, а эта открывала пустое окно со счётчиком
    ноль. Со стороны выглядело так, будто панель потеряла раскатку.
    """
    import json

    from app import snippets
    from app.database import execute, utcnow

    точка = _add_device(client, router, "окно-где-стоит")
    execute("INSERT INTO device_scripts (device_id, kind, name, updated_at)"
            " VALUES (?, 'script', ?, ?)", (точка, "oknowatch", utcnow()))
    snippets.save("Сторож окна", "/system script\nadd name=oknowatch",
                  username="admin")

    client.get("/lang/en", follow_redirects=False)
    page = client.get("/scripts").text
    словарь = page.split("const SNIPPET_DATA", 1)[1].split("};", 1)[0]

    assert "devices:" in словарь, "точки не уехали в браузер"
    # tojson экранирует кириллицу в \uXXXX, поэтому имя ищется в том же виде
    assert json.dumps("окно-где-стоит")[1:-1] in словарь
    for кусок in словарь.split("devices:")[1:]:
        assert not кусок.lstrip().startswith("[]"), "список точек пуст"


def test_fleet_view_shows_scripts_nobody_added_from_the_panel(client, router):
    """
    В сводке видно и то, чего в библиотеке нет.

    Скрипт, заведённый руками полгода назад на трёх точках из сорока
    девяти, это ровно тот случай, ради которого раздел и нужен: панель
    про него не знает, а он там работает.
    """
    from app import snippets
    from app.database import execute, utcnow

    device_id = _add_device(client, router, "чужой-скрипт")
    execute("INSERT INTO device_scripts (device_id, kind, name, updated_at)"
            " VALUES (?, 'scheduler', ?, ?)", (device_id, "старый-сторож", utcnow()))

    found = {row["name"]: row for row in snippets.fleet()}
    assert [d["name"] for d in found["старый-сторож"]["devices"]] == ["чужой-скрипт"]
    assert found["старый-сторож"]["known"] is False, "чужой скрипт выдан за наш"

    # Имена точек прямо в сводке: счётчик без них заставляет обходить парк
    client.get("/lang/it", follow_redirects=False)
    page = client.get("/scripts")
    assert "no, creato al di fuori del pannello" in page.text
    assert "чужой-скрипт" in page.text
    client.get("/lang/en", follow_redirects=False)


def test_deploy_dialog_offers_the_sites_without_the_script(client, router):
    """
    Диалог раскатки предлагает точки, где скрипта ещё нет.

    Ради этого раздел и делался: скрипты работают по расписанию, руками
    их запускать не надо, а вопрос всегда один и тот же: «на скольких
    точках из сорока девяти этого ещё нет». Список должен приехать на
    страницу готовым, а не собираться обходом парка глазами.
    """
    from app import snippets
    from app.database import execute, utcnow

    with_script = _add_device(client, router, "точка-со-сторожем")
    without = _add_device(client, router, "точка-без-сторожа")
    execute("INSERT INTO device_scripts (device_id, kind, name, updated_at)"
            " VALUES (?, 'script', ?, ?)", (with_script, "lte-watchdog", utcnow()))

    snippets.save(name="Сторож LTE", body="/system script add name=lte-watchdog source={}")

    rows = {r["name"]: r for r in snippets.listing()}
    absent = [d["id"] for d in rows["Сторож LTE"]["missing"]]
    assert without in absent
    assert with_script not in absent, "предлагаем поставить туда, где уже стоит"

    page = client.get("/scripts").text
    assert "Where to deploy" in page, "нет диалога выбора цели"
    assert "Where it is missing" in page
    # Кнопка ставит скрипт, а не запускает его: расписание отработает само
    assert "Deploy" in page and "runSnippet" not in page


def test_scripts_page_says_how_old_its_picture_is(client, router):
    """
    Сводка по парку датирована, потому что это снимок, а не живой опрос.

    Скрипт, снятый с точки руками через Winbox, висит в списке до
    следующего обхода. Без даты сбора это выглядит не как устаревшая
    запись, а как ошибка панели: человек удалил, а она показывает прежнее.
    Своё удаление панель правит сразу, чужое видит только на обходе.
    """
    from app import snippets
    from app.database import execute, utcnow

    client.get("/lang/en", follow_redirects=False)
    точка = _add_device(client, router, "паспорт-датирован")
    execute("UPDATE devices SET inventory_at = ? WHERE id = ?", (utcnow(), точка))

    возраст = snippets.passport_age()
    assert возраст["newest"], "дата сбора не посчитана"
    assert возраст["known"] >= 1

    page = client.get("/scripts").text
    assert "from inventories collected" in page

    # Точки, которые не опрашивались ни разу, считаются отдельно: у них
    # сведений нет вовсе, и показывать по ним ноль честнее, чем молчать
    без_паспорта = _add_device(client, router, "без-паспорта")
    execute("UPDATE devices SET inventory_at = '' WHERE id = ?", (без_паспорта,))
    assert snippets.passport_age()["never"] >= 1

    client.get("/lang/it", follow_redirects=False)
    try:
        import re

        page = client.get("/scripts").text
        assert "Script presenti sui dispositivi" in page
        assert "Inventari raccolti tra " in page
        assert re.search(r"siti senza inventario: \d+", page)
        assert "from inventories collected" not in page
    finally:
        client.get("/lang/en", follow_redirects=False)


def test_removing_a_script_clears_it_from_device_and_passport(client, router):
    """
    Удаление снимает запись с устройства и сразу правит паспорт.

    Если паспорт не поправить, удалённое провисит в разделе «Скрипты»
    до следующего обхода, и человек решит, что кнопка не сработала,
    и нажмёт её второй раз.
    """
    from app.database import execute, utcnow

    router.scripts.append({".id": "*7", "name": "auto-reboot", "source": "/system reboot"})
    router.schedulers.append({".id": "*8", "name": "auto-reboot", "interval": "1d"})

    device_id = _add_device(client, router, "точка-с-мусором")
    for kind in ("script", "scheduler"):
        execute("INSERT INTO device_scripts (device_id, kind, name, updated_at)"
                " VALUES (?,?,?,?)", (device_id, kind, "auto-reboot", utcnow()))

    job = _run_and_wait(client, "remove_script", [device_id],
                        {"script_name": "auto-reboot", "kind": "both"})
    assert job["status"] == "done"

    assert not [s for s in router.scripts if s["name"] == "auto-reboot"]
    assert not [s for s in router.schedulers if s["name"] == "auto-reboot"]
    assert query_one("SELECT 1 FROM device_scripts WHERE device_id = ? AND name = ?",
                     (device_id, "auto-reboot")) is None


def test_removing_a_script_that_is_not_there_is_not_an_error(client, router):
    """
    Точка без этой записи не считается сбоем.

    Удаление запускается сразу на группе, и жалоба с каждой точки, где
    записи не было, прятала бы настоящие ошибки среди шума.
    """
    device_id = _add_device(client, router, "точка-чистая")

    job = _run_and_wait(client, "remove_script", [device_id],
                        {"script_name": "нет-такого", "kind": "script"})
    assert job["status"] == "done"
    assert job["fail_count"] == 0

    item = query_one("SELECT status, result FROM job_items WHERE job_id = ?", (job["id"],))
    assert item["status"] == "ok"
    assert "nothing to remove on this site" in item["result"]


def test_removing_a_script_needs_its_own_permission(client, router):
    """
    Удаление это отдельное право, а не довесок к просмотру библиотеки.

    Кнопки в сводке у такого человека тоже быть не должно: предлагать
    то, что не сработает, хуже, чем не предлагать.
    """
    device_id = _add_device(client, router, "точка-под-охраной")
    _make_user(client, "librarian2", ["settings.view", "action.cli"])

    with _as("librarian2") as guest:
        answer = guest.post("/api/jobs", json={
            "action": "remove_script", "device_ids": [device_id],
            "params": {"script_name": "auto-reboot", "kind": "script"}})
        assert answer.status_code == 403
        assert 'onclick="removeFleet' not in guest.get("/scripts").text


def test_snippet_knows_both_the_script_and_its_scheduler(client, router):
    """
    Запись библиотеки помнит все имена, которые создаёт.

    Скрипт и вызывающее его расписание называются по-разному, и, пока
    маркер был один, панель писала про собственное расписание «заведено
    вне панели». Своё, поставленное этой же кнопкой.
    """
    from app import snippets
    from app.database import execute, utcnow

    device_id = _add_device(client, router, "точка-со-сторожем-и-расписанием")
    for kind, name in (("script", "wd"), ("scheduler", "wd-sched")):
        execute("INSERT INTO device_scripts (device_id, kind, name, updated_at)"
                " VALUES (?,?,?,?)", (device_id, kind, name, utcnow()))

    snippets.save(name="Сторож", body=(
        "/system script add name=wd source={:log info \"ok\"}\n"
        "/system scheduler add name=wd-sched interval=1m on-event=\"/system script run wd\""))

    row = {r["name"]: r for r in snippets.listing()}["Сторож"]
    assert snippets.markers(row["marker"]) == ["wd", "wd-sched"]
    assert device_id in [d["id"] for d in row["devices"]]
    assert device_id not in [d["id"] for d in row["missing"]]

    # Точка со скриптом и его расписанием это одна точка, а не две.
    # Строка на найденную запись вместо строки на точку удваивала счётчик
    assert [d["id"] for d in row["devices"]].count(device_id) == 1

    # И в сводке по парку обе записи считаются нашими
    known = {f["name"]: f["known"] for f in snippets.fleet()}
    assert known["wd"] is True
    assert known["wd-sched"] is True, "своё расписание выдано за чужое"


def test_old_snippets_get_their_second_marker_on_start(client, router):
    """
    Старым записям библиотеки имена дописываются при запуске.

    Имена вытаскиваются из текста только при сохранении, поэтому запись,
    заведённая до появления списка маркеров, так и осталась бы с одним
    именем, а человек увидел бы ровно то же, что вчера.

    Правку руками при этом не затираем: если сохранённого имени в тексте
    нет, значит его поставили осознанно.
    """
    from app import snippets
    from app.database import execute_changes, query_one

    body = ("/system script add name=wd2 source={:log info \"ok\"}\n"
            "/system scheduler add name=wd2-sched interval=1m on-event=\"x\"")
    old = snippets.save(name="Старая запись", body=body)
    execute_changes("UPDATE snippets SET marker = 'wd2' WHERE id = ?", (old,))

    handmade = snippets.save(name="Правленая руками", body=body, marker="совсем-другое")

    assert snippets.backfill_markers() == 1
    assert query_one("SELECT marker FROM snippets WHERE id = ?", (old,))["marker"] \
        == "wd2,wd2-sched"
    assert query_one("SELECT marker FROM snippets WHERE id = ?", (handmade,))["marker"] \
        == "совсем-другое", "затёрли имя, поставленное руками"

    # Второй проход ничего не меняет: он должен быть безобидным
    assert snippets.backfill_markers() == 0


def test_rollback_deadline_is_shown_in_local_time(client, router, monkeypatch):
    """
    Срок страховки печатается в местном времени.

    В базе всё в UTC, и раньше срок уходил в текст результата как есть:
    событие в 18:49 сообщало «подтвердите до 11:54». Человек читает это
    как «уже поздно» и не подтверждает, а через десять минут точка
    перезагружается.
    """
    from app import actions

    # Пояс сервера в тестах какой угодно, поэтому сравниваем с тем, что
    # даёт стандартное преобразование, а не с жёсткой строкой
    from datetime import datetime, timezone
    stamp = "2026-08-08 11:54:05"
    expected = (datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S")
                .replace(tzinfo=timezone.utc).astimezone()
                .strftime("%d.%m.%Y %H:%M:%S"))
    assert actions._local_time(stamp) == expected
    assert actions._local_time("") == ""
    assert actions._local_time("invalid date") == "invalid date"


def test_job_page_shows_parameter_labels_not_keys(client, router):
    """
    На странице задачи стоят подписи полей, а не ключи формы.

    `script_name` и `kind` понятны тому, кто писал действие. Тому, кто
    через неделю выясняет, что именно запускали, нужны слова.
    """
    client.get("/lang/en", follow_redirects=False)
    client.get("/lang/en", follow_redirects=False)
    device_id = _add_device(client, router, "точка-для-задачи")
    job = _run_and_wait(client, "remove_script", [device_id],
                        {"script_name": "auto-reboot", "kind": "scheduler"})

    page = client.get(f"/jobs/{job['id']}").text
    assert "Name on the device" in page
    assert "script_name" not in page
    # У выпадающих списков показывается подпись, а не внутреннее значение
    assert ">scheduler<" in page.replace(" ", "").replace("\n", "")


def test_job_detail_labels_scheduled_keep_as_copies_per_device(
    client, router,
):
    """A recurring job's internal retention parameter has a clear UI label."""
    from app import worker
    from app.database import query_one

    device_id = _add_device(client, router, "scheduled-retention-label")
    created = client.post("/api/backup-schedules", json={
        "target": "all",
        "at_time": "03:00",
        "keep": 3,
    })
    assert created.status_code == 200, created.text
    rule = query_one("SELECT id FROM backup_schedules ORDER BY id DESC LIMIT 1")

    job_id = worker.create_job(
        "backup",
        [device_id],
        {"do_binary": "1", "_scheduled_keep": 3},
        "admin",
        scheduled_at="2099-01-01 00:00:00",
        schedule_id=int(rule["id"]),
    )

    page = client.get(f"/jobs/{job_id}").text
    assert "Copies to keep per device" in page
    assert "_scheduled_keep" not in page
    assert ">3<" in page

    client.get("/lang/it", follow_redirects=False)
    localized_page = client.get(f"/jobs/{job_id}").text
    assert "Copie da conservare per dispositivo" in localized_page


def test_fleet_row_lists_only_devices_of_that_kind(client, router):
    """
    Строка сводки показывает точки со своим видом записи.

    Строки заведены парами «имя + вид», а список точек подбирался по
    одному имени. Из-за этого строка «net-watchdog, расписание» выводила
    точки, где лежит одноимённый скрипт: одиннадцать вместо одной,
    и все не те.
    """
    from app import snippets
    from app.database import execute, utcnow

    with_both = _add_device(client, router, "точка-с-парой")
    script_only = _add_device(client, router, "точка-только-скрипт")
    execute("INSERT INTO device_scripts (device_id, kind, name, updated_at)"
            " VALUES (?, 'script', 'дозор', ?)", (with_both, utcnow()))
    execute("INSERT INTO device_scripts (device_id, kind, name, updated_at)"
            " VALUES (?, 'scheduler', 'дозор', ?)", (with_both, utcnow()))
    execute("INSERT INTO device_scripts (device_id, kind, name, updated_at)"
            " VALUES (?, 'script', 'дозор', ?)", (script_only, utcnow()))

    rows = {(f["name"], f["kind"]): f for f in snippets.fleet()}
    scripts = [d["id"] for d in rows[("дозор", "script")]["devices"]]
    schedulers = [d["id"] for d in rows[("дозор", "scheduler")]["devices"]]

    assert sorted(scripts) == sorted([with_both, script_only])
    assert schedulers == [with_both], "в расписания попали точки со скриптом"
    # Число в колонке и длина списка это одно и то же число
    assert rows[("дозор", "scheduler")]["devices_count"] == 1


def test_backup_schedule_days_follow_the_interface_language(client, router):
    """
    Дни недели в расписании бэкапов переводятся вместе с интерфейсом.

    Подпись собирается в Python из нескольких дней, целиком такой строки
    в словаре быть не может, и язык туда не передавали. На английской
    странице стояло «пн, ср, пт» ровно рядом с формой, где те же дни
    подписаны Mon-Wed-Fri.
    """
    client.get("/lang/en", follow_redirects=False)
    client.get("/lang/en", follow_redirects=False)
    assert client.post("/api/backup-schedules", json={
        "target": "all", "at_time": "05:00", "keep": 3,
        "days": [1, 3, 5]}).status_code == 200

    default_page = client.get("/backups").text
    assert "Mon, Wed, Fri" in default_page

    client.get("/lang/it", follow_redirects=False)
    assert "lun, mer, ven" in client.get("/backups").text

    client.get("/lang/en", follow_redirects=False)
    try:
        page = client.get("/backups").text
        assert "Mon, Wed, Fri" in page
    finally:
        client.get("/lang/ru", follow_redirects=False)


def test_inventory_stops_when_the_link_dies_mid_walk():
    """
    Обход паспорта прекращается, если связь оборвалась на середине.

    Ответ, который не дочитали из сокета, никуда не девается: следующая
    команда читает хвост предыдущей, и в паспорт приезжают расписания
    с именами портов, а в интерфейсы имена скриптов. Выглядит это как
    нормальные данные, поэтому единственный честный выход — прекратить
    обход и оставить прежний снимок.
    """
    from app import inventory
    from app.mikrotik import DeviceError

    class Flaky:
        """Отвечает на всё, но на расписаниях теряет связь."""

        alive = True

        def __init__(self):
            self.asked = []

        def cmd(self, command, **kwargs):
            self.asked.append(command)
            if command == "/system/scheduler/print":
                self.alive = False
                raise DeviceError("Устройство не ответило на команду")
            if command == "/interface/print":
                return [{"name": "ether3", "type": "ether"}]
            return []

    flaky = Flaky()
    with pytest.raises(DeviceError):
        inventory.collect(flaky)

    assert "/interface/print" not in flaky.asked, "обход продолжился по мёртвой сессии"


def test_missing_table_does_not_stop_the_walk():
    """
    А вот отсутствие таблицы обходу не мешает.

    На коробке без PoE нет таблицы питания, на RouterOS 6 нет части
    команд. Соединение при этом живо, следующая команда получит свой
    ответ, и терять из-за этого весь паспорт незачем.
    """
    from app import inventory
    from app.mikrotik import DeviceError

    class Partial:
        alive = True

        def cmd(self, command, **kwargs):
            if "poe" in command or "health" in command:
                raise DeviceError("no such command prefix")
            if command == "/interface/print":
                return [{"name": "ether1", "type": "ether"}]
            return []

    data = inventory.collect(Partial())
    assert [p["name"] for p in data["ports"]] == ["ether1"]


def test_forgetting_the_inventory_clears_it_without_touching_the_device(client, router):
    """
    Кнопка «Забыть» убирает снимок из базы и не трогает роутер.

    Случай настоящий: в снимке оказались чужие данные, а точка на связь
    не выходит, и заменить снимок нечем. Пока он лежит, ерунда видна
    и в карточке, и в сводке «Что стоит на точках».
    """
    from app import inventory
    from app.database import execute, query_one, utcnow

    device_id = _add_device(client, router, "точка-с-мусором-в-паспорте")
    execute("INSERT INTO device_scripts (device_id, kind, name, updated_at)"
            " VALUES (?, 'scheduler', 'ether3', ?)", (device_id, utcnow()))
    execute("INSERT INTO device_ports (device_id, name, kind, physical, updated_at)"
            " VALUES (?, 'net-watchdog', 'bridge', 0, ?)", (device_id, utcnow()))

    assert client.post(f"/api/devices/{device_id}/inventory/forget").status_code == 200

    assert inventory.load(device_id)["has_data"] is False
    assert query_one("SELECT 1 FROM device_scripts WHERE device_id = ?", (device_id,)) is None
    # Само устройство остаётся на месте, речь только о снимке
    assert query_one("SELECT 1 FROM devices WHERE id = ?", (device_id,)) is not None
    assert "ether3" not in client.get("/scripts").text


def test_connection_reset_is_explained_not_just_numbered():
    """
    Разрыв соединения объясняется словами, а не кодом ошибки.

    `ConnectionResetError: [Errno 104]` на живом парке означает почти
    всегда одно: адрес панели не входит в список у `/ip service`.
    RouterOS принимает соединение и обрывает его на первом байте, поэтому
    снаружи порт выглядит открытым, а проверка `nc -vz` радостно
    отчитывается об успехе. Человеку по номеру ошибки не догадаться.
    """
    from app.mikrotik import _friendly

    text = _friendly(ConnectionResetError(104, "Connection reset by peer"))
    assert "Errno" not in text
    assert "/ip service" in text

    # Соседние случаи не перепутаны
    assert _friendly(ConnectionRefusedError()) != text
    assert _friendly(__import__("socket").timeout()) == "Connection timeout"


def test_report_can_be_narrowed_to_a_group_or_to_chosen_devices(client, router):
    """
    Отчёт выгружается по группе и по отдельным точкам.

    Отчёт по всему парку годится для разговора с начальством, а для
    разговора с провайдером нужен другой: только его точки. Раньше
    выбора не было вовсе, весь парк и точка.
    """
    from app.database import execute

    client.get("/lang/en", follow_redirects=False)
    first = _add_device(client, router, "отчёт-точка-1")
    second = _add_device(client, router, "отчёт-точка-2")
    group_id = client.post("/api/groups", data={"name": "Отчётная"}).json()["id"]
    execute("UPDATE devices SET group_id = ? WHERE id = ?", (group_id, first))

    def in_table(page: str, name: str) -> bool:
        """Есть ли точка в самом документе, а не в форме выбора охвата."""
        body = page.split("</form>")[-1]
        return name in body

    # Весь парк: обе точки в документе
    everything = client.get("/monitoring/report?hours=24").text
    assert in_table(everything, "отчёт-точка-1")
    assert in_table(everything, "отчёт-точка-2")
    assert "the whole fleet" in everything

    # Группа: только своя
    by_group = client.get(f"/monitoring/report?hours=24&group_id={group_id}").text
    assert in_table(by_group, "отчёт-точка-1")
    assert not in_table(by_group, "отчёт-точка-2")
    assert "group Отчётная" in by_group

    client.get("/lang/it", follow_redirects=False)
    italian_group = client.get(
        f"/monitoring/report?hours=24&group_id={group_id}").text
    assert "gruppo Отчётная" in italian_group
    client.get("/lang/en", follow_redirects=False)

    # Отдельная точка, и она сильнее выбранной группы
    picked = client.get(
        f"/monitoring/report?hours=24&group_id={group_id}&devices={second}").text
    assert in_table(picked, "отчёт-точка-2")
    assert not in_table(picked, "отчёт-точка-1")

    # То же самое в CSV, включая имя файла
    csv_answer = client.get(f"/monitoring/report.csv?hours=24&group_id={group_id}")
    assert csv_answer.status_code == 200
    body = csv_answer.content.decode("utf-8-sig")
    assert "отчёт-точка-1" in body and "отчёт-точка-2" not in body
    assert f"group{group_id}" in csv_answer.headers["content-disposition"]
    assert "tikpilot2-availability-" in csv_answer.headers["content-disposition"]


def test_report_groups_availability_by_operator(client, router):
    """
    Отчёт отвечает на вопрос «какой провайдер хуже», а не только «какая точка».

    Из полусотни строк это глазами не считается: у одного оператора десять
    точек, у другого три, и сумма простоя у первого больше просто потому,
    что их больше. Поэтому доступность в сводке средняя по точкам оператора,
    а простой и падения суммой.
    """
    from app.database import execute

    client.get("/lang/en", follow_redirects=False)
    client.get("/lang/en", follow_redirects=False)
    # Своя группа, потому что база в тестах общая и точки в ней копятся:
    # без охвата в отчёт приедут чужие, и сводка будет считаться по ним
    группа = client.post("/api/groups", data={"name": "Операторская"}).json()["id"]
    первый = _add_device(client, router, "мтс-точка-1")
    второй = _add_device(client, router, "мтс-точка-2")
    третий = _add_device(client, router, "билайн-точка")
    execute("UPDATE devices SET group_id = ?, operator = 'МТС'"
            " WHERE id IN (?, ?)", (группа, первый, второй))
    execute("UPDATE devices SET group_id = ?, operator = 'Билайн'"
            " WHERE id = ?", (группа, третий))

    page = client.get(f"/monitoring/report?hours=24&group_id={группа}").text

    сводка = page.split("By carrier")[1].split("</section>")[0]
    # Две точки одного оператора собираются в одну строку, а не в две
    assert сводка.count("МТС") == сводка.count("Билайн") == 1

    # В выгрузке оператор тоже есть, и колонка дописана в конец: чужие
    # сводные таблицы собраны по прежнему порядку колонок
    csv_answer = client.get(f"/monitoring/report.csv?hours=24&group_id={группа}")
    строки = csv_answer.content.decode("utf-8-sig").splitlines()
    assert строки[0].endswith(";Operator")
    assert sum(1 for с in строки[1:] if с.endswith(";МТС")) == 2


def test_brief_report_starts_with_a_verdict_in_words(client, router):
    """
    Отчёт для руководителя начинается с вывода, а не с цифр.

    «99,2 процента» ничего не говорит человеку, который не знает, много
    это или мало. Поэтому сначала фраза словами, а процент рядом мелким,
    и ни одного адреса или названия протокола на всём листе.
    """
    from app.database import execute

    client.get("/lang/en", follow_redirects=False)
    группа = client.post("/api/groups", data={"name": "Краткая"}).json()["id"]
    точка = _add_device(client, router, "краткая-точка")
    execute("UPDATE devices SET group_id = ? WHERE id = ?", (группа, точка))

    page = client.get(f"/monitoring/summary?hours=24&group_id={группа}")
    assert page.status_code == 200
    text = page.text

    assert "Network status" in text
    assert "Sites in total" in text and "Up all period" in text
    # Технических подробностей в этом документе быть не должно
    for лишнее in ("127.0.0.1", "CSV", "Outage log", "Address"):
        assert лишнее not in text, лишнее
    # Мониторинг видит только доступность и не знает, работает ли точка
    for неточное in ("не работают сейчас", "Не работала"):
        assert неточное not in text, неточное


def test_brief_report_says_out_loud_when_something_is_down_right_now(client, router):
    """
    Лежащая сейчас точка сильнее хорошего среднего за период.

    Месяц мог пройти прекрасно, но если сегодня не отвечают три площадки,
    отчёт, начинающийся словами «сеть работает стабильно», обесценивает
    себя целиком.
    """
    from app.database import execute

    client.get("/lang/en", follow_redirects=False)
    группа = client.post("/api/groups", data={"name": "Лежачая"}).json()["id"]
    точка = _add_device(client, router, "упавшая-точка")
    execute("UPDATE devices SET group_id = ?, status = 'offline' WHERE id = ?",
            (группа, точка))

    text = client.get(f"/monitoring/summary?hours=24&group_id={группа}").text

    assert "Needs attention now" in text
    assert "упавшая-точка" in text
    assert "Some sites are unreachable" in text
    assert "The link was steady" not in text


def test_brief_report_keeps_today_apart_from_the_period(client, router):
    """
    Лежащая сейчас точка и точка, штормившая на прошлой неделе, считаются
    порознь.

    Решения по ним разные: первую надо чинить сегодня, вторую обсуждать
    с провайдером. В одной цифре «с проблемами» они неразличимы, поэтому
    три кучки не пересекаются и в сумме дают весь парк.
    """
    from app.database import execute, utcnow

    client.get("/lang/en", follow_redirects=False)
    группа = client.post("/api/groups", data={"name": "Раздельная"}).json()["id"]
    молчит = _add_device(client, router, "сейчас-молчит")
    оправилась = _add_device(client, router, "штормило-вчера")
    ровная = _add_device(client, router, "без-единого-сбоя")
    execute("UPDATE devices SET group_id = ? WHERE id IN (?, ?, ?)",
            (группа, молчит, оправилась, ровная))
    execute("UPDATE devices SET status = 'offline' WHERE id = ?", (молчит,))
    execute(
        "INSERT INTO status_events (device_id, device_name, device_host, status,"
        " reason, downtime, ts) VALUES (?,?,?,?,?,?,?)",
        (оправилась, "штормило-вчера", "127.0.0.1", "online", "", 1800, utcnow()),
    )

    text = client.get(f"/monitoring/summary?hours=24&group_id={группа}").text

    def плитка(подпись: str) -> int:
        """Число из плитки с такой подписью."""
        хвост = text.split(подпись, 1)[1]
        return int(re.search(r">(\d+)<", хвост).group(1))

    assert плитка("Sites in total") == 3
    assert плитка("Unreachable now") == 1, "молчащая точка не в текущем статусе"
    assert плитка("Up all period") == 1
    # Четвёртое число живёт на другой оси и в эти три кучки не входит:
    # получасовой перебой в него не попал, а молчащая сейчас точка попала,
    # потому что она недоступна дольше часа
    assert плитка("Down over an hour") == 1


def test_brief_report_shows_all_the_mass_outages_it_counted():
    """
    Список массовых сбоев не урезается до пятёрки.

    «Показаны самые крупные, всего таких случаев 15» отправляло читателя
    за остальными десятью, а взять их негде: массовые сбои считаются
    только в этом отчёте. Потолок остался, но как страховка от месяца
    с бедой, а не как редактура.
    """
    from app.routes.pages import MASS_OUTAGE_LIMIT

    assert MASS_OUTAGE_LIMIT >= 15, "месяц с пятнадцатью сбоями обязан влезть"


def test_brief_report_lists_every_site_not_just_the_worst(client, router):
    """
    Простой показан у каждой точки, включая те, у кого его не было.

    Пятёрка худших отвечала на вопрос «где хуже всего», но не отвечала
    на тот, который задаёт заказчик: «а что было у меня». Точка, не попавшая
    в пятёрку, выглядела не как точка без простоя, а как точка, про которую
    промолчали. Спокойные строки остаются на листе как доказательство, что
    их проверяли, и сортировка сводит их в хвост.
    """
    from app.database import execute, utcnow

    client.get("/lang/en", follow_redirects=False)
    группа = client.post("/api/groups", data={"name": "Полная"}).json()["id"]
    имена = ["полная-тихая-1", "полная-тихая-2", "полная-тихая-3",
             "полная-тихая-4", "полная-тихая-5", "полная-шумная"]
    точки = {имя: _add_device(client, router, имя) for имя in имена}
    execute("UPDATE devices SET group_id = ? WHERE id IN (%s)"
            % ",".join("?" * len(точки)),
            (группа, *точки.values()))
    execute(
        "INSERT INTO status_events (device_id, device_name, device_host,"
        " status, reason, downtime, ts) VALUES (?,?,?,'online','',?,?)",
        (точки["полная-шумная"], "полная-шумная", "127.0.0.1", 3600, utcnow()))

    text = client.get(f"/monitoring/summary?hours=24&group_id={группа}").text
    таблица = text.split("Downtime by site", 1)[1]

    # Шесть точек, хотя проблема была у одной: пятёрка бы их не показала
    for имя in имена:
        assert имя in таблица, имя
    # Точка с простоем стоит выше спокойных
    порядок = [таблица.index(имя) for имя in имена]
    assert порядок[-1] == min(порядок), "шумная точка не первая в списке"
    # Спокойные строки приглушены, а не выброшены
    assert "calm" in таблица


def test_brief_report_counts_how_long_sites_were_down_not_how_many_blinked(client, router):
    """
    Четвёртое число это продолжительность, а не количество.

    Раньше там стояло «сколько точек теряли связь». Оно складывало
    несравнимое: точка, моргнувшая на две минуты, и точка, лежавшая шесть
    часов, давали одинаковый вклад, и по числу нельзя было понять, тревога
    это или обычная неделя. Вдобавок оно было разностью трёх соседних
    плиток и не приносило ничего нового.
    """
    from app.database import execute, utcnow

    client.get("/lang/en", follow_redirects=False)
    группа = client.post("/api/groups", data={"name": "Долгая"}).json()["id"]
    моргнула = _add_device(client, router, "моргнула-и-встала")
    лежала = _add_device(client, router, "лежала-полдня")
    execute("UPDATE devices SET group_id = ? WHERE id IN (?, ?)",
            (группа, моргнула, лежала))
    for точка, имя, секунд in ((моргнула, "моргнула-и-встала", 120),
                               (лежала, "лежала-полдня", 6 * 3600)):
        execute(
            "INSERT INTO status_events (device_id, device_name, device_host,"
            " status, reason, downtime, ts) VALUES (?,?,?,'online','',?,?)",
            (точка, имя, "127.0.0.1", секунд, utcnow()))

    text = client.get(f"/monitoring/summary?hours=24&group_id={группа}").text
    хвост = text.split("Down over an hour", 1)[1]
    assert int(re.search(r">(\d+)<", хвост).group(1)) == 1, "моргание сочтено аварией"



def test_verdict_speaks_plainly_about_each_state():
    """
    Каждому состоянию сети своя фраза, и она не противоречит цифре.

    Пороги те же, что красят таблицу в техническом отчёте: два документа
    об одном парке не должны расходиться в оценке.
    """
    from app.routes.pages import _verdict

    спокойно = _verdict(99.9, offline_now=0, troubled=0, total=40)
    assert спокойно == {"state": "good", "kind": "flawless"}

    ровно = _verdict(99.9, offline_now=0, troubled=2, total=40)
    assert ровно == {"state": "good", "kind": "stable"}

    заметно = _verdict(98.4, offline_now=0, troubled=6, total=40)
    assert заметно["state"] == "fair"

    плохо = _verdict(94.0, offline_now=0, troubled=20, total=40)
    assert плохо["state"] == "bad"

    # Лежащая точка перевешивает даже отличное среднее
    сейчас = _verdict(99.99, offline_now=2, troubled=2, total=40)
    assert сейчас == {"state": "bad", "kind": "offline_now"}


def test_mass_outage_is_told_apart_from_a_coincidence():
    """
    Массовый сбой это когда точки лежали одновременно, а не когда их много.

    Сорок отдельных падений за месяц и одна авария района выглядят в списке
    одинаково, а означают разное. Отличает их пересечение по времени.
    """
    from datetime import datetime, timedelta, timezone

    from app.routes.pages import _mass_outages

    начало = datetime(2026, 8, 20, 12, 0, tzinfo=timezone.utc)

    def простой(сдвиг_минут: int, длина_минут: int) -> dict:
        старт = начало + timedelta(minutes=сдвиг_минут)
        return {"start": старт, "end": старт + timedelta(minutes=длина_минут)}

    # Четыре точки пропали в одну минуту: это одна причина, а не четыре
    разом = _mass_outages([простой(0, 30) for _ in range(4)])
    assert len(разом) == 1
    assert разом[0]["devices"] == 4
    assert разом[0]["seconds"] == 30 * 60

    # Те же четыре падения, но по очереди и не пересекаясь: не массовый сбой
    поодиночке = _mass_outages([простой(i * 60, 30) for i in range(4)])
    assert поодиночке == []

    # Две точки это совпадение, которое случается в любом парке
    assert _mass_outages([простой(0, 30) for _ in range(2)]) == []

    # Точка, поднявшаяся ровно в ту секунду, когда упала соседняя,
    # эпизод не создаёт: иначе цепочка одиночных падений слипается
    впритык = _mass_outages([простой(0, 30), простой(30, 30), простой(60, 30)])
    assert впритык == []


def test_operator_summary_never_shows_more_downtime_than_the_period():
    """
    Простой у оператора не бывает длиннее самого отчёта.

    Сумма по четырнадцати точкам за сутки давала «1 дн 20 ч», и первая
    мысль у человека была не «это сумма», а «панель сломалась». Цифра
    была верная, а читалась как ошибка, и сравнить по ней операторов
    всё равно нельзя: она растёт вместе с числом площадок.
    """
    from app.routes.pages import _by_operator

    сутки = 24 * 3600

    def точка(процент: float, простой: int, падений: int) -> dict:
        return {"operator": "МТС", "uptime_percent": процент, "covered": 100,
                "down_seconds": простой, "outages": падений, "status": "online"}

    # Четырнадцать точек, у каждой по три часа простоя за сутки
    сводка = _by_operator([точка(87.5, 3 * 3600, 1) for _ in range(14)])[0]

    assert сводка["devices"] == 14
    assert сводка["down_seconds"] == 3 * 3600, "простой снова сложился по парку"
    assert сводка["down_seconds"] <= сутки
    assert сводка["outages"] == 1.0

    # Оператор с двумя точками, падающими вдвое чаще, обязан выглядеть хуже
    редкий = _by_operator([точка(87.5, 3 * 3600, 1) for _ in range(14)])[0]
    частый = _by_operator([точка(87.5, 3 * 3600, 3) for _ in range(2)])[0]
    assert частый["outages"] > редкий["outages"]


def test_report_without_operators_has_no_summary(client, router):
    """
    На парке с одним провайдером сводка не появляется.

    Она повторяла бы шапку отчёта слово в слово: те же точки, та же
    средняя доступность, тот же простой. Раздел, который ничего не
    добавляет, человек читает один раз и потом пролистывает вместе
    с соседними.
    """
    from app.database import execute

    группа = client.post("/api/groups", data={"name": "Одинокая"}).json()["id"]
    точка = _add_device(client, router, "единственный-провайдер")
    execute("UPDATE devices SET group_id = ?, operator = 'МТС' WHERE id = ?",
            (группа, точка))

    page = client.get(f"/monitoring/report?hours=24&group_id={группа}").text
    assert "By carrier" not in page


def test_showcase_hides_who_the_provider_is(client, router):
    """
    В режиме витрины имя оператора подменяется, как имя точки.

    Сводка показывает, кто из провайдеров хуже. Снимок такой таблицы
    с настоящими именами это публичная претензия к названной компании,
    а режим витрины ровно для снимков и сделан. Точки одного оператора
    при этом обязаны остаться одной строкой, иначе сводка рассыпется.
    """
    from app import demo
    from app.database import execute

    client.get("/lang/en", follow_redirects=False)
    group_name = f"Showcase-{router.port}"
    группа = client.post("/api/groups", data={"name": group_name}).json()["id"]
    первый = _add_device(client, router, "showcase-carrier-1")
    второй = _add_device(client, router, "showcase-carrier-2")
    execute("UPDATE devices SET group_id = ?, operator = CASE id "
            "WHEN ? THEN 'MegaCarrier One' ELSE 'MegaCarrier Two' END "
            "WHERE id IN (?, ?)", (группа, первый, первый, второй))
    demo.forget()

    try:
        client.cookies.set(demo.COOKIE, "1")
        page = client.get(f"/monitoring/report?hours=24&group_id={группа}").text
    finally:
        client.cookies.delete(demo.COOKIE)
    demo.forget()

    assert "MegaCarrier One" not in page
    assert "MegaCarrier Two" not in page
    assert "By carrier" in page


def test_operator_is_read_from_the_modem(client, router):
    """
    Оператор берётся у модема, и имя определяется по коду сети.

    Имя из прошивки писать нельзя: у одного и того же оператора там
    и «MTS RUS», и «MTS-RUS», и «250 01». Код `25001` это всегда МТС,
    поэтому имя берём по коду, а строку модема оставляем запасной.
    """
    from app import operator

    known_carrier = operator.name_by_code("25001")
    assert known_carrier
    assert operator.name_by_code("250 02")
    assert operator.name_by_code("25011") == "Yota"
    assert operator.name_by_code("not-an-operator") == ""

    found = operator.from_lte([{
        "status": "registered", "current-operator": "25001",
        "access-technology": "LTE", "rsrp": "-97dBm",
    }])
    assert found["name"] == known_carrier
    assert found["technology"] == "LTE"

    # Незарегистрированный модем оператора не называет
    assert operator.from_lte([{"status": "searching", "current-operator": "25001"}]) == {}

    # Неизвестный код не выдумываем, а честно оставляем пустым, если
    # модем не сообщил имя сам
    assert operator.from_lte([{"status": "registered", "current-operator": "99999"}]) == {}
    guess = operator.from_lte([{"status": "registered", "current-operator": "99999",
                                "current-operator-name": "Local GSM"}])
    assert guess["name"] == "Local GSM"


def test_operator_from_modem_lands_in_the_device_list(client, router):
    """Найденный оператор виден в списке устройств и ищется по нему."""
    from app import operator
    from app.database import query_one

    device_id = _add_device(client, router, "modem-site")
    router.lte_monitor = [{
        "status": "registered", "current-operator": "25002",
        "access-technology": "LTE-A", "rsrp": "-101dBm",
    }]

    with MikroTik(_device(router), "s3cret") as mt:
        name, _note = operator.collect(mt, {"id": device_id})
        assert name == operator.name_by_code("25002")

    row = query_one("SELECT operator, operator_source, operator_detail FROM devices"
                    " WHERE id = ?", (device_id,))
    assert row["operator"] == name
    assert row["operator_source"] == "lte"
    assert "LTE-A" in row["operator_detail"]

    page = client.get("/devices").text
    assert row["operator"] in page
    assert row["operator"] in client.get(f"/devices/{device_id}").text


def test_saving_the_card_does_not_freeze_a_detected_operator(client, router):
    """
    Сохранение карточки не превращает найденного оператора в ручного.

    Поле в форме заполняется найденным значением, чтобы его было видно.
    Пока «непустое поле» означало «вписано руками», любое сохранение
    карточки замораживало оператора: дальше опрос его не обновлял,
    и в списке навсегда оставалась строка с первой проверки.
    """
    from app import operator
    from app.database import query_one

    device_id = _add_device(client, router, "точка-с-провайдером")
    operator.save(device_id, "RU-DANCER", operator.WHOIS, "91.78.235.1")

    device = query_one("SELECT * FROM devices WHERE id = ?", (device_id,))
    # Сохраняем карточку как есть, вместе с подставленным оператором
    assert client.post(f"/api/devices/{device_id}/update", data={
        "name": device["name"], "host": device["host"],
        "username": device["username"], "operator": "RU-DANCER",
    }).status_code == 200

    row = query_one("SELECT operator_source FROM devices WHERE id = ?", (device_id,))
    assert row["operator_source"] == "whois", "найденное стало ручным само по себе"

    # И следующая проверка спокойно его обновляет
    operator.save(device_id, "RU-MTU-20060821", operator.WHOIS, "91.78.235.40")
    assert query_one("SELECT operator FROM devices WHERE id = ?",
                     (device_id,))["operator"] == "RU-MTU-20060821"

    # Стёртое поле возвращает точку к автоопределению
    assert client.post(f"/api/devices/{device_id}/update", data={
        "name": device["name"], "host": device["host"],
        "username": device["username"], "operator": "",
    }).status_code == 200
    cleared = query_one("SELECT operator, operator_source FROM devices WHERE id = ?",
                        (device_id,))
    assert cleared["operator"] == ""
    assert cleared["operator_source"] == ""


def test_manual_operator_is_not_overwritten(client, router):
    """
    Вписанное руками сильнее найденного.

    Человек, подписавший точку «Мегафон, договор 512», знает больше
    модема, и следующий опрос не должен стирать эту строку.
    """
    from app import operator
    from app.database import query_one

    device_id = _add_device(client, router, "точка-с-договором")
    device = query_one("SELECT * FROM devices WHERE id = ?", (device_id,))

    answer = client.post(f"/api/devices/{device_id}/update", data={
        "name": device["name"], "host": device["host"],
        "username": device["username"], "operator": "MegaCarrier, contract 512",
    })
    assert answer.status_code == 200, answer.text
    assert query_one("SELECT operator_source FROM devices WHERE id = ?",
                     (device_id,))["operator_source"] == "manual"

    operator.save(device_id, "Билайн", operator.LTE)
    row = query_one("SELECT operator FROM devices WHERE id = ?", (device_id,))
    assert row["operator"] == "MegaCarrier, contract 512", "ручную подпись затёрли"


def test_modem_that_stays_silent_is_not_called_missing(client, router):
    """
    Модем, который есть и молчит, не выдаётся за отсутствующий.

    На точке с живым модемом панель писала «нет модема»: команда
    возвращала отказ, а он глотался молча. Человек после такого ищет
    неисправность не там, где она есть.
    """
    from app import operator

    class Refuses:
        """Модем в списке есть, а опрос его отбивается."""

        def cmd(self, command, **kwargs):
            if command == "/interface/lte/print":
                return [{"name": "lte1"}]
            raise RuntimeError("no such command prefix")

    found, note = operator.from_modem(Refuses())
    assert found == {}
    assert "no such command prefix" in note, "ответ роутера потерян"

    class Searching:
        """Модем есть, но в сети ещё не зарегистрировался."""

        def cmd(self, command, **kwargs):
            if command == "/interface/lte/print":
                return [{"name": "lte1"}]
            return [{"status": "searching"}]

    found, note = operator.from_modem(Searching())
    assert found == {}
    assert "searching" in note

    # А когда модема нет вовсе, пояснения быть не должно: это не поломка
    class NoModem:
        def cmd(self, command, **kwargs):
            return []

    assert operator.from_modem(NoModem()) == ({}, "")


def test_missing_operator_explains_itself(client, router, monkeypatch):
    """
    Когда оператора узнать неоткуда, панель говорит почему.

    Пустая колонка без объяснения выглядит как сломанная возможность:
    именно так она и выглядела на парке, где модема нет ни на одной
    точке, а внешний адрес спрятан за NAT провайдера.
    """
    from app import operator
    from app.config import settings

    monkeypatch.setattr(settings, "operator_lookup", False)

    device_id = _add_device(client, router, "точка-без-модема")
    router.lte_monitor = None          # модема нет
    router.cloud = [{"ddns-enabled": "false"}]   # внешний адрес неизвестен

    with MikroTik(_device(router), "s3cret") as mt:
        name, note = operator.collect(mt, {"id": device_id})

    assert name == ""
    assert note

    operator.remember_miss(device_id, note)
    row = query_one("SELECT operator_source, operator_detail FROM devices WHERE id = ?",
                    (device_id,))
    assert row["operator_source"] == "none"
    assert row["operator_detail"] == note

    # А если внешний адрес известен, причина другая и полезнее
    router.cloud = [{"ddns-enabled": "true", "public-address": "46.39.2.66"}]
    with MikroTik(_device(router), "s3cret") as mt:
        _name, note = operator.collect(mt, {"id": device_id})
    assert "46.39.2.66" in note
    assert "OPERATOR_LOOKUP" in note, "не сказано, что поиск выключен"


def test_registry_answer_is_cached_per_network(monkeypatch):
    """
    Реестр спрашивается один раз на сеть, а не на точку.

    Полсотни точек одного оператора сидят в соседних адресах. Спрашивать
    про каждую отдельно значит молотить чужой сервис полусотней запросов
    ради одного и того же ответа.
    """
    from app import operator

    operator.forget_cache()
    calls = []

    def fake_open(request, timeout=0):
        calls.append(request.full_url)

        class Answer:
            def read(self):
                return b'{"name": "MTS-NET"}'

            def __enter__(self):
                return self

            def __exit__(self, *_exc):
                return False

        return Answer()

    monkeypatch.setattr(operator.urllib.request, "urlopen", fake_open)

    assert operator.lookup_ip("91.79.217.182") == "MTS-NET"
    assert operator.lookup_ip("91.79.217.9") == "MTS-NET", "сосед по сети спрошен заново"
    assert len(calls) == 1, calls

    # Другая сеть спрашивается отдельно
    assert operator.lookup_ip("46.39.7.92") == "MTS-NET"
    assert len(calls) == 2
    operator.forget_cache()


def test_operator_reason_tells_what_to_switch_on(client, router):
    """
    Когда адрес известен, а поиск выключен, причина говорит что делать.

    Формулировка «поиск в реестре выключен (OPERATOR_LOOKUP)» отвечала
    на вопрос «почему», но не на вопрос «и что теперь».
    """
    from app import operator
    from app.config import settings

    device_id = _add_device(client, router, "точка-с-белым-адресом")
    router.lte_monitor = None
    router.cloud = [{"ddns-enabled": "true", "public-address": "91.79.217.182"}]
    monkey = settings.operator_lookup
    settings.operator_lookup = False
    try:
        with MikroTik(_device(router), "s3cret") as mt:
            name, note = operator.collect(mt, {"id": device_id})
    finally:
        settings.operator_lookup = monkey

    assert name == ""
    assert "91.79.217.182" in note
    assert "OPERATOR_LOOKUP=1" in note


def test_panel_settings_are_editable_and_apply_at_once(client, router):
    """
    Ходовые настройки правятся в панели и действуют сразу.

    Раньше ради интервала опроса приходилось идти на сервер, править
    `.env` и перезапускать службу. Проверяем весь путь: форма, значение
    в объекте настроек, запись в базе и след в журнале действий.
    """
    from app import prefs
    from app.config import settings
    from app.database import query_one

    was = settings.monitor_interval
    try:
        page = client.post("/settings/prefs", data={
            "MONITOR_INTERVAL": "45",
            "SYSLOG_RETENTION_DAYS": "7",
            "LATENCY_ENABLED": "",          # снятая галочка
            "LATENCY_TARGETS": "8.8.8.8, 1.1.1.1",
        })
        assert page.status_code == 200

        assert settings.monitor_interval == 45, "значение не применилось на ходу"
        assert settings.syslog_retention_days == 7
        assert settings.latency_enabled is False
        assert settings.latency_targets == ["8.8.8.8", "1.1.1.1"]

        row = query_one("SELECT value FROM panel_settings WHERE key = 'MONITOR_INTERVAL'")
        assert row and row["value"] == "45"
        assert query_one("SELECT id FROM audit_log WHERE action = 'Setting changed'")

        # Монитор показывает в настройках те интервалы, по которым работает
        from app import monitor
        assert monitor.state["interval"] == 45

        # Негодное значение не роняет панель и не портит настройку
        client.post("/settings/prefs", data={"MONITOR_INTERVAL": "nonsense"})
        assert settings.monitor_interval == was

        # За границы диапазона не пускаем: секундный опрос парка это
        # не настройка, а способ его положить
        client.post("/settings/prefs", data={"MONITOR_INTERVAL": "1"})
        assert settings.monitor_interval == 10
    finally:
        client.post("/settings/prefs/reset")
        prefs.apply()

    assert settings.monitor_interval == was, "сброс не вернул значение из .env"
    assert query_one("SELECT key FROM panel_settings") is None


def test_backup_retention_is_configured_per_recurring_rule(client, router):
    """There is no global backup retention preference in the panel."""
    from app.config import settings
    from app.database import query_one

    assert not hasattr(settings, "backup_keep")
    assert "BACKUP_KEEP" not in client.get("/settings/collect").text
    assert query_one(
        "SELECT key FROM panel_settings WHERE key = 'BACKUP_KEEP'"
    ) is None


def test_panel_settings_do_not_shadow_the_env_file(client, router):
    """
    Значение, совпавшее с файлом, в панели не хранится.

    Иначе однажды человек поправит `.env`, перезапустит панель и не поймёт,
    почему ничего не изменилось: сверху молча ляжет забытая запись из базы.
    """
    from app import prefs
    from app.config import settings
    from app.database import query_one

    prefs.save({"SYSLOG_RETENTION_DAYS": str(settings.syslog_retention_days)},
               "проверяющий")
    assert query_one("SELECT key FROM panel_settings"
                     " WHERE key = 'SYSLOG_RETENTION_DAYS'") is None

    # А отличающееся хранится и переживает перезапуск: apply() читает базу
    prefs.save({"SYSLOG_RETENTION_DAYS": "7"}, "проверяющий")
    settings.syslog_retention_days = 999
    prefs.apply()
    assert settings.syslog_retention_days == 7
    prefs.reset("проверяющий")


def test_panel_settings_need_the_right(client, router):
    """Параметры работы меняет тот, кто управляет панелью."""
    _make_user(client, "любопытный", ["devices.view", "settings.view"])
    with _as("любопытный") as guest:
        assert guest.post("/settings/prefs", data={"MONITOR_INTERVAL": "45"},
                          follow_redirects=False).status_code == 403
        assert guest.post("/settings/prefs/reset",
                          follow_redirects=False).status_code == 403


def test_screenshot_mode_hides_the_real_fleet(client, router):
    """
    Режим витрины убирает со страниц всё, что показывает настоящий парк.

    Проверяем ровно то, ради чего он сделан: после включения на странице
    не остаётся ни имени точки, ни её адреса. Скриншот такой страницы
    можно класть куда угодно.
    """
    from app import demo

    demo.forget()
    _add_device(client, router, "NV Bufet 730")

    honest = client.get("/devices?status=").text
    assert "NV Bufet 730" in honest and router.host in honest

    client.post("/demo/on", data={"next": "/settings"}, follow_redirects=False)
    try:
        page = client.get("/devices?status=").text
        assert "NV Bufet 730" not in page, "имя точки видно на скриншоте"
        assert router.host not in page, "адрес точки виден на скриншоте"
        assert "Cafe Daisy" in page
        assert "192.0.2." in page or "198.51.100." in page or "203.0.113." in page

        # Карточка точки тоже подменена, а не только список
        card = client.get("/devices?status=").text
        assert "NV Bufet 730" not in card
    finally:
        client.post("/demo/off", data={"next": "/settings"}, follow_redirects=False)
        demo.forget()

    assert "NV Bufet 730" in client.get("/devices?status=").text, "данные не вернулись"


def test_screenshot_mode_covers_names_the_panel_did_not_type(client, router):
    """
    Имя точки попадает на экран не только колонкой с именем.

    Оно вшито в имена файлов бэкапов и остаётся в журнале действий даже
    после удаления точки. Проверка ровно на это: обе страницы после
    включения режима не показывают настоящих имён.
    """
    from app import demo
    from app.database import execute, log_audit, utcnow

    demo.forget()
    device_id = _add_device(client, router, "VAH Bufet obshch14")
    execute(
        "INSERT INTO backups (device_id, device_name, job_id, kind, filename,"
        " size, created_at) VALUES (?, ?, 0, 'export', ?, 2048, ?)",
        (device_id, "VAH Bufet obshch14",
         "VAH_Bufet_obshch14_20260812-094151.rsc", utcnow()),
    )
    # Удалённая точка: в парке её уже нет, а в журнале осталась
    log_audit("maximdr", "Устройство удалено", "Uchebnyj centr", "", ip="10.225.15.9")

    client.post("/demo/on", data={"next": "/settings"}, follow_redirects=False)
    try:
        backups = client.get("/backups").text
        assert "VAH_Bufet_obshch14" not in backups, "имя точки видно в имени файла"
        assert "VAH Bufet obshch14" not in backups

        history = client.get("/history").text
        assert "Uchebnyj centr" not in history, "удалённая точка осталась в журнале"
        assert "maximdr" not in history, "имя администратора видно в журнале"
    finally:
        client.post("/demo/off", data={"next": "/settings"}, follow_redirects=False)
        demo.forget()


def test_screenshot_mode_leaves_the_panel_its_own_name(client, router):
    """
    Сама панель в витрине не переименовывается.

    Сервер панели стоит в сети обычным клиентом с именем `tikpilot`.
    Попав в словарь подмен клиентом, это имя переименовало панель в меню
    и в подвале: вместо «Tikpilot 1.57.0» там оказалась касса. Названия
    программ ничего не выдают и должны оставаться собой.
    """
    from app import demo
    from app.database import execute, utcnow

    demo.forget()
    device_id = _add_device(client, router, "точка-с-панелью")
    now = utcnow()
    execute(
        "INSERT INTO clients (device_id, mac, hostname, ip, first_seen, last_seen)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (device_id, "64:D1:54:00:00:01", "Tikpilot", "10.225.15.9", now, now),
    )

    client.post("/demo/on", data={"next": "/settings"}, follow_redirects=False)
    try:
        page = client.get("/").text
        assert '<span class="label">Tikpilot² ' in page, "panel branding was rewritten"
    finally:
        client.post("/demo/off", data={"next": "/settings"}, follow_redirects=False)
        demo.forget()


def test_screenshot_mode_does_not_rewrite_the_interface(client, router):
    """
    Подмена работает по данным и не лезет внутрь слов интерфейса.

    На живом парке нашлась точка, чьё имя оказалось куском обычного
    слова, и подпись «supported by both sides» превратилась в
    «scamera-door 34orted by both sides». Правила теперь два: строка
    ищется как отдельное слово, а отдельное слово, которое и так есть
    в интерфейсе, в словарь подмен не попадает вовсе.
    """
    from app import demo

    demo.forget()
    _add_device(client, router, "supp")

    # Имя точки в словаре есть, но внутри чужого слова не срабатывает
    assert "supp" in demo.build()
    line = "A second layer of encryption, supported by both sides."
    assert demo.mask(line) == line
    assert demo.mask("site supp is down") != "site supp is down"

    demo.forget()


def test_alias_is_stable_for_names_outside_the_panel():
    """
    Связям WireGuard имя даётся по самой строке, и оно не пляшет.

    Имена связей живут на роутере, панель их не хранит и в словарь
    подмен взять не может. Зато одна и та же строка всегда получает
    одно и то же вымышленное имя, и снимки разных разделов сходятся.
    """
    from app import demo

    first = demo.alias("Учебный центр")
    assert first and first != "Учебный центр"
    assert demo.alias("Учебный центр") == first
    assert demo.alias("Ноутбук - HP") != first
    assert demo.alias("Учебный центр", "en") in demo.SITES_EN or \
        any(demo.alias("Учебный центр", "en").startswith(name) for name in demo.SITES_EN)

    # Слишком короткое трогать нечего: имени в двух буквах нет
    assert demo.alias("wg") == "wg"


def test_screenshot_names_follow_the_language(client, router):
    """
    Вымышленные имена в режиме витрины совпадают с выбранным языком.

    Скриншоты для README снимаются на английском интерфейсе, и русское
    «Кафе Ромашка» посреди английской таблицы выглядит недоделкой.
    """
    from app import demo

    demo.forget()
    _add_device(client, router, "NV Bufet 730")
    client.post("/demo/on", data={"next": "/settings"}, follow_redirects=False)
    try:
        client.get("/lang/en", follow_redirects=False)
        # New test devices start with unknown status; clear the default
        # online filter so the row is present in the screenshot.
        page = client.get("/devices?status=").text
        assert "Cafe Daisy" in page

        client.get("/lang/it", follow_redirects=False)
        page = client.get("/devices?status=").text
        assert "Caffè Girasole" in page
        assert "Cafe Daisy" not in page
    finally:
        client.get("/lang/ru", follow_redirects=False)
        client.post("/demo/off", data={"next": "/settings"}, follow_redirects=False)
        demo.forget()


def test_screenshot_mode_is_personal(client, router):
    """
    Режим включается для одного браузера, остальные видят настоящее.

    Панелью пользуются вдвоём, и человек, снимающий скриншот, не должен
    подсовывать напарнику вымышленные имена посреди рабочего дня.
    """
    from app import demo

    demo.forget()
    _add_device(client, router, "Магазин Пекарня")
    _make_user(client, "напарник", ["devices.view", "settings.view"])

    client.post("/demo/on", data={"next": "/settings"}, follow_redirects=False)
    try:
        assert "Магазин Пекарня" not in client.get("/devices?status=").text
        with _as("напарник") as mate:
            assert "Магазин Пекарня" in mate.get("/devices?status=").text
    finally:
        client.post("/demo/off", data={"next": "/settings"}, follow_redirects=False)
        demo.forget()


def test_screenshot_mode_needs_the_right(client, router):
    """
    Включает режим тот, кто управляет панелью, выключает кто угодно.

    Выключение возвращает настоящие данные тому, кто их и так видит,
    поэтому запирать человека в витрине незачем.
    """
    _make_user(client, "рядовой", ["devices.view", "settings.view"])
    with _as("рядовой") as plain:
        assert plain.post("/demo/on", data={"next": "/"},
                          follow_redirects=False).status_code == 403
        assert plain.post("/demo/off", data={"next": "/"},
                          follow_redirects=False).status_code == 303


def test_screenshot_names_are_stable_and_plausible():
    """
    Подмены устойчивые: одна точка называется одинаково на всех страницах.

    Скриншоты снимаются по одному, а смотрят их подряд. Если на списке
    точка «Кафе Ромашка», а на карточке «Склад Северный», получится
    не витрина, а путаница.
    """
    from app import demo

    first = demo.mask("точка 10.225.15.9 и она же 10.225.15.9")
    assert first.count(first.split()[1]) == 2, first
    assert demo.mask("10.225.15.9") == demo.mask("10.225.15.9")

    # Адреса уходят в диапазоны для документации, версии не трогаются
    assert demo.mask("RouterOS 7.21.5 (long-term)") == "RouterOS 7.21.5 (long-term)"
    assert demo.mask("маска 255.255.255.0") == "маска 255.255.255.0", \
        "служебный адрес подменять незачем"

    # MAC подменяется на локально управляемый: производителя по нему
    # не найти даже случайно
    masked = demo.mask("64:D1:54:AA:BB:CC")
    assert masked != "64:D1:54:AA:BB:CC"
    assert masked.startswith("02:")

    # Ключ WireGuard остаётся похожим на ключ, но чужой
    key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="  # 44 символа, как настоящий ключ WireGuard
    assert demo.mask(key) not in (key, "")




def test_known_operators_are_renamed_at_start(client, router):
    """
    Список соответствий пополняется, а в базе лежат старые строки.

    Опрос оператора идёт раз в сутки, и без прохода при старте новое
    имя ждало бы следующей проверки. Вписанное руками не трогаем.
    """
    from app import operator
    from app.database import execute_changes, query_one

    auto = _add_device(client, router, "точка-с-реестром")
    manual = _add_device(client, router, "точка-с-ручным-оператором")
    execute_changes("UPDATE devices SET operator = ?, operator_source = 'whois'"
                    " WHERE id = ?", ("RU-MTU-20060821", auto))
    execute_changes("UPDATE devices SET operator = ?, operator_source = 'manual'"
                    " WHERE id = ?", ("RU-MTU-20060821", manual))

    assert operator.rename_known() == 1
    known_name = operator.registry_name("RU-MTU-20060821")
    assert query_one("SELECT operator FROM devices WHERE id = ?", (auto,))["operator"] == known_name
    assert query_one("SELECT operator FROM devices WHERE id = ?",
                     (manual,))["operator"] == "RU-MTU-20060821"

    # Повторный проход менять уже нечему
    assert operator.rename_known() == 0

    # Имя уточнили: строка реестра сохранена рядом, поэтому исправление
    # доходит до точек. Без неё «Дансер» так и остался бы «Дансером»
    execute_changes("UPDATE devices SET operator_raw = ? WHERE id = ?",
                    ("RU-MTU-20060821", auto))
    operator.save_local("RU-MTU", "MTS Russia", "red")
    try:
        assert operator.rename_known() == 1
        assert query_one("SELECT operator FROM devices WHERE id = ?",
                         (auto,))["operator"] == "MTS Russia"
    finally:
        operator.save_local("RU-MTU", "")
    operator.rename_known()

    # И в списке устройств имя стоит цветной меткой
    page = client.get("/devices?status=").text
    assert "tag-red" in page and known_name in page


def test_foreign_registry_answers_give_the_company_name():
    """
    За границей имя владельца берётся из реестра, а не из таблицы.

    Таблица соответствий русская, и `DTAG-DIAL18` в ней не найдётся.
    Зато в том же ответе RDAP есть «Deutsche Telekom AG», и это ровно
    то, что нужно показать. Знакомое имя при этом сильнее: `RU-MTU`
    должен остаться МТС, а не «MTU-INTEL LLC».
    """
    from app import operator

    operator.forget_registry()
    german = {
        "name": "DTAG-DIAL18",
        "entities": [{"vcardArray": ["vcard", [
            ["version", {}, "text", "4.0"],
            ["fn", {}, "text", "Deutsche Telekom AG"],
        ]]}],
    }
    assert operator._from_rdap(german) == "Deutsche Telekom AG"
    assert operator.registry_name("Deutsche Telekom AG") == "Deutsche Telekom AG"

    # Знакомый netname сильнее юридического имени: «МТС» понятнее,
    # чем «MTU-INTEL LLC»
    russian = dict(german, name="RU-MTU-20060821")
    assert operator.registry_name(operator._from_rdap(russian)) == \
        operator.registry_name("RU-MTU-20060821")

    # Заглушку вместо имени не показываем: netname полезнее
    hidden = dict(german, entities=[{"vcardArray": ["vcard", [
        ["fn", {}, "text", "Private Person"],
    ]]}])
    assert operator._from_rdap(hidden) == "DTAG-DIAL18"

    # Нет ни имени сети, ни организации - остаётся идентификатор записи
    assert operator._from_rdap({"handle": "185.165.200.0 - 185.165.200.255"}) \
        == "185.165.200.0 - 185.165.200.255"


def test_unknown_operator_can_be_named_from_settings(client, router):
    """
    Незнакомую строку реестра можно назвать прямо в настройках.

    Список соответствий в репозитории всех региональных провайдеров
    не покроет, а править его руками бессмысленно: обновление панели
    файл перепишет. Имя, заданное на месте, лежит в данных и переживает
    обновление, а применяется сразу ко всем точкам провайдера.
    """
    from app import operator
    from app.database import execute_changes, query_one

    first = _add_device(client, router, "точка-у-местного-провайдера")
    second = _add_device(client, router, "вторая-точка-там-же")
    for device_id in (first, second):
        execute_changes("UPDATE devices SET operator = ?, operator_source = 'whois'"
                        " WHERE id = ?", ("RU-XYZ-20120101", device_id))
    operator.forget_registry()

    # Панель сама показывает такую строку в списке работы
    assert any(row["name"] == "RU-XYZ-20120101" and row["devices"] == 2
               for row in operator.unknown_names())
    assert "RU-XYZ-20120101" in client.get("/settings/reference").text

    page = client.post("/settings/operators", data={
        "needle": "RU-XYZ", "name": "Local Carrier", "color": "cyan"})
    assert page.status_code == 200

    assert query_one("SELECT operator FROM devices WHERE id = ?",
                     (first,))["operator"] == "Local Carrier"
    assert query_one("SELECT operator FROM devices WHERE id = ?",
                     (second,))["operator"] == "Local Carrier"
    assert operator.color_of("Local Carrier") == "cyan"
    assert operator.unknown_names() == []

    # Правило пережило перезапуск: оно в файле, а не в памяти
    operator.forget_registry()
    assert operator.registry_name("RU-XYZ-20991231") == "Local Carrier"

    # Пустое имя убирает правило, а выдуманный цвет не проходит
    operator.save_local("RU-XYZ", "")
    assert operator.registry_name("RU-XYZ-20120101") == "RU-XYZ-20120101"
    operator.save_local("RU-XYZ", "Local Carrier", "bright-green")
    assert operator.color_of("Local Carrier") == "slate"
    operator.save_local("RU-XYZ", "")


def test_local_operator_mapping_can_be_edited_from_settings(client, router):
    """Уже заданные локальные имя и цвет доступны для изменения в справочниках."""
    from app import operator

    operator.save_local("RU-LOCAL", "Old Name", "blue")
    try:
        client.get("/lang/en", follow_redirects=False)
        page = client.get("/settings/reference").text
        assert "RU-LOCAL" in page
        assert 'value="Old Name"' in page

        response = client.post("/settings/operators", data={
            "needle": "RU-LOCAL", "name": "New Name", "color": "pink"})

        assert response.status_code == 200
        operator.forget_registry()
        assert operator.registry_name("RU-LOCAL-NET") == "New Name"
        assert operator.color_of("New Name") == "pink"
        assert 'value="New Name"' in response.text

        client.get("/lang/en", follow_redirects=False)
        english_page = client.get("/settings/reference").text
        assert "New Name" in english_page
        assert "RU-LOCAL" in english_page

        client.get("/lang/it", follow_redirects=False)
        italian_page = client.get("/settings/reference").text
        assert "New Name" in italian_page
        assert "RU-LOCAL" in italian_page
    finally:
        client.get("/lang/ru", follow_redirects=False)
        operator.save_local("RU-LOCAL", "")


def test_naming_an_operator_needs_the_right(client, router):
    """Назвать оператора может тот, кому доверены устройства."""
    _add_device(client, router, "точка")
    _make_user(client, "смотритель-операторов", ["devices.view", "settings.view"])
    with _as("смотритель-операторов") as watcher:
        page = watcher.post("/settings/operators", data={
            "needle": "RU-XYZ", "name": "Местный", "color": "cyan"})
    assert page.status_code == 403


def test_model_aliases_are_managed_from_reference_settings(client, router):
    """Модель отображается под псевдонимом, но в базе сохраняется board-name."""
    from app import model_aliases
    from app.database import execute, query_one

    assert model_aliases.display_name("S53UG+5HaxD2HaxD&EG18-EA") == "Chateau LTE18 ax"
    assert model_aliases.display_name("RBD53GR-5HacD2HnD") == "hAP ac³ LTE6 kit"
    assert model_aliases.display_name(
        "CHR QEMU Standard PC (Q35 + ICH9, 2009)") == "CHR"

    raw_model = "RB-local-alias-test"
    raw_model_sort = "RB-local-sort-test"
    first = _add_device(client, router, "устройство-с-алиасом")
    second = _add_device(client, router, "второе-устройство-с-алиасом")
    third = _add_device(client, router, "устройство-с-сортировкой-алиасов")
    execute("UPDATE devices SET board_name = ? WHERE id IN (?, ?)",
            (raw_model, first, second))
    execute("UPDATE devices SET board_name = ? WHERE id = ?",
            (raw_model_sort, third))

    try:
        model_aliases.save_local(raw_model_sort, "ААА тестовая модель")
        assert raw_model in client.get("/settings/reference").text
        response = client.post("/settings/models", data={
            "model": raw_model, "alias": "Моя модель"})
        assert response.status_code == 200
        assert model_aliases.display_name(raw_model) == "Моя модель"

        # Имя видно в карточках и поиске, а селектор использует исходный ключ.
        rows = client.get("/devices/rows", params={"q": "Моя модель", "status": ""}).text
        assert "устройство-с-алиасом" in rows
        assert "второе-устройство-с-алиасом" in rows
        assert "Моя модель" in rows
        assert "Моя модель" in client.get(f"/devices/{first}").text
        assert "Моя модель" in client.get(
            f"/devices/{first}/report?hours=24").text

        page = client.get("/devices", params={"model": raw_model}).text
        assert f'value="{raw_model}" selected' in page
        assert "Моя модель" in page
        sorted_filter = client.get("/devices").text
        assert sorted_filter.index("ААА тестовая модель") < sorted_filter.index("Моя модель")
        assert query_one("SELECT board_name FROM devices WHERE id = ?", (first,))[
            "board_name"] == raw_model

        client.get("/lang/en", follow_redirects=False)
        english_page = client.get("/settings/reference").text
        assert "Model aliases" in english_page
        assert "RouterOS name" in english_page
        assert "Delete" in english_page
        client.get("/lang/it", follow_redirects=False)
        italian_page = client.get("/settings/reference").text
        assert "Alias dei modelli" in italian_page
        assert "Nome RouterOS" in italian_page
        assert "Elimina" in italian_page

        # Локальный алиас читается заново из файла, а не только из кэша.
        model_aliases.forget_cache()
        assert model_aliases.display_name(raw_model) == "Моя модель"

        client.get("/lang/ru", follow_redirects=False)
        edited = client.post("/settings/models", data={
            "model": raw_model, "alias": "Переименованная модель"})
        assert edited.status_code == 200
        assert model_aliases.display_name(raw_model) == "Переименованная модель"

        deleted = client.post("/settings/models", data={
            "model": raw_model, "alias": "Переименованная модель", "remove": "1"})
        assert deleted.status_code == 200
        assert model_aliases.display_name(raw_model) == raw_model
    finally:
        client.get("/lang/ru", follow_redirects=False)
        model_aliases.save_local(raw_model, "")
        model_aliases.save_local(raw_model_sort, "")
        model_aliases.forget_cache()


def test_naming_a_model_needs_device_edit_permission(client, router):
    """Создавать псевдонимы может только пользователь с правом редактировать устройства."""
    _make_user(client, "смотритель-моделей", ["devices.view", "settings.view"])
    with _as("смотритель-моделей") as watcher:
        response = watcher.post("/settings/models", data={
            "model": "permission-check-model", "alias": "Не должно сохраниться"})
    assert response.status_code == 403


def test_grey_addresses_are_not_sent_to_the_registry():
    """
    В реестр уходят только публичные адреса.

    Спрашивать про серый адрес бессмысленно и вредно: ответом будет
    владелец чужого NAT, а сам запрос это поход в интернет.
    """
    from app import operator

    assert operator.is_public("46.39.2.66")
    assert not operator.is_public("192.168.101.1")
    assert not operator.is_public("10.225.15.9/24")
    assert not operator.is_public("100.71.4.8"), "адрес CGNAT принят за публичный"
    assert not operator.is_public("не адрес")

    # Без публичного адреса запрос не уходит вовсе
    assert operator.lookup_ip("192.168.1.1") == ""


def test_device_card_shows_who_is_behind_the_site(client, router):
    """
    В карточке точки видно, кто за ней стоит.

    Вопрос «что там на объекте» задают чаще, чем открывают раздел
    «Клиенты» и фильтруют его по точке. Право при этом то же самое:
    список за точкой это те же данные.
    """
    from app.database import execute, utcnow

    device_id = _add_device(client, router, "точка-с-клиентами")
    now = utcnow()
    execute(
        "INSERT INTO clients (device_id, mac, hostname, ip, port, link, vendor,"
        " dynamic, source, first_seen, last_seen)"
        " VALUES (?,?,?,?,?,'wired',?,1,'dhcp',?,?)",
        (device_id, "10:60:4b:8d:d9:92", "URSUS10-PC", "192.168.101.252",
         "ether2", "Hewlett Packard", now, now))

    # Много клиентов: список не обрезается, а прокручивается
    for index in range(30):
        execute(
            "INSERT INTO clients (device_id, mac, hostname, ip, port, link,"
            " vendor, dynamic, source, first_seen, last_seen)"
            " VALUES (?,?,?,'','','wired','',1,'arp',?,?)",
            (device_id, "aa:bb:cc:00:00:%02x" % index, "клиент-%d" % index, now, now))

    page = client.get(f"/devices/{device_id}").text
    assert "URSUS10-PC" in page
    assert "192.168.101.252" in page
    assert "ether2" in page
    assert "/clients?device_id=%d" % device_id in page, "нет ссылки на полный список"
    assert "scroll-list" in page, "список не прокручивается"
    assert "клиент-29" in page, "список обрезан вместо прокрутки"

    # Без права на раздел «Клиенты» списка нет
    _make_user(client, "без-клиентов", ["devices.view"], scope_all=True)
    with _as("без-клиентов") as limited:
        card = limited.get(f"/devices/{device_id}")
        assert card.status_code == 200
        assert "URSUS10-PC" not in card.text, "клиенты показаны без права на раздел"


def test_report_shows_average_downtime_per_site(client, router):
    """
    В сводке средний простой на точку, а не сумма по парку.

    Сумма растёт вместе с числом точек, и сравнить по ней два отчёта
    нельзя: пятьдесят часов на десяти точках и на пятидесяти это разные
    вещи. Среднее сравнимо и с прошлым месяцем, и с соседней группой.
    """
    from datetime import datetime, timedelta, timezone

    from app.database import execute

    # Своя группа: база в тестах общая, и в отчёт по всему парку приедут
    # точки соседних проверок, с которыми среднее не сойдётся
    группа = client.post("/api/groups", data={"name": "Простойная"}).json()["id"]
    first = _add_device(client, router, "простой-1")
    second = _add_device(client, router, "простой-2")
    execute("UPDATE devices SET group_id = ? WHERE id IN (?, ?)",
            (группа, first, second))

    moment = datetime.now(timezone.utc) - timedelta(hours=2)
    execute(
        "INSERT INTO status_events (device_id, device_name, device_host, status,"
        " reason, downtime, short, ts) VALUES (?,?,?,'online','',?,0,?)",
        (first, "простой-1", "127.0.0.1", 7200,
         moment.strftime("%Y-%m-%d %H:%M:%S")))

    page = client.get(f"/monitoring/report?hours=24&group_id={группа}").text
    assert "Average downtime" in page
    # Проверяется цифра, а не подпись под ней: два часа простоя на одной
    # точке из двух это час в среднем. Раньше тест держался за пояснение
    # «на одну точку за период», и убрать лишний текст из отчёта было
    # нельзя, не сломав проверку смысла, к которому текст отношения не имел
    плитка = page.split("Average downtime", 1)[1].split("</div>", 2)[1]
    assert "1 h" in плитка, плитка


def test_report_takes_a_date_range_and_ignores_what_happened_after(client, router):
    """
    Отчёт за интервал дат считает только то, что попало в интервал.

    Ради этого всё и делалось: «за месяц» с плавающей правой границей
    не годится, когда нужен отчёт за прошлый период. Падение, случившееся
    после конца интервала, в него попадать не должно.
    """
    from datetime import datetime, timedelta, timezone

    from app.database import execute, utcnow

    client.get("/lang/en", follow_redirects=False)
    device_id = _add_device(client, router, "точка-с-историей")

    def event(days_ago: float, status: str, downtime: int = 0) -> None:
        moment = datetime.now(timezone.utc) - timedelta(days=days_ago)
        execute(
            "INSERT INTO status_events (device_id, device_name, device_host, status,"
            " reason, downtime, short, ts) VALUES (?,?,?,?,?,?,0,?)",
            (device_id, "точка-с-историей", "127.0.0.1", status, "",
             downtime, moment.strftime("%Y-%m-%d %H:%M:%S")))

    # Час простоя пять дней назад и два часа простоя вчера.
    # Каждое падение это пара событий: ушло и вернулось
    event(5 + 1 / 24, "offline")
    event(5, "online", 3600)
    event(1 + 2 / 24, "offline")
    event(1, "online", 7200)

    today = datetime.now().astimezone()
    since = (today - timedelta(days=6)).strftime("%Y-%m-%d")
    until = (today - timedelta(days=3)).strftime("%Y-%m-%d")

    page = client.get(f"/monitoring/report?since={since}&until={until}").text
    assert "the selected date range" in page

    # В интервал попал только первый простой, значит час, а не три
    from app.routes.pages import _report_window
    from app import monitor

    hours, edge, _note = _report_window(720, since, until)
    rows = {r["name"]: r for r in monitor.availability(hours, ("", []), edge)}
    row = rows["точка-с-историей"]
    assert 3000 < row["down_seconds"] < 4200, row["down_seconds"]
    assert row["outages"] == 1

    # А за весь месяц видны оба
    everything = {r["name"]: r for r in monitor.availability(720, ("", []))}
    assert everything["точка-с-историей"]["down_seconds"] > 10000


def test_report_date_range_survives_human_input(client, router):
    """
    Даты задом наперёд и мусор в полях не ломают отчёт.

    Поля видит человек, а человек напишет что угодно, включая пустую
    строку, дату из будущего и «с 7 по 1».
    """
    from app.routes.pages import _report_window

    # Перевёрнутый интервал разворачивается, а не даёт отрицательное окно
    straight = _report_window(720, "2026-08-01", "2026-08-07")
    reversed_ = _report_window(720, "2026-08-07", "2026-08-01")
    assert straight[0] == reversed_[0] > 0

    # Мусор и половина интервала откатываются к обычному периоду
    assert _report_window(24, "nonsense", "2026-08-07")[1] is None
    assert _report_window(24, "2026-08-07", "")[1] is None
    assert _report_window(999, "", "")[0] == 720

    # Страница при этом открывается, а не падает
    assert client.get("/monitoring/report?since=tomorrow&until=never").status_code == 200
    assert client.get("/monitoring/report?since=2026-08-01").status_code == 200


def test_report_selection_cannot_widen_the_visible_fleet(client, router):
    """
    Выбор в отчёте сужает область видимости, но не расширяет.

    Иначе достаточно было бы подставить чужой номер группы в адрес,
    чтобы получить отчёт по точкам, которых человеку видеть не положено.
    """
    from app.database import execute

    hidden = _add_device(client, router, "чужая-точка")
    mine = _add_device(client, router, "своя-точка")
    other_group = client.post("/api/groups", data={"name": "Чужая"}).json()["id"]
    execute("UPDATE devices SET group_id = ? WHERE id = ?", (other_group, hidden))

    _make_user(client, "узкий", ["monitoring.view"], scope_all=False, devices=[mine])

    with _as("узкий") as limited:
        page = limited.get(f"/monitoring/report?hours=24&group_id={other_group}").text
        assert "чужая-точка" not in page, "область видимости обошли через адрес"

        by_id = limited.get(f"/monitoring/report?hours=24&devices={hidden}").text
        assert "чужая-точка" not in by_id, "область видимости обошли через список точек"


def test_two_traps_in_one_answer_do_not_kill_the_session(router):
    """
    Отказ роутера остаётся отказом, даже если ловушек в ответе две.

    `/system/health/print` на коробке без датчиков отвечает парой ловушек:
    «no such command or directory (health)» и «no such command prefix».
    librouteros заворачивает такую пару в MultiTrapError, а он наследуется
    не от TrapError, а от ProtocolError. Пока его не ловили отдельно,
    обычный отказ считался сетевым сбоем: сессия объявлялась мёртвой
    и переоткрывалась на каждом опросе, а с версии 1.49 ещё и обрывала
    сбор паспорта целиком.
    """
    from librouteros.exceptions import MultiTrapError, TrapError

    from app.mikrotik import DeviceError, MikroTik

    with MikroTik(_device(router), "s3cret") as mt:
        real = mt.api

        def refuse(command, **kwargs):
            if command == "/system/health/print":
                raise MultiTrapError(
                    TrapError("no such command or directory (health)"),
                    TrapError("no such command prefix"))
            return real(command, **kwargs)

        mt.api = refuse

        with pytest.raises(DeviceError) as exc:
            mt.cmd("/system/health/print")
        assert "RouterOS rejected the command" in str(exc.value)
        assert mt.alive, "живую сессию выбросили из-за отказа в одной команде"

        # И паспорт после такого отказа собирается целиком
        from app import inventory
        data = inventory.collect(mt)
        assert data["ports"], "обход прекратился из-за отсутствия датчиков"


def test_invite_link_uses_the_panel_address_not_the_public_one(client, router, monkeypatch):
    """
    Приглашение ведёт на адрес панели, а не на публичный.

    `PUBLIC_BASE_URL` выставлен наружу ради листа состояния, а страница
    регистрации открывается только из доверенной сети. Внешний адрес
    в такой ссылке ведёт человека туда, где его не пустят.
    """
    from app.config import settings

    monkeypatch.setattr(settings, "public_base_url", "http://panel.example.com:6060")
    monkeypatch.setattr(settings, "panel_base_url", "")

    page = client.get("/settings").text
    assert "panel.example.com" not in page, "в приглашении публичный адрес"
    assert "http://testserver/invite/" in page or "testserver" in page

    # Явная настройка перебивает адрес запроса
    monkeypatch.setattr(settings, "panel_base_url", "http://10.0.0.5:6060")
    assert "http://10.0.0.5:6060" in client.get("/settings").text


def test_library_editing_needs_the_right_to_run_commands(client, router):
    """
    Библиотеку правит тот, кому и так можно выполнять команды.

    Отдельного права нет намеренно: заготовка команды опаснее не сама
    по себе, а тем, что её запустят. Лишний ключ в списке прав только
    запутал бы.
    """
    _make_user(client, "librarian", ["settings.view"])

    with _as("librarian") as guest:
        answer = guest.post("/api/snippets", json={"name": "нельзя", "body": "/ping 1.1.1.1"})
        assert answer.status_code == 403
        # Смотреть библиотеку при этом можно: там нет ничего секретного
        assert guest.get("/scripts").status_code == 200


# ---------------------------------------- страховка при изменении конфига
def _ssh_device(client, router, name: str, ssh):
    """Точка, у которой SSH указывает на заглушку."""
    from app.database import execute, query_one

    device_id = _add_device(client, router, name)
    execute("UPDATE devices SET ssh_port = ?, username = ?, host = ? WHERE id = ?",
            (ssh.port, "tikpilot", "127.0.0.1", device_id))
    return device_id, dict(query_one("SELECT * FROM devices WHERE id = ?", (device_id,)))


def test_ssh_login_by_key_instead_of_password(client, router):
    """
    Точка может входить по ключу, и пароль при этом не пробуется.

    Issue #2: у части людей на роутерах вход по паролю выключен вовсе,
    и терминал с командами по SSH у них не работали. Пароль не передаётся
    намеренно: paramiko при отказе ключа тихо пробует его, и точка,
    где ключ на самом деле не принят, выглядела бы рабочей.
    """
    import io

    import paramiko

    from tests.fake_ssh import FakeSSH

    from app.crypto import encrypt
    from app.database import execute, query_one
    from app.terminal import connect

    ключ = paramiko.RSAKey.generate(2048)
    буфер = io.StringIO()
    ключ.write_private_key(буфер)

    # Сервер принимает только этот ключ, пароль заведомо не тот
    ssh = FakeSSH(password="не-этот-пароль", authorized=ключ)
    try:
        device_id, _ = _ssh_device(client, router, "точка-с-ключом", ssh)
        execute("UPDATE devices SET ssh_auth = 'key', ssh_key_enc = ? WHERE id = ?",
                (encrypt(буфер.getvalue()), device_id))
        device = dict(query_one("SELECT * FROM devices WHERE id = ?", (device_id,)))

        client_ssh = connect(device)
        try:
            assert client_ssh.get_transport().is_authenticated()
        finally:
            client_ssh.close()
    finally:
        ssh.stop()


def test_bad_ssh_key_says_what_is_wrong(client, router):
    """
    Негодный ключ объясняется человеку, а не выглядит отказом роутера.

    Три разных случая: способ входа выбран, а ключа нет; ключ защищён
    паролем, который вводить некому; ключ вообще не разбирается. Каждый
    из них человек иначе искал бы на роутере.
    """
    import io

    import paramiko
    import pytest

    from app.crypto import encrypt
    from app.terminal import TerminalError, _private_key

    with pytest.raises(TerminalError, match="no private key is configured"):
        _private_key("")

    with pytest.raises(TerminalError, match="Could not parse the private key"):
        _private_key(encrypt("это не ключ, а просто текст"))

    защищённый = io.StringIO()
    paramiko.RSAKey.generate(2048).write_private_key(защищённый, password="секрет")
    with pytest.raises(TerminalError, match="passphrase-protected"):
        _private_key(encrypt(защищённый.getvalue()))




def test_private_key_never_leaves_the_panel(client, router):
    """
    Карточка устройства не отдаёт ключ наружу даже зашифрованным.

    Форме достаточно знать, что ключ заведён: поле ввода пустое, и пустым
    оставленное поле означает «оставить прежний». Отдавать сам ключ
    в браузер незачем ни разу.
    """
    from app.crypto import encrypt
    from app.database import execute

    device_id = _add_device(client, router, "ключ-не-утекает")
    execute("UPDATE devices SET ssh_auth = 'key', ssh_key_enc = ? WHERE id = ?",
            (encrypt("-----BEGIN OPENSSH PRIVATE KEY-----\nсекрет\n"), device_id))

    ответ = client.get(f"/api/devices/{device_id}")
    assert ответ.status_code == 200
    data = ответ.json()

    assert "ssh_key_enc" not in data
    assert "password_enc" not in data
    assert data["has_ssh_key"] is True
    assert data["ssh_auth"] == "key"
    assert "BEGIN OPENSSH" not in ответ.text

    # И в выгрузку парка ключ тоже не попадает
    csv_text = client.get("/api/devices/export/csv").content.decode("utf-8-sig")
    assert "BEGIN OPENSSH" not in csv_text


def test_panel_archive_documents_docker_data_restore(monkeypatch, tmp_path):
    """Archive guidance matches the data-only Docker restore workflow."""
    import json
    import tarfile

    from app import panelbackup

    # Use an empty synthetic project tree; never archive repository files.
    monkeypatch.setattr(panelbackup, "BASE_DIR", tmp_path)
    path = panelbackup.build(include_device_backups=False, include_code=True)

    try:
        with tarfile.open(path) as archive:
            имена = archive.getnames()
            корень = имена[0].split("/")[0]
            manifest = json.loads(
                archive.extractfile(f"{корень}/manifest.json").read().decode())
            notes = archive.extractfile(f"{корень}/README.txt").read().decode()
    finally:
        path.unlink(missing_ok=True)

    assert not any(
        n.endswith(("/restore.sh", "/install-ubuntu.sh", "/restore-data.sh"))
        for n in имена
    )
    assert f"{корень}/env" not in имена
    assert "with_restore" not in manifest
    assert "with_env" not in manifest
    assert "docker cp data/. tikpilot2:/data/" in notes
    assert "docker start tikpilot2" in notes
    assert "sudo systemctl" not in notes


def test_panel_update_check_compares_versions_by_numbers():
    """
    Версии сравниваются числами, а предвыпуски пропускаются.

    Строковое сравнение здесь врёт дважды: «1.9.0» оказывается больше
    «1.10.0», а тег вроде `v1.75.0-rc1` объявляется новее самого выпуска.
    Человек, поставивший панель на рабочий сервер, не должен узнавать
    из плашки о черновике, который завтра перепишут.
    """
    from app.selfupdate import is_prerelease, parse_version

    assert parse_version("v1.75.0") == parse_version("1.75.0") == (1, 75, 0)
    assert parse_version("1.10.0") > parse_version("1.9.0"), "сравнение строками"
    assert parse_version("not a version") == ()

    assert is_prerelease("v1.75.0-rc1")
    assert is_prerelease("1.75.0b2")
    assert not is_prerelease("v1.75.0")


def test_panel_update_check_failure_log_uses_english_source(monkeypatch, caplog):
    import logging
    import urllib.request

    from app import selfupdate

    def fail_request(*args, **kwargs):
        raise OSError("network unavailable")

    monkeypatch.setattr(urllib.request, "urlopen", fail_request)
    caplog.set_level(logging.DEBUG, logger="tikpilot.selfupdate")
    version, error = selfupdate._ask()

    assert version == ""
    assert error == "network unavailable"
    assert "Update check failed: network unavailable" in caplog.text


def test_panel_update_check_is_off_and_silent_by_default(client, router):
    """
    Пока проверка не включена, панель наружу не ходит.

    Это не мелочь настройки, а обещание: панель ставят на свой сервер,
    и она должна работать в сети без выхода в интернет. Тот же принцип,
    что у запроса к реестру адресов.
    """
    from app import selfupdate
    from app.config import settings

    было = settings.update_check
    settings.update_check = False
    selfupdate.forget()
    try:
        state = selfupdate.check()
        assert state == {"enabled": False, "latest": "", "newer": False, "error": ""}
        # И на дашборде о ней ни слова
    finally:
        settings.update_check = было
        selfupdate.forget()


def test_panel_update_check_tells_nothing_about_itself(monkeypatch):
    """
    В запрос не подставляется ничего о самой установке.

    Разница между «схожу посмотрю» и «доложу о себе» здесь принципиальная:
    ни версии, ни адреса панели, ни размера парка в запросе быть не должно,
    а `User-Agent` одинаковый у всех, чтобы по нему нельзя было отличить
    одну установку от другой.
    """
    import json
    import urllib.request

    from app import selfupdate
    from app.config import settings

    ушло: dict[str, object] = {}

    class _Ответ:
        def read(self):
            return json.dumps({"tag_name": "v99.0.0"}).encode()

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

    def подмена(request, timeout=None):  # noqa: ANN001
        ушло["url"] = request.full_url
        ушло["headers"] = dict(request.headers)
        ушло["body"] = request.data
        return _Ответ()

    monkeypatch.setattr(urllib.request, "urlopen", подмена)
    было = settings.update_check
    settings.update_check = True
    selfupdate.forget()
    try:
        state = selfupdate.check(force=True)
        assert state["newer"] is True and state["latest"] == "v99.0.0"
    finally:
        settings.update_check = было
        selfupdate.forget()

    assert ушло["url"] == "https://api.github.com/repos/rollopack/tikpilot2/releases/latest"
    assert state["page"] == "https://github.com/rollopack/tikpilot2/releases"
    assert ушло["body"] is None, "в запросе есть тело"
    assert "?" not in str(ушло["url"]), "в адрес подставлены параметры"
    склеено = " ".join(str(v) for v in dict(ушло["headers"]).values()).lower()
    from app import __version__
    assert __version__ not in склеено, "версия уехала в заголовках"
    assert "tikpilot2" == dict(ушло["headers"]).get("User-agent", "").lower()


def test_site_taken_out_of_service_stops_spoiling_the_numbers(client, router):
    """
    Выключенная точка не считается недоступной.

    На точке сняли оборудование на неопределённый срок. Из карты и отчётов
    она пропадала сразу, а на дашборде оставалась в «не отвечают»: счётчики
    считали по всем устройствам подряд, а статус у выключенной остаётся
    тот, что застал последний опрос. Получалось, что парк вечно с аварией.
    """
    from app.database import execute, query_one

    client.get("/lang/en", follow_redirects=False)
    group_name = f"Retired-{router.port}"
    active_name = f"active-site-{router.port}"
    retired_name = f"retired-site-{router.port}"
    группа = client.post("/api/groups", data={"name": group_name}).json()["id"]
    работает = _add_device(client, router, active_name)
    сняли = _add_device(client, router, retired_name)
    execute("UPDATE devices SET group_id = ? WHERE id IN (?, ?)",
            (группа, работает, сняли))
    execute("UPDATE devices SET status = 'online' WHERE id = ?", (работает,))
    # Точка числилась недоступной, и в этот момент с неё сняли оборудование
    execute("UPDATE devices SET status = 'offline' WHERE id = ?", (сняли,))

    def плитка(страница: str, подпись: str) -> int:
        """Число из плитки дашборда. Считается весь парк, не только наш."""
        хвост = страница.split(подпись, 1)[1]
        return int(re.search(r">(\d+)<", хвост).group(1))

    # База в тестах общая, поэтому смотрим не абсолютные числа, а разницу
    до = client.get("/").text
    было = query_one("SELECT * FROM devices WHERE id = ?", (сняли,))

    # Выключаем через форму: галочка «Точка в работе» снята, значит поля
    # `enabled` в отправке нет вовсе
    client.post(f"/api/devices/{сняли}/update", data={
        "name": retired_name, "host": было["host"], "username": было["username"],
        "comment": "equipment removed until spring",
    })
    page = client.get("/").text

    assert плитка(page, "Unreachable") == плитка(до, "Unreachable") - 1
    assert плитка(page, "Devices total") == плитка(до, "Devices total") - 1
    assert плитка(page, "Online") == плитка(до, "Online")
    assert "Out of service" in page
    # Ссылка ведёт к самим точкам, а не в общий список: иначе цифра
    # есть, а на вопрос «какая именно» отвечать нечем
    assert "/devices?status=disabled" in page
    список = client.get("/devices?status=disabled").text
    assert retired_name in список
    assert active_name not in список

    # И сама карточка объясняет, что происходит, а не выглядит упавшей
    карточка = client.get(f"/devices/{сняли}").text
    assert "Site is out of service." in карточка

    стало = query_one("SELECT disabled_at, enabled FROM devices WHERE id = ?", (сняли,))
    assert стало["enabled"] == 0
    assert стало["disabled_at"], "дата выключения не проставлена"

    # Повторная правка карточки дату не сдвигает: иначе «выключена
    # с сентября» превращалось бы в «выключена сегодня» после любого
    # исправления комментария
    client.post(f"/api/devices/{сняли}/update", data={
        "name": retired_name, "host": было["host"], "username": было["username"],
        "comment": "equipment removed until spring, keys held by the site manager",
    })
    позже = query_one("SELECT disabled_at FROM devices WHERE id = ?", (сняли,))
    assert позже["disabled_at"] == стало["disabled_at"], "дата уехала при правке"

    # Возврат в работу дату снимает
    client.post(f"/api/devices/{сняли}/update", data={
        "name": retired_name, "host": было["host"], "username": было["username"],
        "enabled": "1",
    })
    вернули = query_one("SELECT disabled_at, enabled FROM devices WHERE id = ?", (сняли,))
    assert вернули["enabled"] == 1
    assert not вернули["disabled_at"], "дата выключения осталась у работающей точки"


def test_dashboard_checks_use_indexes_instead_of_full_scans(client):
    """
    Проверки дашборда отбирают по времени через индекс, а не перебором.

    Дашборд грузился секунду-две, и виноваты были две проверки. У замеров
    задержки в индексе между точкой и временем стоит цель пинга, поэтому
    диапазон по времени через него не берётся, и SQLite перебирал все
    замеры точки за две недели. У журнала индексы построены по `id`,
    а отбор идёт по `ts`, и брать через них нечего вовсе.

    На парке из 49 точек это 148 и 155 мс против 3 и 18 после индексов.
    Тест смотрит на план запроса, а не на секунды: время зависит от машины
    и от того, что успело попасть в кэш, и такой тест мигал бы в CI.
    """
    from app.database import query

    потери = ("SELECT d.id, AVG(s.loss) AS loss FROM latency_samples s"
              " JOIN devices d ON d.id = s.device_id"
              " WHERE s.ts >= datetime('now', '-2 hours') AND d.enabled = 1"
              " GROUP BY d.id")
    журнал = ("SELECT d.id, MAX(s.ts) AS last_line FROM syslog s"
              " JOIN devices d ON d.id = s.device_id"
              " WHERE s.ts >= datetime('now', '-7 days') AND d.enabled = 1"
              " GROUP BY d.id")

    for sql, индекс in ((потери, "idx_latency_device_ts"),
                        (журнал, "idx_syslog_device_ts")):
        план = " ".join(str(row["detail"]) for row in query("EXPLAIN QUERY PLAN " + sql))
        assert индекс in план, f"отбор идёт мимо индекса:\n{план}"
        assert "SCAN s" not in план, f"таблица перебирается целиком:\n{план}"


def test_launchers_survive_a_copied_virtualenv():
    """
    Запуск не зависит от того, где окружение собирали.

    Папку с панелью носят между машинами, и `.venv` едет вместе с ней.
    Внутри у каждого скрипта в `Scripts` и `bin` записан абсолютный путь
    к прежнему интерпретатору, поэтому `uvicorn.exe` падает с «Unable to
    create process», а `bin/uvicorn` с «bad interpreter». Через `python -m`
    этого пути нет вовсе.

    Проверка наличия папки тоже не годится: сломанное окружение существует
    и проходит её, а потом падает уже при запуске.
    """
    from pathlib import Path

    for имя in ("run.bat", "run.sh"):
        текст = Path(имя).read_text(encoding="ascii" if имя.endswith(".bat") else "utf-8")
        assert "-m uvicorn" in текст, f"{имя} зовёт uvicorn мимо интерпретатора"
        assert "import uvicorn" in текст, f"{имя} не проверяет, что окружение живо"
        assert "venv --clear" in текст, f"{имя} не пересоберёт сломанное окружение"

    # Своё же требование из шапки run.bat: только ASCII
    сырой = Path("run.bat").read_bytes()
    assert all(b < 128 for b in сырой), "в run.bat появились не-ASCII символы"

    # А CRLF проверяется не в файле, а в правиле git. Репозиторий хранит
    # переводы строк нормализованными, и на Linux рабочая копия честно
    # приезжает с LF: тест на байты был зелёный на Windows и красный в CI.
    # Гарантию даёт `eol=crlf`, она действует при выгрузке на любой системе
    правила = Path(".gitattributes").read_text(encoding="utf-8")
    assert "*.bat text eol=crlf" in правила, "нет правила git про CRLF для .bat"


def test_update_script_protects_data_and_rolls_back():
    """
    Скрипт обновления не трогает данные и умеет вернуть прежний код.

    Он заменяет каталоги целиком, поэтому цена ошибки здесь выше, чем
    в остальном проекте: одна лишняя строка в списке переносимого уносит
    базу и `data/fernet.key`, а без ключа пароли всех точек не расшифровать.
    Тест закрепляет три свойства, каждое из которых руками не проверишь
    в каждом выпуске.
    """
    import shutil
    import subprocess
    from pathlib import Path

    текст = Path("tools/update.sh").read_text(encoding="utf-8")

    # 1. Данные и настройки исключены из переноса
    assert ".env|data|" in текст, "в скрипте нет исключения для .env и data"

    # 2. Есть откат и проверка, что панель поднялась. Обновление без них
    #    оставляет сломанную установку, а человек узнаёт об этом от людей
    #    на точках, а не от скрипта
    assert "healthz" in текст, "скрипт не проверяет, поднялась ли панель"
    assert "restore" in текст, "в скрипте нет отката"

    # 3. Скрипт перезапускается из копии: он обновляет и сам себя, а bash
    #    читает файл по мере выполнения, и подмена на ходу рвёт разбор
    assert "TIKPILOT_UPDATE_COPY" in текст, "скрипт не перезапускается из копии"

    # 4. Берёт и выпуск, и ветку. Без ветки код между выпусками пришлось бы
    #    переносить руками, а это ровно то, от чего скрипт избавляет
    assert "refs/tags/" in текст and "refs/heads/" in текст, \
        "скрипт умеет не оба источника: выпуск и ветку"
    assert 'REPO="rollopack/tikpilot2"' in текст
    assert "raw.githubusercontent.com/rollopack/tikpilot2/" in текст
    assert 'WANT="main"' in текст
    assert "releases/latest" not in текст

    # Синтаксис проверяем настоящим bash, если он есть: на Windows его может
    # не быть, а в CI он есть всегда
    bash = shutil.which("bash")
    if bash:
        готово = subprocess.run([bash, "-n", "tools/update.sh"],
                                capture_output=True, text=True)
        assert готово.returncode == 0, готово.stderr


def test_update_script_defaults_to_main_without_checking_releases(tmp_path):
    """The default update check uses the main branch, not GitHub releases."""
    import os
    import subprocess
    from pathlib import Path

    panel = tmp_path / "panel"
    (panel / "app").mkdir(parents=True)
    (panel / "app" / "main.py").write_text("", encoding="utf-8")
    (panel / "app" / "__init__.py").write_text(
        '__version__ = "1.0.0"\n', encoding="utf-8",
    )

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    curl_log = tmp_path / "curl.log"
    fake_curl = fake_bin / "curl"
    fake_curl.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$*" >> "$UPDATE_CURL_LOG"\n'
        'printf \'__version__ = "1.2.3"\\n\'\n',
        encoding="utf-8",
    )
    fake_curl.chmod(0o755)

    root = Path(__file__).resolve().parent.parent
    env = os.environ.copy()
    env.update({
        "PATH": f"{fake_bin}{os.pathsep}{env['PATH']}",
        "TIKPILOT_UPDATE_COPY": "1",
        "TIKPILOT_UPDATE_ROOT": str(panel),
        "TIKPILOT_UPDATE_SELF": "",
        "UPDATE_CURL_LOG": str(curl_log),
        "LC_ALL": "C",
    })
    result = subprocess.run(
        ["bash", str(root / "tools" / "update.sh"), "--check"],
        cwd=panel, env=env, capture_output=True, text=True,
    )

    assert result.returncode == 0, result.stderr
    assert "available: 1.2.3 (main)" in result.stdout
    requests = curl_log.read_text(encoding="utf-8")
    assert "https://raw.githubusercontent.com/rollopack/tikpilot2/main/app/__init__.py" \
        in requests
    assert "releases/latest" not in requests


def test_update_requires_confirmation_and_prints_followup_commands(tmp_path):
    """Updates prompt before replacing code and show permission/restart steps."""
    import os
    import shlex
    import shutil
    import subprocess
    import tarfile
    from pathlib import Path

    if os.name != "posix":
        pytest.skip("the updater uses /dev/tty for confirmation")
    script = shutil.which("script")
    if not script:
        pytest.skip("the script command is required for terminal integration")

    root = Path(__file__).resolve().parent.parent
    panel = tmp_path / "panel"
    (panel / "app").mkdir(parents=True)
    (panel / "app" / "main.py").write_text("old\n", encoding="utf-8")
    (panel / "app" / "__init__.py").write_text(
        '__version__ = "1.1.0"\n', encoding="utf-8",
    )
    (panel / "requirements.txt").write_text("", encoding="utf-8")

    source = tmp_path / "source"
    (source / "app").mkdir(parents=True)
    (source / "app" / "main.py").write_text("new\n", encoding="utf-8")
    (source / "app" / "__init__.py").write_text(
        '__version__ = "1.2.0"\n', encoding="utf-8",
    )
    (source / "requirements.txt").write_text("", encoding="utf-8")
    archive = tmp_path / "release.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        bundle.add(source, arcname="tikpilot")

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    for name in ("curl", "sudo"):
        stub = fake_bin / name
        stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        stub.chmod(0o755)

    env = os.environ.copy()
    env.update({
        "PATH": f"{fake_bin}{os.pathsep}{env['PATH']}",
        "TIKPILOT_UPDATE_COPY": "1",
        "TIKPILOT_UPDATE_ROOT": str(panel),
        "TIKPILOT_UPDATE_SELF": "",
    })
    unattended = subprocess.run(
        ["/bin/bash", str(root / "tools" / "update.sh"), str(archive)],
        cwd=panel, env=env, capture_output=True, text=True,
        start_new_session=True,
    )
    assert unattended.returncode != 0
    assert "interactive terminal is required" in unattended.stderr
    assert (panel / "app" / "main.py").read_text(encoding="utf-8") == "old\n"

    update_command = "cd -- " + shlex.quote(str(panel))
    update_command += " && exec /bin/bash "
    update_command += shlex.quote(str(root / "tools" / "update.sh"))
    update_command += " " + shlex.quote(str(archive))
    terminal_env = {**env, "SHELL": "/bin/bash"}
    confirmed = subprocess.run(
        [script, "-q", "-e", "-c", update_command, "/dev/null"],
        input="yes\n", env=terminal_env, capture_output=True, text=True,
        timeout=30,
    )

    transcript = confirmed.stdout + confirmed.stderr
    assert confirmed.returncode == 0, transcript
    assert "Apply this update? [y/N]" in transcript
    assert (panel / "app" / "main.py").read_text(encoding="utf-8") == "new\n"
    assert "chmod +x" in transcript
    assert "sudo systemctl restart tikpilot" in transcript


def test_untested_mark_reaches_the_form(client):
    """
    Пометка «не проверено на живом парке» доезжает до формы действия.

    Форма рисуется в браузере, поэтому флаг обязан быть в JSON. Проверяем
    саму механику, а не конкретное действие: помеченные приходят и уходят,
    а способ предупредить человека должен работать всегда.
    """
    from app.actions import Action, action_to_dict

    fresh = Action(name="proba", label="Проба", description="",
                   handler=lambda mt, device, params: "", untested=True)
    assert action_to_dict(fresh)["untested"] is True

    payload = client.get("/api/actions").json()
    items = payload["actions"] if isinstance(payload, dict) else payload
    assert all("untested" in item for item in items), "флаг не уехал в браузер"


def test_auto_confirm_opens_a_new_connection(client, router):
    """
    Автоподтверждение проверяет вход заново, а не старое соединение.

    Это принципиально. И правила input, и ограничения `/ip service`
    по адресам RouterOS применяет к новым подключениям, а установленное
    живёт дальше. Проверка старой сессией отвечала бы «всё хорошо» ровно
    в том случае, ради которого страховка и заводилась.
    """
    from tests.fake_ssh import FakeSSH

    from app import actions, rollback
    from app.actions import REGISTRY
    from app.mikrotik import MikroTik

    ssh = FakeSSH()
    was_pause = actions.CONFIRM_PAUSE
    actions.CONFIRM_PAUSE = 0.01     # ждать по-настоящему тесту незачем
    try:
        device_id, device = _ssh_device(client, router, "auto-device", ssh)

        with MikroTik(_device(router), "s3cret") as mt:
            logins = router.logins
            # Параметр не передаём: панель обязана подтверждать сама
            # по умолчанию, забывчивость не должна стоить перезагрузки
            answer = REGISTRY["safe_change"].handler(mt, device, {
                "script": "/system identity print",
                "minutes": "5", "_username": "admin",
            })

        assert router.logins > logins, "проверка обошлась старой сессией"
        assert rollback.current(device_id) is None, "страховка не снята"
        assert "Reconnection succeeded, so the safety net is disarmed" in answer
        assert "router access remains available" in answer
    finally:
        actions.CONFIRM_PAUSE = was_pause
        ssh.stop()


def test_auto_confirm_keeps_the_rollback_when_login_stops_working(client, router):
    """
    Если войти заново не удалось, страховка остаётся взведённой.

    Ровно тот случай, ради которого всё затевалось: человек закрыл себе
    доступ, старое соединение ещё живо, но нового уже не будет.
    """
    from tests.fake_ssh import FakeSSH

    from app import actions, rollback
    from app.actions import REGISTRY
    from app.mikrotik import MikroTik

    ssh = FakeSSH()
    was_pause = actions.CONFIRM_PAUSE
    actions.CONFIRM_PAUSE = 0.01
    try:
        device_id, device = _ssh_device(client, router, "locked-device", ssh)

        with MikroTik(_device(router), "s3cret") as mt:
            # Изменение «закрыло доступ»: новый вход устройство не примет,
            # хотя открытая сессия продолжает работать
            router.password = "стало-другим"
            try:
                answer = REGISTRY["safe_change"].handler(mt, device, {
                    "script": "/system identity print",
                    "minutes": "5", "confirm": "panel", "_username": "admin",
                })
            finally:
                router.password = "s3cret"

        assert rollback.current(device_id) is not None, "страховка снята зря"
        assert "Could not reconnect" in answer
    finally:
        actions.CONFIRM_PAUSE = was_pause
        ssh.stop()


def test_rollback_is_armed_before_the_change(client, router):
    """
    Снимок и отложенный откат заводятся до изменения, а не после.

    Иначе между применением и взведением страховки есть промежуток,
    в котором её нет, а нужна она ровно там.
    """
    from tests.fake_ssh import FakeSSH

    from app import rollback
    from app.actions import REGISTRY
    from app.mikrotik import MikroTik

    ssh = FakeSSH()
    try:
        device_id, device = _ssh_device(client, router, "safe-device", ssh)

        with MikroTik(_device(router), "s3cret") as mt:
            answer = REGISTRY["safe_change"].handler(mt, device, {
                "script": "/ip firewall filter\nadd chain=input action=drop",
                "minutes": "10", "confirm": "me", "_username": "admin",
            })

        # На устройстве лежит задача и снимок
        names = [s.get("name") for s in router.schedulers]
        assert rollback.SCHEDULER_NAME in names, "отложенный откат не заведён"
        assert any(f["name"].startswith(rollback.BACKUP_NAME) for f in router.files), \
            "снимок не снят"

        # Задача сначала снимает себя, потом восстанавливает снимок: после
        # backup load ничего уже не выполнится, устройство перезагружается
        event = next(s["on-event"] for s in router.schedulers
                     if s.get("name") == rollback.SCHEDULER_NAME)
        assert event.index("scheduler remove") < event.index("backup load")

        armed = rollback.current(device_id)
        assert armed and armed["state"] == "armed"
        assert "confirm the change" in answer.lower()
        assert ssh.commands == ["/ip firewall filter add chain=input action=drop"]
    finally:
        ssh.stop()


def test_confirming_removes_the_rollback_from_the_device(client, router):
    """
    Подтверждение снимает задачу и убирает снимок.

    Снимок это полный слепок конфигурации с паролями подключений,
    и оставлять его лежать в файлах роутера незачем.
    """
    from tests.fake_ssh import FakeSSH

    from app import rollback
    from app.actions import REGISTRY
    from app.mikrotik import MikroTik

    ssh = FakeSSH()
    try:
        device_id, device = _ssh_device(client, router, "confirm-device", ssh)

        with MikroTik(_device(router), "s3cret") as mt:
            REGISTRY["safe_change"].handler(mt, device, {
                "script": "/system identity print",
                "minutes": "5", "confirm": "me", "_username": "admin",
            })

        answer = client.post(f"/api/devices/{device_id}/rollback/confirm")
        assert answer.status_code == 200, answer.text

        assert rollback.current(device_id) is None
        assert not [s for s in router.schedulers
                    if s.get("name") == rollback.SCHEDULER_NAME]
        assert not [f for f in router.files
                    if f["name"].startswith(rollback.BACKUP_NAME)]
        assert not router.restored, "устройство откатилось, хотя изменение подтвердили"
    finally:
        ssh.stop()


def test_failed_command_does_not_cost_a_reboot(client, router):
    """
    Неудачная команда не оставляет взведённый откат на живой точке.

    Найдено на живом парке. Человек ошибся в синтаксисе скрипта, команда
    не прошла, ничего не изменилось, а страховка осталась и через десять
    минут перезагрузила бы точку. Опечатка не должна стоить перезагрузки,
    если доступ к устройству никуда не делся.

    Критерий тот же, что и при успехе, и это не совпадение: режим
    подтверждения отвечает на вопрос «кто судит», а не «что судим».
    """
    from tests.fake_ssh import FakeSSH

    from app import actions, rollback
    from app.actions import REGISTRY
    from app.mikrotik import DeviceError, MikroTik

    ssh = FakeSSH()
    was_pause = actions.CONFIRM_PAUSE
    actions.CONFIRM_PAUSE = 0.01
    try:
        device_id, device = _ssh_device(client, router, "typo-device", ssh)

        with MikroTik(_device(router), "s3cret") as mt:
            try:
                REGISTRY["safe_change"].handler(mt, device, {
                    "script": "/system identity set name=bad-command",
                    "minutes": "5", "_username": "admin",
                })
                raise AssertionError("ошибка устройства осталась незамеченной")
            except DeviceError as exc:
                text = str(exc)

        assert "expected end of command" in text, "ответ устройства потерян"
        assert "Safety net disarmed" in text
        assert rollback.current(device_id) is None, "точка обречена на перезагрузку"
    finally:
        actions.CONFIRM_PAUSE = was_pause
        ssh.stop()


def test_failed_command_leaves_the_rollback_armed(client, router):
    """
    В режиме «я сам» неудачная команда оставляет страховку взведённой.

    Обратная сторона предыдущего теста. Человек взял этот режим именно
    потому, что судить о результате хочет сам, и панель не вправе решать
    за него, даже когда устройство отвечает: часть команд могла
    примениться и сломать сеть за роутером.
    """
    from tests.fake_ssh import FakeSSH

    from app import rollback
    from app.actions import REGISTRY
    from app.mikrotik import DeviceError, MikroTik

    ssh = FakeSSH()
    try:
        device_id, device = _ssh_device(client, router, "failed-device", ssh)

        with MikroTik(_device(router), "s3cret") as mt:
            try:
                REGISTRY["safe_change"].handler(mt, device, {
                    "script": "/system identity set name=bad-command",
                    "minutes": "5", "confirm": "me", "_username": "admin",
                })
                raise AssertionError("ошибка устройства осталась незамеченной")
            except DeviceError as exc:
                text = str(exc)

        assert "Safety net remains armed" in text
        assert rollback.current(device_id) is not None
    finally:
        ssh.stop()


def test_rollback_now_restores_and_reboots(client, router):
    """Кнопка «откатить сейчас» восстанавливает снимок немедленно."""
    from tests.fake_ssh import FakeSSH

    from app import rollback
    from app.actions import REGISTRY
    from app.mikrotik import MikroTik

    ssh = FakeSSH()
    try:
        device_id, device = _ssh_device(client, router, "revert-device", ssh)

        with MikroTik(_device(router), "s3cret") as mt:
            REGISTRY["safe_change"].handler(mt, device, {
                "script": "/system identity print",
                "minutes": "5", "confirm": "me", "_username": "admin",
            })

        answer = client.post(f"/api/devices/{device_id}/rollback/now")
        assert answer.status_code == 200, answer.text
        assert router.restored, "снимок не восстановлен"

        from app.database import query_one

        assert query_one("SELECT state FROM rollbacks WHERE device_id = ? "
                         "ORDER BY id DESC", (device_id,))["state"] == "rolled-back"
    finally:
        ssh.stop()


def test_confirm_all_disarms_the_whole_fleet(client, router):
    """
    Кнопка «подтвердить все» снимает страховки со всех точек разом.

    Найдено на живом парке и дорого. Взвести страховку можно на сорок
    девять точек одним нажатием, а снимать приходилось по одной карточке
    за десять минут. Это физически невозможно, и парк перезагрузился
    целиком после безобидного пинга, отправленного, чтобы посмотреть,
    как работает страховка. Раз есть массовое взведение, обязано быть
    и массовое снятие.
    """
    from tests.fake_ssh import FakeSSH

    from app import rollback
    from app.actions import REGISTRY
    from app.mikrotik import MikroTik

    ssh = FakeSSH()
    try:
        first_id, first = _ssh_device(client, router, "fleet-one", ssh)
        second_id, second = _ssh_device(client, router, "fleet-two", ssh)

        with MikroTik(_device(router), "s3cret") as mt:
            for device in (first, second):
                REGISTRY["safe_change"].handler(mt, device, {
                    "script": "/ping 8.8.8.8 count=4",
                    "minutes": "10", "confirm": "me", "_username": "admin",
                })

        assert rollback.current(first_id) and rollback.current(second_id)

        answer = client.post("/api/rollbacks/confirm-all")
        assert answer.status_code == 200, answer.text
        assert answer.json()["done"] == 2

        assert rollback.current(first_id) is None
        assert rollback.current(second_id) is None
        assert not [s for s in router.schedulers
                    if s.get("name") == rollback.SCHEDULER_NAME]
    finally:
        ssh.stop()


def test_expired_rollback_is_closed_and_written_down(client, router):
    """
    Просроченная страховка закрывается сама и попадает в журнал.

    Панель не видит, что роутер откатился: связи с ним в этот момент как
    раз нет. Но срок она знает, и «подтверждения не было» честнее, чем
    вечно взведённая страховка в интерфейсе.
    """
    from app import rollback
    from app.database import execute, query_one, utcnow

    device_id = _add_device(client, router, "забытая точка")
    execute(
        "INSERT INTO rollbacks (device_id, device_name, username, minutes, state,"
        " created_at, expires_at) VALUES (?,?,?,?,'armed',?, datetime(?, '-1 minute'))",
        (device_id, "забытая точка", "admin", 10, utcnow(), utcnow()),
    )

    assert rollback.sweep() >= 1
    row = query_one("SELECT state FROM rollbacks WHERE device_name = ?",
                    ("забытая точка",))
    assert row["state"] == "expired"
    # Формулировка осторожная: панель не видит отката, она знает только,
    # что срок вышел. Утверждать увиденное там, где был расчёт, нельзя
    event = query_one(
        "SELECT username, action, details FROM audit_log WHERE target = ? "
        "ORDER BY id DESC LIMIT 1", ("забытая точка",))
    assert event["username"] == "system"
    assert event["action"] == "Rollback deadline passed"
    assert event["details"] == (
        "no confirmation came, the device should have rolled itself back"
    )
    from app import i18n
    assert i18n.translate_text(event["action"], "it") == (
        "Termine della protezione di sicurezza scaduto"
    )
    assert i18n.translate_text(event["username"], "it") == "sistema"
    assert i18n.translate_text("Rollback in 10 min", "it") == "Rollback tra 10 min"

    # Повторный обход ничего не находит: запись уже закрыта
    assert rollback.sweep() == 0


# ------------------------------------------- консольные команды по SSH
def test_wrapped_console_command_is_joined_back():
    """
    Перенесённая консолью строка склеивается обратно.

    Это не украшение. Winbox переносит длинное значение обратным слэшем
    и выравнивает продолжение пробелами, и ровно в таком виде команду
    копируют. Без склейки список из шестидесяти сетей превращается
    в шестьдесят битых команд.
    """
    from app import cli

    # Кусок настоящей команды со скриншота, с переносами как есть
    text = (
        "/ip service\n"
        'set api address="192.168.88.0/24,192.168.89.0/24,192.168.90.0/24,192.168.\\\n'
        "    91.0/24,192.168.92.0/24,203.0.113.22/32,10.10.0.0/24\"\n"
    )
    commands = cli.parse(text)

    assert len(commands) == 1, "перенос не склеился"
    assert commands[0].startswith("/ip service set api address=")
    # Значение собралось без пробелов и без обрывов
    assert "192.168.91.0/24" in commands[0], "обрыв внутри адреса"
    assert "192.168.\\" not in commands[0]
    assert "\n" not in commands[0]


def test_script_body_in_braces_stays_one_command():
    """
    Тело скрипта в фигурных скобках уходит одной командой.

    Найдено на живом роутере. `add name=... source={ ... }` занимает
    полтора десятка строк, и без учёта скобок первая уходила обрезанной:
    роутер отвечал «expected closing brace», а остальные строки летели
    следом как самостоятельные команды и сыпались одна за другой.

    Скобка внутри кавычек при этом не считается: `on-event="..."` ничего
    не открывает.

    Уходит команда одной строкой: RouterOS по SSH выполняет ровно одну
    команду за вызов, а многострочный текст принимает как первую строку
    и молча ждёт продолжения до таймаута.
    """
    from app import cli

    text = (
        '/system script remove [find where name="lte-watchdog"]\n'
        "/system script\n"
        "add name=lte-watchdog policy=read,write,test,reboot source={\n"
        "  :global lteFail;\n"
        '  :if ([:typeof $lteFail] = "nothing") do={ :set lteFail 0 }\n'
        "  :if ($ok) do={\n"
        "    :set lteFail 0;\n"
        "  } else={\n"
        "    :set lteFail ($lteFail + 1);\n"
        "  }\n"
        "}\n"
        "/system scheduler\n"
        "add name=lte-watchdog-sched interval=1m start-time=startup \\\n"
        '  on-event="/system script run lte-watchdog"\n'
    )
    commands = cli.parse(text)

    assert len(commands) == 3, commands
    assert commands[0].startswith("/system script remove")

    body = commands[1]
    assert body.startswith("/system script add name=lte-watchdog")
    assert body.rstrip().endswith("}"), "блок оборван"
    assert "else={" in body and ":global lteFail;" in body
    assert "\n" not in body, "многострочную команду роутер по SSH не примет"
    # Точка с запятой не лезет туда, где была бы ошибкой: сразу после
    # открывающей скобки и перед закрывающей
    assert "={;" not in body and ";}" not in body
    assert ":set lteFail 0; } else={" in body

    # Скобка в кавычках блок не открывает, иначе последняя команда
    # прилипла бы к предыдущей
    assert commands[2].startswith("/system scheduler add name=lte-watchdog-sched")
    assert "\n" not in commands[2]


def test_timeout_without_text_still_explains_itself(client, router):
    """
    Молчание устройства объясняется словами, а не пустой строкой.

    Найдено на живом парке. У таймаута paramiko текст пустой, и в
    результате задачи оставалась голая команда без единого слова о том,
    что произошло: человек видел свой же скрипт и красную пометку
    «ошибка». Объяснение важнее точной формулировки библиотеки.
    """
    from app import cli, i18n

    class Mute:
        """Соединение, которое молчит так же, как настоящий роутер."""

        def exec_command(self, command, timeout=None):  # noqa: ANN001, ARG002
            import socket

            raise socket.timeout()

    output, failed = cli.run(Mute(), ["/system identity print"], timeout=7)

    assert failed
    timeout_message = (
        "The device did not respond within 7 s and did not close the channel"
    )
    assert timeout_message in output, output
    assert "Stopped: the command failed." in output
    assert i18n.translate_text(timeout_message, "it") == (
        "Il dispositivo non ha risposto entro 7 s e non ha chiuso il canale"
    )
    assert i18n.translate_text("\n... output truncated", "it") == (
        "\n... output troncato"
    )


def test_brace_depth_ignores_braces_in_quotes():
    """Скобка внутри строки в кавычках это символ, а не начало блока."""
    from app.cli import brace_depth

    assert brace_depth('on-event="{ not a block }"') == 0
    assert brace_depth("source={") == 1
    assert brace_depth("  :if ($x) do={ :set y 1 }") == 0
    assert brace_depth("}", 1) == 0


def test_console_path_applies_to_next_lines():
    """
    Путь меню запоминается, как в живой консоли.

    `/ip service` это переход в раздел, а `set ...` следующей строкой
    относится уже к нему. По SSH контекста между командами нет, поэтому
    путь приклеивается сам.
    """
    from app import cli

    commands = cli.parse(
        "/ip firewall filter\n"
        "print\n"
        "add chain=input action=drop\n"
        "/system identity\n"
        "print\n"
        "/interface print\n"
        ":put 1\n"
        "# комментарий\n"
    )
    assert commands == [
        "/ip firewall filter print",
        "/ip firewall filter add chain=input action=drop",
        "/system identity print",
        "/interface print",
        ":put 1",
    ]


def test_console_command_runs_over_ssh(client, router):
    """
    Команда уходит на устройство целиком и возвращает ответ.

    Разбирает её сам RouterOS: переписывать разбор консоли на своей
    стороне значило бы обещать совместимость, которую невозможно
    выполнить, и ломаться на каждой второй команде с форума.
    """
    from tests.fake_ssh import FakeSSH

    from app.actions import REGISTRY
    from app.database import query_one
    from app.mikrotik import MikroTik

    ssh = FakeSSH()
    try:
        device_id = _add_device(client, router, "cli-device")
        from app.database import execute

        execute("UPDATE devices SET ssh_port = ?, username = ?, host = ? WHERE id = ?",
                (ssh.port, "tikpilot", "127.0.0.1", device_id))
        device = dict(query_one("SELECT * FROM devices WHERE id = ?", (device_id,)))

        with MikroTik(_device(router), "s3cret") as mt:
            answer = REGISTRY["cli"].handler(mt, device, {
                "script": "/ip service\nset api address=10.0.0.0/8",
                "stop_on_error": "1",
            })

        assert "/ip service set api address=10.0.0.0/8" in answer
        assert ssh.commands == ["/ip service set api address=10.0.0.0/8"]
    finally:
        ssh.stop()


def test_console_action_sends_the_script_body_as_one_command(client, router):
    """
    Многострочный блок уходит на устройство одной командой, а не пачкой строк.

    Разбор общий у обычной команды и у команды со страховкой, но проверять
    надо оба пути: сломать можно и на отправке. Именно здесь между разбором
    и роутером стоит `exec_command`, и если бы он резал текст по переносам,
    тест на разборе этого не заметил бы.
    """
    from tests.fake_ssh import FakeSSH

    from app.actions import REGISTRY
    from app.database import execute, query_one
    from app.mikrotik import MikroTik

    ssh = FakeSSH()
    try:
        device_id = _add_device(client, router, "script-device")
        execute("UPDATE devices SET ssh_port = ?, username = ?, host = ? WHERE id = ?",
                (ssh.port, "tikpilot", "127.0.0.1", device_id))
        device = dict(query_one("SELECT * FROM devices WHERE id = ?", (device_id,)))

        script = (
            "/system script\n"
            "add name=watchdog policy=read,write,test,reboot source={\n"
            "  :local ok false;\n"
            "  :if ([/ping 10.10.0.9 count=3] > 0) do={ :set ok true }\n"
            "  :if (!$ok) do={\n"
            "    :log warning \"нет связи\";\n"
            "  }\n"
            "}\n"
            "/system scheduler\n"
            "add name=watchdog-sched interval=1m start-time=startup \\\n"
            "  on-event=\"/system script run watchdog\"\n"
        )

        with MikroTik(_device(router), "s3cret") as mt:
            REGISTRY["cli"].handler(mt, device, {"script": script, "stop_on_error": "1"})

        assert len(ssh.commands) == 2, ssh.commands
        body = ssh.commands[0]
        assert body.startswith("/system script add name=watchdog")
        assert "\n" not in body, "многострочную команду роутер по SSH не примет"
        assert body.rstrip().endswith("}"), "блок обрезан на отправке"
        assert ":log warning" in body
        assert ssh.commands[1].startswith("/system scheduler add name=watchdog-sched")
    finally:
        ssh.stop()


def test_console_command_stops_on_the_first_error(client, router):
    """
    Ошибка останавливает остальные команды и попадает в результат задачи.

    RouterOS на кривую команду отвечает текстом, а код возврата при этом
    бывает нулевым, поэтому смотрим в текст. Продолжать после отказа
    опасно: вторая команда обычно опирается на первую.
    """
    from tests.fake_ssh import FakeSSH

    from app.actions import REGISTRY
    from app.database import execute, query_one
    from app.mikrotik import DeviceError, MikroTik

    ssh = FakeSSH()
    try:
        device_id = _add_device(client, router, "cli-error-device")
        execute("UPDATE devices SET ssh_port = ?, username = ?, host = ? WHERE id = ?",
                (ssh.port, "tikpilot", "127.0.0.1", device_id))
        device = dict(query_one("SELECT * FROM devices WHERE id = ?", (device_id,)))

        with MikroTik(_device(router), "s3cret") as mt:
            try:
                REGISTRY["cli"].handler(mt, device, {
                    "script": "/system bad-command\n/system identity print",
                    "stop_on_error": "1",
                })
                raise AssertionError("ошибка устройства осталась незамеченной")
            except DeviceError as exc:
                text = str(exc)

        assert "expected end of command" in text, "ответ устройства потерян"
        assert "Stopped: the command failed." in text
        assert len(ssh.commands) == 1, "после отказа выполнялись следующие команды"
    finally:
        ssh.stop()


# ---------------------------------------------------------- паспорт точки
def test_health_is_read_in_both_routeros_forms(router):
    """
    Показания датчиков разбираются и в семёрке, и в шестёрке.

    В RouterOS 7 health отдаёт строки «name=temperature value=57»,
    в шестой это была одна запись с полями. Ровно тот класс расхождения,
    на котором мы уже обожглись с `bsd-syslog`, поэтому здесь проверяются
    обе формы, а не та, которая под рукой.
    """
    from app import inventory
    from app.mikrotik import MikroTik

    with MikroTik(_device(router), "s3cret") as mt:
        seven = inventory.collect(mt)
    assert seven["temperature"] == "57"
    assert seven["voltage"] == "24.1"

    router.health_legacy = True
    with MikroTik(_device(router), "s3cret") as mt:
        six = inventory.collect(mt)
    assert six["temperature"] == "42", "форма RouterOS 6 не разобрана"
    assert six["voltage"] == "24.0"
    router.health_legacy = False


def test_ports_carry_speed_and_poe(router):
    """
    Порт знает свою скорость, питание и то, что он погашен.

    Скорость показывается только у работающего порта: у погасшего RouterOS
    оставляет прошлое значение, и плитка «1G» на мёртвом порту это ровно
    та ошибка, ради которой человек и открывает карточку.
    """
    from app import inventory
    from app.mikrotik import MikroTik

    with MikroTik(_device(router), "s3cret") as mt:
        data = inventory.collect(mt)

    ports = {p["name"]: p for p in data["ports"]}
    assert ports["ether1"]["speed"] == 1000
    assert ports["ether1"]["speed_class"] == "1g"
    assert ports["ether2"]["speed_class"] == "100m"
    assert ports["ether2"]["poe_status"] == "powered-on"
    # Погашенный порт: скорость обнуляется, хотя роутер её всё ещё помнит
    assert ports["ether3"]["running"] == 0
    assert ports["ether3"]["speed"] == 0

    # Мост и VLAN не физические: они уходят в список, а не в плитки
    assert ports["bridge"]["physical"] is False
    assert ports["vlan-100"]["detail"] == "VLAN 100 · bridge"


def test_risky_services_are_marked(router):
    """
    Включённый telnet отмечается как опасный, ограниченный по адресам нет.

    Разница существенная: telnet, открытый только для своей сети, это
    не то же самое, что telnet для всех, и красить их одинаково значит
    приучить человека не смотреть на предупреждение.
    """
    from app import inventory
    from app.mikrotik import MikroTik

    with MikroTik(_device(router), "s3cret") as mt:
        data = inventory.collect(mt)

    services = {s["name"]: s for s in data["services"]}
    assert services["telnet"]["risky"] == 1, "открытый telnet не отмечен"
    assert services["ftp"]["risky"] == 0, "выключенный сервис не опасен"
    assert services["www"]["risky"] == 0, "ограниченный по адресам сервис не опасен"
    assert services["ssh"]["risky"] == 0, "ssh это не дыра"


def test_own_api_connection_is_not_an_open_port(router):
    """
    Соединение самой панели не выдаётся за открытый настежь сервис.

    Найдено на живой точке. В RouterOS 7.21 `/ip/service` отдаёт вместе
    с сервисами и установленные соединения к роутеру, у которых заполнены
    remote и local. Панель сидит на api постоянно, поэтому такая запись
    есть всегда, ограничений по адресам у неё нет по природе, и в карточке
    появлялось предупреждение «api открыт всем» при закрытом списком api.

    Ложная тревога хуже отсутствия тревоги: человек перестаёт смотреть
    на предупреждения, и настоящий telnet проезжает мимо глаз.
    """
    from app import inventory
    from app.mikrotik import MikroTik

    with MikroTik(_device(router), "s3cret") as mt:
        data = inventory.collect(mt)

    api = [s for s in data["services"] if s["name"] == "api"]
    assert len(api) == 1, "соединение показано отдельной строкой сервиса"
    assert api[0]["risky"] == 0, "закрытый списком сетей api отмечен как дыра"
    assert api[0]["address"], "потеряли список разрешённых сетей"

    # Динамику роутер поднимает сам, выключить её через /ip/service нельзя,
    # поэтому и судить её как настроенный сервис бессмысленно
    dynamic = {s["name"] for s in data["services"] if s["dynamic"]}
    assert {"resolver", "dhcpclient"} <= dynamic
    assert not any(s["risky"] for s in data["services"] if s["dynamic"])


def test_passport_is_stored_and_shown_on_the_card(client, router):
    """
    Паспорт собирается кнопкой и показывается из базы.

    Из базы, а не с устройства при каждом открытии: карточка обязана
    открываться мгновенно и работать, когда точка лежит. Как раз про
    упавшую точку чаще всего и спрашивают, что там было настроено.
    """
    from app import inventory
    from app.database import query_one

    device_id = _add_device(client, router, "passport-device")

    # На живой точке почти всегда уже что-то лежит, часто заведённое
    # руками год назад и всеми забытое. Паспорт обязан это показать
    router.scripts = [{".id": "*1", "name": "lte-watchdog", "policy": "read,write",
                       "run-count": "417", "comment": "сторож канала"}]

    answer = client.post(f"/api/devices/{device_id}/inventory")
    assert answer.status_code == 200, answer.text
    assert answer.json()["ports"] >= 3

    row = query_one("SELECT temperature, voltage, inventory_at FROM devices WHERE id = ?",
                    (device_id,))
    assert row["temperature"] == "57"
    assert row["inventory_at"]

    page = client.get(f"/devices/{device_id}")
    assert page.status_code == 200
    assert "ether1" in page.text
    assert "telnet:23" in page.text
    assert "AP-Sklad" in page.text, "сосед не показан"
    assert "lte-watchdog" in page.text, "скрипт устройства не показан"
    assert "Unsafe services are open:" in page.text

    # Повторный сбор заменяет прежний снимок, а не копит дубли
    client.post(f"/api/devices/{device_id}/inventory")
    stored = query_one("SELECT COUNT(*) AS c FROM device_ports WHERE device_id = ?",
                       (device_id,))["c"]
    assert stored == len(inventory.load(device_id)["ports"]) + \
        len(inventory.load(device_id)["logical"])


def test_webfig_address_comes_from_the_passport():
    """
    Адрес WebFig собирается по сервисам точки, а не по догадке.

    Порт восемьдесят это значение по умолчанию, а не обещание: перенести
    веб на другой порт первое, что делают на точке, смотрящей наружу.
    Кнопка, ведущая в никуда, хуже отсутствующей.
    """
    from app.inventory import webfig_url

    def services(*rows):
        return [{"name": n, "port": p, "enabled": e} for n, p, e in rows]

    # Обычный случай: порт по умолчанию в адрес не пишется
    assert webfig_url("10.0.0.1", services(("www", "80", 1))) == \
        "http://10.0.0.1/webfig/"
    # Перенесённый порт пишется
    assert webfig_url("10.0.0.1", services(("www", "8080", 1))) == \
        "http://10.0.0.1:8080/webfig/"
    # Включены оба: ведём по шифрованному, раз он настроен
    assert webfig_url("10.0.0.1", services(("www", "80", 1), ("www-ssl", "443", 1))) == \
        "https://10.0.0.1/webfig/"
    # Веб выключен вовсе: кнопке взяться неоткуда
    assert webfig_url("10.0.0.1", services(("www", "80", 0), ("ssh", "22", 1))) == ""
    # Паспорт ещё не собирали
    assert webfig_url("10.0.0.1", []) == ""
    # IPv6 в адресе браузера пишется в скобках
    assert webfig_url("fd00::1", services(("www", "8080", 1))) == \
        "http://[fd00::1]:8080/webfig/"


def test_device_card_offers_webfig_when_the_router_has_one(client, router):
    """Кнопка WebFig есть, пока веб на точке включён, и исчезает вместе с ним."""
    device_id = _add_device(client, router, "webfig-device")

    # Паспорта ещё нет: обещать нечего
    assert "/webfig/" not in client.get(f"/devices/{device_id}").text

    client.post(f"/api/devices/{device_id}/inventory")
    page = client.get(f"/devices/{device_id}").text
    assert 'href="http://127.0.0.1/webfig/"' in page
    assert 'target="_blank"' in page

    # Витрина обязана подменить адрес и внутри ссылки: карточку с этой
    # кнопкой первым делом снимут на скриншот
    from app import demo
    demo.forget()
    client.post("/demo/on", data={"next": "/settings"}, follow_redirects=False)
    try:
        masked = client.get(f"/devices/{device_id}").text
        assert "/webfig/" in masked, "кнопка пропала в витрине"
        assert "127.0.0.1/webfig/" not in masked, "настоящий адрес уехал в снимок"
    finally:
        client.post("/demo/off", data={"next": "/settings"}, follow_redirects=False)

    # Веб на точке выключили: кнопка уходит после следующего сбора
    for service in router.services:
        if service["name"] == "www":
            service["disabled"] = True
    client.post(f"/api/devices/{device_id}/inventory")
    assert "/webfig/" not in client.get(f"/devices/{device_id}").text


def test_neighbor_known_to_the_panel_becomes_a_link(client, router):
    """
    Сосед, который есть в панели, показывается ссылкой на свою карточку.

    «Рядом стоит DC-CORE01» полезнее, чем «рядом стоит 10.0.1.1»: второе
    приходится сопоставлять в голове каждый раз.
    """
    from app import inventory
    from app.database import execute, query_one, utcnow

    device_id = _add_device(client, router, "neighbor-owner")
    other_id = _add_device(client, router, "AP-Sklad")

    execute(
        "INSERT INTO device_neighbors (device_id, identity, address, mac, interface,"
        " platform, board, version, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
        (device_id, "AP-Sklad", "192.168.88.20", "48:8F:5A:11:22:33", "ether2",
         "MikroTik", "cAP ac", "7.14.3", utcnow()),
    )

    loaded = inventory.load(device_id)
    assert loaded["neighbors"][0]["known_id"] == other_id

    page = client.get(f"/devices/{device_id}")
    assert f'/devices/{other_id}"' in page.text, "сосед не стал ссылкой"
    assert query_one("SELECT id FROM devices WHERE id = ?", (other_id,))


def test_risky_services_are_visible_across_the_fleet(client, router):
    """
    «Где включён telnet» это вопрос ко всему парку, а не к одной карточке.

    Ради этого сбор сервисов и затевался: обойти полсотни коробок глазами
    невозможно, а без обхода дыра живёт годами.
    """
    from app import inventory

    first = _add_device(client, router, "fleet-telnet-1")
    second = _add_device(client, router, "fleet-telnet-2")
    client.post(f"/api/devices/{first}/inventory")
    client.post(f"/api/devices/{second}/inventory")

    found = inventory.risky_fleet()
    names = {row["device_name"] for row in found if row["name"] == "telnet"}
    assert {"fleet-telnet-1", "fleet-telnet-2"} <= names


# ------------------------------------------ кто открывает публичные ссылки
def test_user_agent_becomes_readable():
    """
    Строка User-Agent превращается в «браузер, система».

    Отдельным тестом, потому что разбор здесь заведомо приблизительный,
    и легко получить «Chrome» там, где на самом деле Яндекс Браузер:
    он представляется обоими сразу, причём чужая версия стоит в строке
    раньше собственной.
    """
    from app.publicviews import describe_agent

    yandex = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/137.0.0.0 YaBrowser/25.6.0.0 Safari/537.36")
    assert describe_agent(yandex) == ("Yandex Browser 25, Windows", 0)

    phone = ("Mozilla/5.0 (Linux; Android 13; SM-A536E) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Chrome/138.0.0.0 Mobile Safari/537.36")
    assert describe_agent(phone) == ("Chrome 138, Android", 0)

    # Мессенджер открывает ссылку сам, чтобы показать превью. Это не человек
    assert describe_agent("TelegramBot (like TwitterBot)") == ("Telegram", 1)
    assert describe_agent("HeadlessChrome/122.0") == ("Headless Chrome", 1)
    assert describe_agent("") == ("", 0)


def test_demo_database_failure_log_uses_english_source(monkeypatch, caplog):
    import logging
    import sqlite3

    from app import demo

    def fail_query(_sql):
        raise sqlite3.OperationalError("database unavailable")

    monkeypatch.setattr(demo, "query", fail_query)
    caplog.set_level(logging.WARNING, logger="tikpilot.demo")

    assert demo._rows("SELECT 1") == []
    assert "Demo mode could not read data: database unavailable" in caplog.text


def test_public_visit_is_one_session_not_many_rows(client, router):
    """
    Открытая вкладка это одна строка со счётчиком, а не сотня строк.

    Страница обновляет себя раз в минуту. Без склейки по метке сеанса
    журнал заходов за сутки состоял бы из полутора тысяч записей об одном
    и том же человеке, и найти в нём чужой адрес было бы невозможно.
    """
    from app.database import query, query_one

    group_id, _ = _group_with_devices(client, router, "views-a")
    token = client.post(f"/api/groups/{group_id}/public-link",
                        json={"enabled": True}).json()["url"].rsplit("/", 1)[-1]

    phone = ("Mozilla/5.0 (Linux; Android 13; SM-A536E) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Chrome/138.0.0.0 Mobile Safari/537.36")

    with _anon() as person:
        for _ in range(5):
            person.get(f"/status/{token}", headers={"user-agent": phone})

    rows = query("SELECT * FROM public_views WHERE group_id = ?", (group_id,))
    assert len(rows) == 1, "автообновление размножило строки"
    assert rows[0]["hits"] == 5
    assert rows[0]["device"] == "Chrome 138, Android"
    assert rows[0]["ip"]

    # Другой человек это другая строка, даже с той же ссылкой
    with _anon() as other:
        other.get(f"/status/{token}", headers={"user-agent": phone})
    assert query_one("SELECT COUNT(*) AS c FROM public_views WHERE group_id = ?",
                     (group_id,))["c"] == 2


def test_link_preview_is_marked_as_a_robot(client, router):
    """
    Предпросмотр ссылки в мессенджере не выдаётся за посетителя.

    Ссылку, отправленную в чат, открывает сам мессенджер. Без пометки
    выходило бы, что подрядчик открыл страницу через секунду после
    отправки, и по журналу нельзя было бы понять, дошла ли она до него.
    """
    from app.database import query_one

    group_id, _ = _group_with_devices(client, router, "views-bot")
    token = client.post(f"/api/groups/{group_id}/public-link",
                        json={"enabled": True}).json()["url"].rsplit("/", 1)[-1]

    with _anon() as bot:
        bot.get(f"/status/{token}", headers={"user-agent": "TelegramBot (like TwitterBot)"})

    row = query_one("SELECT * FROM public_views WHERE group_id = ? ORDER BY id DESC",
                    (group_id,))
    assert row["bot"] == 1

    from app import publicviews

    assert all(w["group_id"] != group_id for w in publicviews.watching()), \
        "робот попал в список тех, кто смотрит сейчас"


def test_wrong_token_attempts_are_recorded_and_merged(client, router):
    """
    Заходы по несуществующей ссылке видно, но перебор не забивает журнал.

    Один такой заход это опечатка, десяток подряд с одного адреса это
    перебор. Знать о втором нужно обязательно, но по строке на попытку
    журнал стал бы бесполезен ровно в тот момент, когда он важнее всего.
    """
    from app.database import query_one

    def counters() -> tuple[int, int]:
        row = query_one("SELECT COUNT(*) AS rows, COALESCE(SUM(hits), 0) AS hits "
                        "FROM public_views WHERE ok = 0")
        return int(row["rows"]), int(row["hits"])

    # Считаем прирост, а не итог: в общей базе тестов чужие промахи уже есть
    rows_before, hits_before = counters()

    with _anon() as anon:
        for _ in range(5):
            anon.get("/status/" + "q" * 32)

    rows_after, hits_after = counters()
    assert hits_after - hits_before == 5, "попытки не посчитаны"
    assert rows_after - rows_before <= 1, "каждая попытка завела свою строку"

    last = query_one("SELECT * FROM public_views WHERE ok = 0 ORDER BY id DESC")
    assert last["group_id"] is None
    assert "q" * 32 not in last["token_tail"], "токен сохранён целиком"


def test_visits_page_needs_its_own_permission(client, router):
    """
    Журнал заходов закрыт отдельным правом.

    Там адреса и устройства людей, а не состояние сети. Оператору, который
    смотрит за точками, это знать незачем, и по умолчанию право не выдаётся.
    """
    _make_user(client, "nosy", ["settings.view"])

    with _as("nosy") as guest:
        assert guest.get("/logs/visits").status_code == 403

    assert client.get("/logs/visits").status_code == 200


def test_visits_page_shows_who_is_watching(client, router):
    """Открытая прямо сейчас страница видна администратору в тот же момент."""
    group_id, _ = _group_with_devices(client, router, "views-live")
    token = client.post(f"/api/groups/{group_id}/public-link",
                        json={"enabled": True}).json()["url"].rsplit("/", 1)[-1]

    with _anon() as person:
        person.get(f"/status/{token}", headers={
            "user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/126.0.0.0 Safari/537.36"})

    page = client.get("/logs/visits")
    assert page.status_code == 200
    assert "views-live" in page.text
    assert "Chrome 126, Windows" in page.text

    live = client.get("/logs/visits/live")
    assert live.status_code == 200
    assert "Chrome 126, Windows" in live.text


# ------------------------------------------ ограничение панели по адресам
def test_networks_parse_addresses_and_subnets(caplog):
    """Список сетей понимает и подсеть, и одиночный адрес."""
    from app.netguard import parse_networks

    nets = parse_networks("10.0.0.0/8, 192.168.1.5 ,, invalid ,2001:db8::/32")
    assert len(nets) == 3, "битая запись должна пропускаться, а не ломать список"
    assert str(nets[1]) == "192.168.1.5/32"
    assert "Invalid entry in network list: 'invalid'" in caplog.text


def test_panel_access_by_network():
    """Внутри разрешённой сети пускаем, снаружи нет."""
    from app.netguard import allowed, parse_networks

    nets = parse_networks("10.0.0.0/8")
    assert allowed("10.10.0.20", "", nets, [])
    assert not allowed("203.0.113.7", "", nets, [])

    # Пустой список означает «не ограничивать»
    assert allowed("203.0.113.7", "", [], [])


def test_forwarded_header_is_ignored_from_untrusted_peer():
    """
    Поддельный X-Forwarded-For не пускает внутрь.

    Заголовок может выставить кто угодно. Доверяем ему, только если запрос
    пришёл от прокси из списка доверенных. Без этой оговорки вся проверка
    обходилась бы одной строкой в curl.
    """
    from app.netguard import allowed, parse_networks

    admin = parse_networks("10.0.0.0/8")
    proxies = parse_networks("192.0.2.1")

    # Чужой адрес с подделанным заголовком
    assert not allowed("203.0.113.7", "10.0.0.1", admin, proxies)

    # Тот же заголовок, но запрос пришёл от доверенного прокси
    assert allowed("192.0.2.1", "10.0.0.1", admin, proxies)

    # Из цепочки берём ближайший к нам адрес, а не первый:
    # начало цепочки клиент может написать сам
    assert not allowed("192.0.2.1", "10.0.0.1, 203.0.113.7", admin, proxies)


def test_client_ip_follows_all_trusted_proxies_and_rejects_invalid_chains():
    from app.netguard import parse_networks, real_client_ip

    proxies = parse_networks("192.0.2.1,192.0.2.2,2001:db8::1")
    assert real_client_ip("203.0.113.7", "10.0.0.1", proxies) == "203.0.113.7"
    assert real_client_ip("192.0.2.1", "10.0.0.1, 203.0.113.7, 192.0.2.2",
                          proxies) == "203.0.113.7"
    assert real_client_ip("192.0.2.1", "2001:0db8:0000::2, 2001:db8::1",
                          proxies) == "2001:db8::2"
    assert real_client_ip("192.0.2.1", "::ffff:203.0.113.7", proxies) == "203.0.113.7"
    for value in ("192.0.2.2", "bad, 10.0.0.1", "10.0.0.1,,192.0.2.2",
                  "10.0.0.1, "):
        assert real_client_ip("192.0.2.1", value, proxies) == ""
    assert real_client_ip("127.0.0.1", "", proxies) == "127.0.0.1"


def _client_at(address):
    """Override the ASGI transport peer without relying on a Starlette version."""
    async def asgi(scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            scope = {**scope, "client": (address, 1000)}
        await app(scope, receive, send)

    return TestClient(asgi)


def test_login_rate_limit_and_audit_ignore_forged_forwarding(client, monkeypatch):
    from app import loginguard
    from app.config import settings
    from app.netguard import parse_networks

    monkeypatch.setattr(settings, "trusted_proxies", parse_networks("192.0.2.1"))
    monkeypatch.setattr(settings, "login_max_attempts", 2)
    loginguard.reset()
    try:
        guest = _client_at("203.0.113.7")
        for prefix in ("10.0.0.1", "10.0.0.2"):
            response = guest.post("/login", data={"username": "spoof-test", "password": "bad"},
                                  headers={"X-Forwarded-For": prefix}, follow_redirects=False)
            assert response.status_code == 401
        response = guest.post("/login", data={"username": "spoof-test", "password": "bad"},
                              headers={"X-Forwarded-For": "10.0.0.3"}, follow_redirects=False)
        assert response.status_code == 429
        rows = query("SELECT ip FROM audit_log WHERE username = ? ORDER BY id DESC LIMIT 2",
                     ("spoof-test",))
        assert [row["ip"] for row in rows] == ["203.0.113.7"] * 2
    finally:
        loginguard.reset()


def test_repeated_forwarded_headers_and_network_controls(client, monkeypatch):
    import httpx
    from app.config import settings
    from app.netguard import parse_networks

    monkeypatch.setattr(settings, "trusted_proxies", parse_networks("192.0.2.1,192.0.2.2"))
    monkeypatch.setattr(settings, "admin_networks", parse_networks("10.0.0.0/8"))
    monkeypatch.setattr(settings, "terminal_enabled", True)
    guest = _client_at("192.0.2.1")
    headers = [("X-Forwarded-For", "10.0.0.1"),
               ("X-Forwarded-For", "203.0.113.7, 192.0.2.2")]
    assert guest.get("/login", headers=headers).status_code == 403
    with guest.websocket_connect("/ws/terminal/1", headers=httpx.Headers(headers)) as ws:
        assert "trusted network" in ws.receive_json()["text"]
    assert guest.get("/login", headers={"X-Forwarded-For": "bad,10.0.0.1"}).status_code == 403
    with guest.websocket_connect("/ws/terminal/1",
                                 headers={"X-Forwarded-For": "10.0.0.5,192.0.2.2"}) as ws:
        assert "sign in" in ws.receive_json()["text"].lower()
    monkeypatch.setattr(settings, "admin_networks", parse_networks("192.0.2.0/24"))
    assert guest.get("/login", headers={"X-Forwarded-For": "192.0.2.2"}).status_code == 403
    with guest.websocket_connect("/ws/terminal/1",
                                 headers={"X-Forwarded-For": "192.0.2.2"}) as ws:
        assert "trusted network" in ws.receive_json()["text"]
    # A genuinely direct local request without forwarding remains usable.
    local = _client_at("127.0.0.1")
    monkeypatch.setattr(settings, "trusted_proxies", parse_networks("127.0.0.1"))
    monkeypatch.setattr(settings, "admin_networks", parse_networks("127.0.0.1"))
    assert local.get("/login").status_code == 200


def test_proxy_identity_is_shared_by_login_audit_and_visits(client, monkeypatch):
    from app import loginguard
    from app.config import settings
    from app.netguard import parse_networks

    monkeypatch.setattr(settings, "trusted_proxies", parse_networks("192.0.2.1,192.0.2.2"))
    monkeypatch.setattr(settings, "admin_networks", [])
    monkeypatch.setattr(settings, "login_max_attempts", 2)
    loginguard.reset()
    try:
        guest = _client_at("192.0.2.1")
        for spoof in ("10.0.0.1", "10.0.0.2"):
            headers = {"X-Forwarded-For": f"{spoof}, 2001:0db8::2, 192.0.2.2"}
            assert guest.post("/login", data={"username": "proxy-test", "password": "bad"},
                              headers=headers).status_code == 401
        headers = {"X-Forwarded-For": "10.0.0.3, 2001:db8::2, 192.0.2.2"}
        assert guest.post("/login", data={"username": "proxy-test", "password": "bad"},
                          headers=headers).status_code == 429
        assert query_one("SELECT ip FROM audit_log WHERE username = ? ORDER BY id DESC",
                         ("proxy-test",))["ip"] == "2001:db8::2"
        guest.get("/status/no-such-link", headers=headers)
        assert query_one("SELECT ip FROM public_views WHERE ok = 0 AND ip = ?",
                         ("2001:db8::2",))["ip"] == "2001:db8::2"
        for bad in ("", "bad,10.0.0.1", "192.0.2.2", "10.0.0.1,"):
            assert guest.post("/login", headers={"X-Forwarded-For": bad}).status_code == 400
    finally:
        loginguard.reset()


def test_trusted_proxy_https_scheme_for_redirects(client, monkeypatch):
    from app.config import settings
    from app.netguard import parse_networks

    monkeypatch.setattr(settings, "trusted_proxies", parse_networks("192.0.2.1"))
    guest = _client_at("192.0.2.1")
    response = guest.get("/login/", headers={"X-Forwarded-For": "203.0.113.7",
                                             "X-Forwarded-Proto": "https"},
                         follow_redirects=False)
    assert response.status_code == 307
    assert response.headers["location"].startswith("https://")
    untrusted = _client_at("203.0.113.7")
    response = untrusted.get("/login/", headers={"X-Forwarded-Proto": "https",
                                                 "X-Forwarded-For": "10.0.0.1"},
                             follow_redirects=False)
    assert response.headers["location"].startswith("http://")
    response = guest.get("/login/", headers=[("X-Forwarded-For", "203.0.113.7"),
                                              ("X-Forwarded-Proto", "https"),
                                              ("X-Forwarded-Proto", "http")],
                         follow_redirects=False)
    assert response.headers["location"].startswith("http://")


def test_rate_limit_through_uvicorn_without_peer_rewriting(client, monkeypatch):
    import socket
    import threading
    import httpx
    import uvicorn
    from app import loginguard
    from app.config import settings
    from app.netguard import parse_networks

    monkeypatch.setattr(settings, "trusted_proxies", parse_networks("127.0.0.1"))
    monkeypatch.setattr(settings, "admin_networks", [])
    monkeypatch.setattr(settings, "login_max_attempts", 2)
    loginguard.reset()
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    port = listener.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, proxy_headers=False, lifespan="off", log_level="error"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.01)
        assert server.started
        with httpx.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False) as guest:
            for index in range(3):
                response = guest.post("/login",
                                      data={"username": "uvicorn-test", "password": "bad"},
                                      headers={"X-Forwarded-For":
                                               f"10.0.0.{index + 1}, 203.0.113.7"})
                assert response.status_code == (401 if index < 2 else 429)
        assert query_one("SELECT ip FROM audit_log WHERE username = ? ORDER BY id DESC",
                         ("uvicorn-test",))["ip"] == "203.0.113.7"
        loginguard.reset()
        monkeypatch.setattr(settings, "trusted_proxies", [])
        with httpx.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False) as guest:
            for index in range(3):
                response = guest.post("/login",
                                      data={"username": "direct-test", "password": "bad"},
                                      headers={"X-Forwarded-For": f"10.0.0.{index + 1}"})
                assert response.status_code == (401 if index < 2 else 429)
        assert query_one("SELECT ip FROM audit_log WHERE username = ? ORDER BY id DESC",
                         ("direct-test",))["ip"] == "127.0.0.1"
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        listener.close()
        loginguard.reset()
    assert not thread.is_alive()


def test_supported_uvicorn_launchers_disable_proxy_peer_rewriting(monkeypatch):
    from pathlib import Path
    import uvicorn
    from app.main import main

    root = Path(__file__).resolve().parent.parent
    for name in ("run.sh", "run.bat", "Dockerfile", "install-ubuntu.sh",
                 "ru.tikpilot.panel.plist"):
        assert "--no-proxy-headers" in (root / name).read_text()
    calls = []
    monkeypatch.setattr(uvicorn, "run", lambda *args, **kwargs: calls.append(kwargs))
    main()
    assert calls[0]["proxy_headers"] is False


def test_public_status_path_is_always_open():
    """Публичная страница и её оформление не подпадают под ограничение."""
    from app.netguard import is_public_path

    assert is_public_path("/status/abcdef")
    assert is_public_path("/static/app.css")
    assert not is_public_path("/")
    assert not is_public_path("/login")
    assert not is_public_path("/api/jobs")
    # Похожий, но чужой адрес не должен считаться публичным
    assert not is_public_path("/statuspage")


def test_restriction_blocks_panel_but_not_status(client, router):
    """
    Целиком, через реальные запросы: снаружи открыт только лист состояния.

    Адрес клиента в тестах не настоящий, поэтому при включённом ограничении
    он не попадает ни в одну сеть — то есть ведёт себя как «снаружи».
    """
    from app.config import settings
    from app.netguard import parse_networks

    group_id, _ = _group_with_devices(client, router, "netguard")
    token = client.post(f"/api/groups/{group_id}/public-link",
                        json={"enabled": True}).json()["url"].rsplit("/", 1)[-1]

    saved = settings.admin_networks
    settings.admin_networks = parse_networks("10.0.0.0/8")
    try:
        with _anon() as outside:
            assert outside.get("/login").status_code == 403
            assert outside.get("/", follow_redirects=False).status_code == 403
            assert outside.get("/api/stats").status_code == 403

            # А ради чего всё затевалось — работает
            assert outside.get(f"/status/{token}").status_code == 200
            assert outside.get("/static/app.css").status_code == 200
    finally:
        settings.admin_networks = saved


# --------------------------------------------------------------- WireGuard
def test_wireguard_keys_are_valid_x25519():
    """
    Ключи настоящие, а не случайные 32 байта.

    Проверяем, что публичный ключ действительно выводится из приватного:
    иначе туннель просто не поднимется, а понять это можно будет только
    на живом железе.
    """
    import base64

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    from app.wireguard import generate_keypair, generate_psk

    private, public = generate_keypair()
    restored = X25519PrivateKey.from_private_bytes(base64.b64decode(private))
    derived = restored.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    assert base64.b64encode(derived).decode() == public
    assert len(base64.b64decode(generate_psk())) == 32


def test_tunnel_address_allocation():
    """Свободный адрес подбирается, занятые пропускаются."""
    from app.wireguard import next_free_tunnel_ip

    assert next_free_tunnel_ip("10.20.0.1/24", []) == "10.20.0.2"
    assert next_free_tunnel_ip("10.20.0.1/24", ["10.20.0.2/32", "10.20.0.3/32"]) == "10.20.0.4"
    # Из одного адреса выдать нечего, и это надо сказать, а не выдумать адрес
    assert next_free_tunnel_ip("10.20.0.1/32", []) is None
    assert next_free_tunnel_ip("", []) is None


def test_link_validation_catches_typical_mistakes():
    """
    Ошибки ввода ловятся до записи на роутер.

    Почти все проблемы site-to-site это опечатки, а не связь. Подсеть без
    маски, туннель /32 и особенно «вписал сюда сети своего же хаба» стоят
    потом часов поиска, почему сети не видят друг друга.
    """
    from app.wireguard import Hub, Link, validate_link

    hub = Hub(interface="wg-hub", public_key="KEY=", tunnel_address="10.20.0.1/24",
              public_host="vpn.example.com", lan_subnets=["192.168.10.0/24"])

    problems = validate_link(
        hub,
        Link(name="", tunnel_ip="10.20.0.5",
             remote_subnets=["192.168.10.0/24", "10.1.1.0"]),
        hub_networks=["192.168.10.0/24"],
        existing_names=["Кедр 73"],
    )
    text = " ".join(problems)
    assert "A link name is required" in text
    assert "overlaps the hub network" in text
    assert "Subnet has no prefix" in text

    from app import i18n
    i18n.load_catalogs()
    localized = validate_link(
        hub,
        Link(name="Devices", tunnel_ip="10.20.0.5"),
        hub_networks=[],
        existing_names=["Devices"],
        translate=lambda msgid, **params: i18n.translate(
            msgid, "it", **params),
    )
    assert localized == ["Il nome del collegamento esiste già: Devices"]

    # Корректный линк проходит без замечаний
    assert not validate_link(
        hub, Link(name="Новая точка", tunnel_ip="10.20.0.5",
                  remote_subnets=["192.168.55.0/24"]),
        hub_networks=["192.168.10.0/24"], existing_names=["Кедр 73"],
    )


def test_wireguard_link_errors_follow_the_selected_language(client, router):
    device_id = _wg_hub(client, router)
    client.get("/lang/it", follow_redirects=False)

    response = client.post("/api/wg/links", json={
        "device_id": device_id,
        "name": "",
        "tunnel_ip": "not-an-address",
    })

    assert response.status_code == 400
    error = response.json()["error"]
    assert "È richiesto il nome del collegamento" in error
    assert "L'indirizzo del tunnel dello spoke non è valido" in error
    client.get("/lang/en", follow_redirects=False)


def test_spoke_script_contains_everything_needed():
    """
    Скрипт для споука самодостаточен.

    Именно маршруты к сетям хаба чаще всего забывают: allowed-address
    в таблицу маршрутизации ничего не пишет, и туннель поднимается,
    а сети друг друга не видят.
    """
    from app.wireguard import Hub, Link, build_spoke_script, build_wg_quick_config

    hub = Hub(interface="wg-hub", public_key="HUBKEY=", listen_port=13231,
              tunnel_address="10.20.0.1/24", public_host="vpn.example.com",
              lan_subnets=["192.168.10.0/24"])
    link = Link(name="Кедр 73", tunnel_ip="10.20.0.5",
                remote_subnets=["192.168.55.0/24"],
                private_key="PRIV=", psk="PSK=")

    script = build_spoke_script(hub, link)
    assert "/interface/wireguard" in script
    assert 'private-key="PRIV="' in script
    assert "add address=10.20.0.5/24" in script
    assert "endpoint-address=vpn.example.com endpoint-port=13231" in script
    assert "10.20.0.0/24" in script and "192.168.10.0/24" in script
    # Шлюз это адрес хаба в туннеле: маршрут через имя интерфейса на стороне
    # споука не говорит роутеру, куда именно отдавать пакет
    assert "/ip/route" in script and "gateway=10.20.0.1" in script
    assert 'preshared-key="PSK="' in script

    # Без ключа скрипт остаётся шаблоном и честно об этом пишет
    template = build_spoke_script(hub, Link(name="x", tunnel_ip="10.20.0.6"))
    assert "INSERT_SPOKE_PRIVATE_KEY" in template
    assert "the spoke private key is intentionally not stored" in template

    # Тот же линк для обычного клиента
    conf = build_wg_quick_config(hub, link)
    assert "[Interface]" in conf and "Endpoint = vpn.example.com:13231" in conf


def test_config_filename_fits_what_wireguard_accepts():
    """
    Имя файла конфигурации годится в название туннеля.

    Это не украшение: и `wg-quick`, и приложения на телефоне берут имя
    туннеля из имени файла, а разрешены там только латиница, цифры
    и `_=+.-`, не длиннее пятнадцати знаков. Файл «Магазин 53.conf»
    приложение отвергнет, и человек будет искать ошибку в самой
    конфигурации, а не в имени.
    """
    import re

    from app.wireguard import WG_NAME_MAX, config_filename

    assert config_filename("NV Bufet 730") == "NV-Bufet-730.conf"
    assert config_filename("Cafe 53") == "Cafe-53.conf"
    assert config_filename("Cafe Daisy") == "Cafe-Daisy.conf"
    # Разделители подряд схлопываются
    assert config_filename("metro - Gateway") == "metro-Gateway.conf"

    # Длинное имя обрезается, и обрезок не кончается разделителем
    long_name = config_filename("Traygorodskoe - st. Yuzhanka")
    assert len(long_name) - len(".conf") <= WG_NAME_MAX
    assert not long_name.startswith("-") and "-.conf" not in long_name

    # Итог всегда проходит проверку самого WireGuard
    allowed = re.compile(r"^[A-Za-z0-9_=+.-]{1,%d}\.conf$" % WG_NAME_MAX)
    for name in ("NV Bufet 730", "Cafe 53", "Cafe Daisy", "metro - Gateway",
                 "Traygorodskoe - st. Yuzhanka", "", "..--..", "x" * 80):
        assert allowed.match(config_filename(name)), name

    # У скрипта RouterOS ограничения на длину нет
    assert config_filename("Traygorodskoe - st. Yuzhanka", ".rsc") == \
        "Traygorodskoe-st.-Yuzhanka.rsc"


def _wg_hub(client, router) -> int:
    """Устройство-хаб с сохранёнными настройками."""
    device_id = _add_device(client, router, "wg-hub-device")
    client.post("/api/wg/hub", json={
        "device_id": device_id, "interface": "wg-hub",
        "public_host": "vpn.example.com", "listen_port": 13231,
        "lan_subnets": "192.168.10.0/24",
    })
    client.post("/api/wg/tunnel-address", json={
        "device_id": device_id, "interface": "wg-hub", "address": "10.20.0.1/24",
    })
    return device_id


def test_link_creates_peer_and_routes_on_the_hub(client, router):
    """
    Создание линка заводит и пир, и маршруты.

    Маршруты здесь не украшение: без них пакет не попадёт в интерфейс
    туннеля, и связь не заработает при живом рукопожатии.
    """
    device_id = _wg_hub(client, router)

    r = client.post("/api/wg/links", json={
        "device_id": device_id, "name": "Кедр 73",
        "tunnel_ip": "10.20.0.5", "subnets": "192.168.55.0/24", "psk": True,
    })
    assert r.status_code == 200, r.text
    body = r.json()
    assert "PrivateKey" in body["config"] or "private-key" in body["script"]
    # Имена файлов для скачивания считает сервер, а не браузер: правила
    # именования тут не про удобство, а про то, что примет клиент
    assert body["conf_file"] == "73.conf" and body["rsc_file"] == "73.rsc"

    peers = [p for p in router.wg_peers if p.get("comment") == "wgpanel:Кедр 73"]
    assert len(peers) == 1
    assert peers[0]["allowed-address"] == "10.20.0.5/32,192.168.55.0/24"
    assert peers[0].get("preshared-key")

    routes = [r for r in router.ip_routes if r.get("comment") == "wgpanel:Кедр 73"]
    assert [r["dst-address"] for r in routes] == ["192.168.55.0/24"]
    # Шлюз это адрес споука в туннеле, а не имя интерфейса: через интерфейс
    # роутер сам решает, какому пиру отдать пакет, и с несколькими пирами
    # решает не так, как ожидается
    assert routes[0]["gateway"] == "10.20.0.5"


def test_private_key_is_never_stored(client, router):
    """
    Приватный ключ споука нигде не сохраняется.

    Он показывается один раз и забывается. Иначе утечка базы означала бы
    утечку всех туннелей сразу, а пользы мало: линк проще пересоздать.
    """
    from app.database import query

    device_id = _wg_hub(client, router)
    body = client.post("/api/wg/links", json={
        "device_id": device_id, "name": "Секрет", "tunnel_ip": "10.20.0.9",
        "subnets": "192.168.99.0/24",
    }).json()

    private = body["script"].split('private-key="')[1].split('"')[0]
    assert len(private) > 20

    # Ни в одной таблице этого ключа быть не должно
    for table in ("wg_hubs", "devices", "audit_log", "jobs", "job_items"):
        rows = query(f"SELECT * FROM {table}")
        assert private not in str([dict(r) for r in rows]), table

    # Перевыпуск скрипта отдаёт шаблон без ключа
    again = client.post("/api/wg/links/script", json={
        "device_id": device_id, "name": "Секрет"}).json()
    assert private not in again["script"]
    assert "INSERT_SPOKE_PRIVATE_KEY" in again["script"]


def test_deleting_a_link_touches_only_its_own_objects(client, router):
    """Удаление линка не трогает чужие пиры и маршруты."""
    device_id = _wg_hub(client, router)

    # Чужой пир, созданный руками мимо панели
    router.wg_peers.append({".id": "*777", "interface": "wg-hub",
                            "public-key": "SOMEONE=", "comment": "ручной пир"})
    routes_before = len(router.ip_routes)

    client.post("/api/wg/links", json={
        "device_id": device_id, "name": "Времянка",
        "tunnel_ip": "10.20.0.7", "subnets": "192.168.77.0/24"})

    r = client.post("/api/wg/links/delete",
                    json={"device_id": device_id, "name": "Времянка"})
    assert r.status_code == 200
    assert r.json()["peers"] == 1 and r.json()["routes"] == 1

    assert any(p[".id"] == "*777" for p in router.wg_peers), "удалили чужой пир"
    assert len(router.ip_routes) == routes_before


def test_firewall_rules_go_before_the_drop(client, router):
    """
    Правила ставятся перед запрещающим, иначе они бесполезны.

    Добавленное в конец цепочки accept после drop не сработает никогда,
    и человек будет искать причину в туннеле, а не в порядке правил.
    """
    device_id = _wg_hub(client, router)

    r = client.post("/api/wg/firewall", json={
        "device_id": device_id, "interface": "wg-hub", "listen_port": "13231"})
    assert r.status_code == 200 and r.json()["added"] == 3

    chain = [rule for rule in router.firewall if rule.get("chain") == "forward"]
    positions = {rule.get("comment"): i for i, rule in enumerate(chain)}
    drop_at = next(i for i, rule in enumerate(chain) if rule.get("action") == "drop")
    assert positions["wgpanel:fwd-in:wg-hub"] < drop_at
    assert positions["wgpanel:fwd-out:wg-hub"] < drop_at

    # Повторный вызов ничего не дублирует
    assert client.post("/api/wg/firewall", json={
        "device_id": device_id, "interface": "wg-hub",
        "listen_port": "13231"}).json()["added"] == 0


def test_wireguard_needs_permission(client, router):
    """Раздел и его операции закрыты правом wireguard.manage."""
    device_id = _wg_hub(client, router)
    _make_user(client, "nowg", ["action.check"])

    with _as("nowg") as limited:
        assert limited.get("/wireguard").status_code == 403
        assert limited.post("/api/wg/links", json={
            "device_id": device_id, "name": "Чужой",
            "tunnel_ip": "10.20.0.8"}).status_code == 403

    assert not any(p.get("comment") == "wgpanel:Чужой" for p in router.wg_peers)


def _wireguard_peer_device(client, router, name="wg-peer-device"):
    """Устройство с найденным inventory-интерфейсом и адресом WireGuard."""
    from app.database import execute

    device_id = _add_device(client, router, name)
    execute(
        "INSERT INTO device_ports (device_id,name,kind,running,disabled,updated_at) "
        "VALUES (?,?,?,1,0,datetime('now'))",
        (device_id, "wg-hub", "wireguard"),
    )
    router.ip_addresses.append({
        ".id": "*wg-peer-address", "address": "10.30.0.1/24",
        "interface": "wg-hub",
    })
    return device_id


def test_wireguard_route_validation_uses_english_source(client, router):
    from app import i18n

    i18n.load_catalogs()
    device_id = _wireguard_peer_device(client, router, "wg-validation")
    response = client.post("/api/wg/routes", json={
        "device_id": device_id, "subnet": "not-a-subnet", "gateway": "10.30.0.2",
    })
    assert response.status_code == 400
    assert response.json()["error"] == "The subnet is invalid"
    assert i18n.translate_text("The subnet is invalid", "it") == "Sottorete non valida"


def _save_peer_discovery_neighbor(device_id: int, *, identity: str = "",
                                  address: str = "", mac: str = "",
                                  platform: str = "", board: str = "",
                                  version: str = "") -> None:
    from app.database import execute, utcnow

    execute(
        "INSERT INTO device_neighbors (device_id,identity,address,mac,interface,"
        "platform,board,version,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
        (device_id, identity, address, mac, "ether2", platform, board, version, utcnow()),
    )


def test_wireguard_peer_discovery_aggregates_neighbors_from_all_managed_peers(
    client, router, request,
):
    from app.database import execute, query_one

    hub_id = _wireguard_peer_device(client, router, "wg-discovery-hub")
    parent_a = _add_device(client, router, "neighbor-parent-a")
    parent_b = _add_device(client, router, "neighbor-parent-b")
    unlinked_parent = _add_device(client, router, "neighbor-not-a-wg-peer")
    already_managed_id = _add_device(client, router, "wg-discovery-managed-neighbor")
    for device_id in (parent_a, parent_b, unlinked_parent, already_managed_id):
        original_host = query_one("SELECT host FROM devices WHERE id=?", (device_id,))["host"]
        request.addfinalizer(
            lambda device_id=device_id, host=original_host: execute(
                "UPDATE devices SET host=? WHERE id=?", (host, device_id),
            )
        )
    execute("UPDATE devices SET host=? WHERE id=?", ("10.30.0.2", parent_a))
    execute("UPDATE devices SET host=? WHERE id=?", ("10.30.0.3", parent_b))
    execute("UPDATE devices SET host=? WHERE id=?", ("10.30.0.4", unlinked_parent))
    execute("UPDATE devices SET host=? WHERE id=?", ("192.168.88.40", already_managed_id))
    execute(
        "INSERT INTO device_ports (device_id,name,kind,mac,updated_at) "
        "VALUES (?,?,?,?,datetime('now'))",
        (already_managed_id, "ether1", "ether", "64:D1:54:D4:72:D8"),
    )
    router.wg_peers.extend([
        {
            ".id": "*wg-discovery-parent-a",
            "interface": "wg-hub",
            "name": "peer-a",
            "allowed-address": "10.30.0.2/32",
            "disabled": "false",
        },
        {
            ".id": "*wg-discovery-parent-b",
            "interface": "wg-hub",
            "name": "peer-b",
            "allowed-address": "10.30.0.3/32",
            "disabled": "false",
        },
        {
            ".id": "*wg-discovery-unmanaged",
            "interface": "wg-hub",
            "name": "unmanaged-peer",
            "allowed-address": "10.30.0.99/32",
            "disabled": "false",
        },
        {
            ".id": "*wg-discovery-existing",
            "interface": "wg-hub",
            "name": "neighbor-parent-b - peer-already-created",
            "allowed-address": "10.30.0.5/32",
            "disabled": "false",
        },
    ])

    _save_peer_discovery_neighbor(
        parent_a, identity="AP-Sklad-discovery", address="192.168.88.20",
        mac="48:8F:5A:11:22:33", platform="MikroTik", board="cAP ac",
        version="7.14.3",
    )
    _save_peer_discovery_neighbor(
        parent_a, identity="AP-Sklad-discovery", address="192.168.88.21",
        mac="48-8F-5A-11-22-33", platform="MikroTik RouterOS", board="cAP ac",
    )
    _save_peer_discovery_neighbor(
        parent_a, identity="non-mikrotik-switch", address="192.168.88.30",
        platform="Cisco IOS",
    )
    _save_peer_discovery_neighbor(
        parent_a, identity="already-managed-neighbor", address="192.168.88.40",
        mac="64:D1:54:D4:72:D8", platform="MikroTik",
    )
    _save_peer_discovery_neighbor(
        parent_b, identity="AP-Cellar", address="192.168.1.50",
        mac="48:8F:5A:AA:BB:CC", platform="MikroTik", board="hAP ax2",
    )
    _save_peer_discovery_neighbor(
        parent_b, identity="peer-already-created", address="192.168.88.50",
        platform="MikroTik",
    )
    _save_peer_discovery_neighbor(
        unlinked_parent, identity="other-parent-neighbor", address="192.168.88.60",
        platform="MikroTik",
    )
    _save_peer_discovery_neighbor(
        hub_id, identity="central-hub-neighbor", address="192.168.88.70",
        platform="MikroTik",
    )

    page = client.get(f"/wireguard/peers?device_id={hub_id}&interface=wg-hub")
    assert page.status_code == 200, page.text
    assert 'id="wg-peer-discovery"' not in page.text
    assert 'href="/wireguard/peers/discovery?' in page.text
    assert not any(
        peer.get("name") == "neighbor-parent-a - AP-Sklad-discovery"
        for peer in router.wg_peers
    ), "rendering discovery must not create a peer"

    snapshot = client.get(f"/api/wg/peers?device_id={hub_id}&interface=wg-hub")
    assert snapshot.status_code == 200, snapshot.text
    groups = snapshot.json()["neighbors"]
    assert {group["source"]["name"] for group in groups} == {
        "neighbor-parent-a",
        "neighbor-parent-b",
    }
    client.get("/lang/it", follow_redirects=False)
    neighbor_page = client.get(
        f"/wireguard/peers/discovery?device_id={hub_id}&interface=wg-hub",
    )
    assert neighbor_page.status_code == 200, neighbor_page.text
    assert "AP-Sklad-discovery" in neighbor_page.text
    assert "AP-Cellar" in neighbor_page.text
    assert "already-managed-neighbor" in neighbor_page.text
    assert "non-mikrotik-switch" not in neighbor_page.text
    assert "other-parent-neighbor" not in neighbor_page.text
    assert "central-hub-neighbor" not in neighbor_page.text
    assert f'href="/devices/{already_managed_id}"' in neighbor_page.text
    assert "Già presente nell’inventario" in neighbor_page.text
    assert "peer-already-created" in neighbor_page.text
    assert "create_name=neighbor-parent-a" in neighbor_page.text

    generated = client.post("/api/wg/peers/create", json={
        "device_id": hub_id,
        "interface": "wg-hub",
        "name": "neighbor-parent-a - AP-Sklad-discovery",
    })
    assert generated.status_code == 200, generated.text
    config = generated.json()["peer"]["config"]
    assert "PrivateKey = " in config
    assert "Address = 10.30.0.6/32" in config
    assert "AllowedIPs = 10.30.0.0/24" in config
    assert "192.168.88.20" not in config
    client.get("/lang/ru", follow_redirects=False)


@pytest.mark.parametrize(
    ("hide_known", "only_known"),
    [(None, False), ("0", False), ("1", False), ("1", True)],
)
def test_wireguard_peer_discovery_page_lists_known_and_new_neighbors(
    client, router, hide_known, only_known,
):
    from app.database import execute

    hub_id = _wireguard_peer_device(client, router, "wg-discovery-dedicated-page")
    parent_id = _add_device(client, router, "discovery-parent")
    known_only_parent_id = _add_device(client, router, "discovery-known-only-parent")
    known_id = _add_device(client, router, "inventory-known-neighbor")
    execute("UPDATE devices SET host=? WHERE id=?", ("10.30.0.220", parent_id))
    execute("UPDATE devices SET host=? WHERE id=?", ("10.30.0.221", known_only_parent_id))
    execute(
        "UPDATE devices SET identity=? WHERE id=?",
        ("already-known-router", known_id),
    )
    execute(
        "INSERT INTO device_ports (device_id,name,kind,mac,updated_at) "
        "VALUES (?,?,?,?,datetime('now'))",
        (known_id, "ether1", "ether", "64:D1:54:D4:72:D8"),
    )
    router.wg_peers.append({
        ".id": "*wg-discovery-parent",
        "interface": "wg-hub",
        "name": "peer-parent",
        "allowed-address": "10.30.0.220/32",
        "disabled": "false",
    })
    router.wg_peers.append({
        ".id": "*wg-discovery-known-only-parent",
        "interface": "wg-hub",
        "name": "peer-known-only-parent",
        "allowed-address": "10.30.0.221/32",
        "disabled": "false",
    })
    _save_peer_discovery_neighbor(
        known_only_parent_id,
        identity="already-known-router",
        address="192.168.1.20",
        mac="64:D1:54:D4:72:D8",
        platform="MikroTik",
    )
    _save_peer_discovery_neighbor(
        parent_id,
        identity="already-known-router",
        address="192.168.1.20",
        mac="64:D1:54:D4:72:D8",
        platform="MikroTik",
    )
    if not only_known:
        _save_peer_discovery_neighbor(
            parent_id,
            identity="new-router",
            address="192.168.1.21",
            mac="64:D1:54:D4:72:D9",
            platform="MikroTik",
        )

    client.get("/lang/it", follow_redirects=False)
    response = client.get(
        f"/wireguard/peers/discovery?device_id={hub_id}&interface=wg-hub"
        + (f"&hide_known={hide_known}" if hide_known is not None else ""),
    )

    assert response.status_code == 200, response.text
    checkbox = re.search(r'<input\b[^>]*name="hide_known"[^>]*>', response.text)
    assert checkbox is not None
    assert ("checked" in checkbox.group()) == (hide_known == "1")
    assert "Nascondi i device già presenti nell’inventario" in response.text
    assert ("already-known-router" in response.text) == (hide_known != "1")
    assert (f'href="/devices/{known_id}"' in response.text) == (hide_known != "1")
    assert ("Già presente nell’inventario" in response.text) == (hide_known != "1")
    assert ("discovery-known-only-parent</strong>" in response.text) == (hide_known != "1")
    assert ("new-router" in response.text) == (not only_known)
    assert ("discovery-parent</strong>" in response.text) == (not only_known)
    assert "porta 13231" in response.text
    assert ("create_name=" in response.text) == (not only_known)
    assert ("wg-peer-discovery-count" in response.text) == (not only_known)
    if hide_known == "1":
        assert f'{0 if only_known else 1} vicini' in response.text
        assert "0 già nell'inventario" in unescape(response.text)
    if only_known:
        assert "Nessun vicino MikroTik da mostrare con il filtro attivo." in response.text
    execute("UPDATE devices SET host=? WHERE id=?", ("127.0.0.1", parent_id))
    execute("UPDATE devices SET host=? WHERE id=?", ("127.0.0.1", known_only_parent_id))
    execute("UPDATE devices SET identity=? WHERE id=?", ("", known_id))
    client.get("/lang/ru", follow_redirects=False)


@pytest.mark.parametrize("hide_duplicates", [None, "0", "1"])
@pytest.mark.parametrize("hide_known", [False, True])
def test_wireguard_peer_discovery_can_hide_duplicates_across_parents(
    client, router, hide_duplicates, hide_known,
):
    from app.database import execute

    hub_id = _wireguard_peer_device(client, router, "wg-discovery-duplicates-hub")
    known_id = _add_device(client, router, "known-duplicate-ap")
    execute(
        "INSERT INTO device_ports (device_id,name,kind,mac,updated_at) "
        "VALUES (?,?,?,?,datetime('now'))",
        (known_id, "ether1", "ether", "02:11:22:33:44:56"),
    )
    parent_ids = []
    for index, suffix in enumerate(("a", "b", "c")):
        parent_id = _add_device(client, router, f"dedup-parent-{suffix}")
        parent_ids.append(parent_id)
        address = f"10.30.0.{230 + index}"
        execute("UPDATE devices SET host=? WHERE id=?", (address, parent_id))
        router.wg_peers.append({
            ".id": f"*dedup-parent-{suffix}",
            "interface": "wg-hub",
            "name": f"dedup-peer-{suffix}",
            "allowed-address": f"{address}/32",
            "disabled": "false",
        })
        _save_peer_discovery_neighbor(
            parent_id, identity="duplicate-ap", address="192.168.77.10",
            mac="02:11:22:33:44:55" if index == 0 else "02-11-22-33-44-55",
            platform="MikroTik",
        )
        _save_peer_discovery_neighbor(
            parent_id, identity="known-duplicate-ap", address="192.168.77.11",
            mac="02:11:22:33:44:56", platform="MikroTik",
        )
        if suffix != "c":
            _save_peer_discovery_neighbor(
                parent_id, identity=f"unique-ap-{suffix}", address="192.168.77.12",
                mac=f"02:11:22:33:45:{index:02X}", platform="MikroTik",
            )

    try:
        client.get("/lang/it", follow_redirects=False)
        url = f"/wireguard/peers/discovery?device_id={hub_id}&interface=wg-hub"
        if hide_duplicates is not None:
            url += f"&hide_duplicates={hide_duplicates}"
        if hide_known:
            url += "&hide_known=1"
        response = client.get(url)
        assert response.status_code == 200, response.text
        checkbox = re.search(r'<input\b[^>]*name="hide_duplicates"[^>]*>', response.text)
        assert checkbox is not None
        deduplicated = hide_duplicates == "1"
        assert ("checked" in checkbox.group()) == deduplicated
        assert "Nascondi i duplicati" in response.text
        occurrences = 1 if deduplicated else 3
        assert response.text.count(">duplicate-ap</strong>") == occurrences
        assert response.text.count(">known-duplicate-ap</strong>") == (
            0 if hide_known else occurrences
        )
        assert ">unique-ap-a</strong>" in response.text
        assert ">unique-ap-b</strong>" in response.text
        assert ("dedup-parent-c</strong>" in response.text) == (not deduplicated)
        count = occurrences * (1 if hide_known else 2) + 2
        assert f"{count} vicini" in response.text
        assert response.text.count(f'href="/devices/{known_id}"') == (
            0 if hide_known else occurrences
        )
    finally:
        for parent_id in parent_ids:
            execute("UPDATE devices SET host=? WHERE id=?", ("127.0.0.1", parent_id))
        execute("UPDATE devices SET name=? WHERE id=?", (f"dedup-inventory-{known_id}", known_id))
        client.get("/lang/ru", follow_redirects=False)


@pytest.mark.parametrize(
    ("first", "second", "expected_count"),
    [
        ({"identity": "ap-a", "mac": "02:11:22:AA:BB:CC"},
         {"identity": "ap-renamed", "mac": "02-11-22-aa-bb-cc"}, 1),
        ({"identity": "shared-name", "mac": "02:11:22:AA:BB:CC"},
         {"identity": "shared-name", "mac": "02:11:22:AA:BB:DD"}, 2),
        ({"identity": "AP-no-mac", "mac": ""},
         {"identity": " ap-NO-mac ", "mac": ""}, 2),
        ({"identity": "same-name", "mac": "invalid"},
         {"identity": "same-name", "mac": ""}, 2),
        ({"identity": "ap-a", "mac": ""},
         {"identity": "ap-b", "mac": ""}, 2),
        ({"identity": "", "mac": ""},
         {"identity": "", "mac": ""}, 2),
    ],
)
def test_wireguard_peer_discovery_duplicate_matching(first, second, expected_count):
    from copy import deepcopy
    from app.routes.wireguard_peers import _filter_discovered_neighbors

    groups = [
        {"source": {"id": index}, "neighbors": [{
            **neighbor, "ip": f"192.168.88.{index + 1}", "already_known": False,
        }]}
        for index, neighbor in enumerate((first, second))
    ]
    original = deepcopy(groups)
    filtered = _filter_discovered_neighbors(
        groups, hide_known=False, hide_duplicates=True,
    )
    assert sum(len(group["neighbors"]) for group in filtered) == expected_count
    assert filtered[0]["source"]["id"] == 0
    assert groups == original


def test_wireguard_peer_discovery_shows_known_neighbor_without_create_action(
    client, router,
):
    from app.database import execute

    hub_id = _wireguard_peer_device(client, router, "wg-discovery-hub")
    parent_id = _add_device(client, router, "Vitucci Michele")
    inventory_device_id = _add_device(client, router, "access-point-inventory-label")
    execute("UPDATE devices SET host=? WHERE id=?", ("10.30.0.2", parent_id))
    execute(
        "UPDATE devices SET host=? WHERE id=?",
        ("10.30.0.3", inventory_device_id),
    )
    execute(
        "INSERT INTO device_ports (device_id,name,kind,mac,updated_at) "
        "VALUES (?,?,?,?,datetime('now'))",
        (inventory_device_id, "ether1", "ether", "64:D1:54:D4:72:D8"),
    )
    router.wg_peers.extend([
        {
            ".id": "*wg-discovery-parent",
            "interface": "wg-hub",
            "name": "peer-parent",
            "allowed-address": "10.30.0.2/32",
            "disabled": "false",
        },
        {
            ".id": "*wg-discovery-managed-neighbor",
            "interface": "wg-hub",
            "name": "Vitucci Michele - ACCESSPOINT_230",
            "allowed-address": "10.30.0.3/32",
            "disabled": "false",
        },
    ])

    _save_peer_discovery_neighbor(
        parent_id,
        identity="ACCESSPOINT_230",
        address="192.168.1.230",
        mac="64:D1:54:D4:72:D8",
        platform="MikroTik",
        board="RB951Ui-2HnD",
        version="7.24.7",
    )
    _save_peer_discovery_neighbor(
        parent_id,
        identity="AP-ancora-nuovo",
        address="192.168.1.231",
        mac="64:D1:54:D4:72:D9",
        platform="MikroTik",
    )

    response = client.get(f"/api/wg/peers?device_id={hub_id}&interface=wg-hub")

    assert response.status_code == 200, response.text
    groups = response.json()["neighbors"]
    discovered_neighbors = {
        neighbor["identity"]: neighbor
        for group in groups
        for neighbor in group["neighbors"]
    }
    assert discovered_neighbors["ACCESSPOINT_230"]["already_known"] is True
    assert {
        "id": inventory_device_id,
        "name": "access-point-inventory-label",
    } in discovered_neighbors["ACCESSPOINT_230"]["known_devices"]
    assert discovered_neighbors["AP-ancora-nuovo"]["already_known"] is False
    client.get("/lang/it", follow_redirects=False)
    page = client.get(
        f"/wireguard/peers/discovery?device_id={hub_id}&interface=wg-hub",
    )
    assert page.status_code == 200, page.text
    assert "ACCESSPOINT_230" in page.text
    assert f'href="/devices/{inventory_device_id}"' in page.text
    assert "AP-ancora-nuovo" in page.text
    assert "create_name=" not in page.text.split("ACCESSPOINT_230", 1)[1].split("</tr>", 1)[0]
    execute("UPDATE devices SET host=? WHERE id=?", ("127.0.0.1", parent_id))
    execute("UPDATE devices SET host=? WHERE id=?", ("127.0.0.1", inventory_device_id))
    client.get("/lang/ru", follow_redirects=False)


def test_wireguard_peer_discovery_inventory_matching_uses_only_mac(client, router):
    from app.database import execute, query_one

    hub_id = _wireguard_peer_device(client, router, "wg-discovery-mac-only-hub")
    parent_id = _add_device(client, router, "mac-only-parent")
    inventory_by_name_ip = _add_device(client, router, "same-neighbor")
    inventory_by_mac = _add_device(client, router, "different-inventory-label")
    inventory_without_mac_match = _add_device(client, router, "no-mac-neighbor")
    match_mac = (
        f"02:FA:CE:{(hub_id >> 16) & 0xFF:02X}:"
        f"{(hub_id >> 8) & 0xFF:02X}:{hub_id & 0xFF:02X}"
    )
    mismatch_mac = f"02:FA:CF:{(hub_id >> 8) & 0xFF:02X}:{hub_id & 0xFF:02X}:01"
    inventory_ids = (
        inventory_by_name_ip, inventory_by_mac, inventory_without_mac_match,
    )
    originals = {
        device_id: dict(query_one(
            "SELECT host,identity FROM devices WHERE id=?", (device_id,),
        ))
        for device_id in inventory_ids
    }
    execute("UPDATE devices SET host=? WHERE id=?", ("10.30.0.2", parent_id))
    execute(
        "UPDATE devices SET host=?,identity=? WHERE id=?",
        ("192.168.9.10", "same-neighbor", inventory_by_name_ip),
    )
    execute(
        "UPDATE devices SET host=? WHERE id=?",
        ("10.99.0.8", inventory_by_mac),
    )
    execute(
        "UPDATE devices SET host=?,identity=? WHERE id=?",
        ("192.168.9.11", "no-mac-neighbor", inventory_without_mac_match),
    )
    execute(
        "INSERT INTO device_ports (device_id,name,kind,mac,updated_at) "
        "VALUES (?,?,?,?,datetime('now'))",
        (inventory_by_name_ip, "ether1", "ether", mismatch_mac),
    )
    execute(
        "INSERT INTO device_ports (device_id,name,kind,mac,updated_at) "
        "VALUES (?,?,?,?,datetime('now'))",
        (inventory_by_mac, "ether1", "ether", match_mac),
    )
    execute(
        "INSERT INTO device_ports (device_id,name,kind,mac,updated_at) "
        "VALUES (?,?,?,?,datetime('now'))",
        (inventory_without_mac_match, "ether1", "ether", mismatch_mac),
    )
    router.wg_peers.append({
        ".id": "*mac-only-parent", "interface": "wg-hub",
        "name": "mac-only-parent-peer", "allowed-address": "10.30.0.2/32",
        "disabled": "false",
    })
    _save_peer_discovery_neighbor(
        parent_id, identity="same-neighbor", address="192.168.9.10",
        mac=match_mac, platform="MikroTik",
    )
    _save_peer_discovery_neighbor(
        parent_id, identity="no-mac-neighbor", address="192.168.9.11",
        platform="MikroTik",
    )

    try:
        response = client.get(f"/api/wg/peers?device_id={hub_id}&interface=wg-hub")

        assert response.status_code == 200, response.text
        neighbors = {
            neighbor["identity"]: neighbor
            for group in response.json()["neighbors"]
            for neighbor in group["neighbors"]
        }
        assert neighbors["same-neighbor"]["known_devices"] == [{
            "id": inventory_by_mac, "name": "different-inventory-label",
        }]
        assert neighbors["no-mac-neighbor"]["known_devices"] == []
        assert neighbors["no-mac-neighbor"]["already_known"] is False
    finally:
        for device_id, original in originals.items():
            execute(
                "UPDATE devices SET host=?,identity=? WHERE id=?",
                (original["host"], original["identity"], device_id),
            )
        execute("UPDATE devices SET host=? WHERE id=?", ("127.0.0.1", parent_id))


def test_wireguard_peer_client_page_is_separate_and_uses_inventory(client, router):
    device_id = _wireguard_peer_device(client, router)
    router.wg_peers.append({
        ".id": "*wg-client-1", "interface": "wg-hub", "name": "Telefono",
        "allowed-address": "10.30.0.2/32", "last-handshake": "30s",
        "rx": "1024", "tx": "2048", "disabled": "false",
    })

    response = client.get(f"/wireguard/peers?device_id={device_id}")

    assert response.status_code == 200, response.text
    assert "Peer client" in response.text
    assert "Telefono" in response.text
    assert "10.30.0.2" in response.text
    assert "No endpoint is saved for client peers" in response.text
    assert "Collegamenti" not in response.text
    # La pagina site-to-site resta inalterata e raggiungibile.
    assert client.get("/wireguard").status_code == 200


def test_wireguard_peer_client_page_uses_selected_locale(client, router):
    device_id = _wireguard_peer_device(client, router, "wg-peer-page-locale")

    client.get("/lang/en", follow_redirects=False)
    english = client.get(f"/wireguard/peers?device_id={device_id}&interface=wg-hub").text
    assert "Manage WireGuard client peers separately from site-to-site links." in english
    assert "Create peer" in english
    assert "Endpoint settings" in english
    assert "Gestione dei peer client" not in english
    assert "Client configuration" in english
    assert "This configuration contains a private key" in english
    assert "Copy" in english
    assert "Download" in english
    assert "Configurazione client" not in english

    client.get("/lang/it", follow_redirects=False)
    italian = client.get(f"/wireguard/peers?device_id={device_id}&interface=wg-hub").text
    assert "Gestione dei peer client WireGuard, separata dai collegamenti site-to-site." in italian
    assert "Crea peer" in italian
    assert "Impostazioni EndPoint" in italian
    assert "Configurazione client" in italian
    assert "Questa configurazione contiene una chiave privata" in italian
    assert "Copia" in italian
    assert "Scarica" in italian
    assert "Manage client peers separately from site-to-site links." not in italian
    client.get("/lang/ru", follow_redirects=False)






def test_wireguard_peer_create_action_is_in_page_header_and_uses_modal(client, router):
    device_id = _wireguard_peer_device(client, router, "wg-peer-create-modal")
    client.get("/lang/en", follow_redirects=False)

    page = client.get(f"/wireguard/peers?device_id={device_id}&interface=wg-hub").text

    assert 'id="wg-peer-create-open"' in page
    assert 'data-peer-open-create' in page
    assert '<span class="wg-peer-create-plus" aria-hidden="true">+</span>' in page
    assert 'id="wg-peer-create-modal"' in page
    assert 'href="/wireguard/peers/discovery?' in page
    modal = page.split('id="wg-peer-create-modal"', 1)[1].split(
        'id="wg-peer-rename-modal"', 1,
    )[0]
    assert 'id="wg-peer-create-form"' in modal
    assert 'id="wg-peer-name"' in modal
    assert 'id="wg-peer-psk"' not in modal
    assert "A free IP is assigned automatically" in modal
    assert 'class="btn active" type="button" data-export-format="rsc"' in page
    assert 'data-export-format="rsc"\n                            aria-pressed="true"' in page
    assert 'data-export-format="conf"\n                            aria-pressed="false"' in page
    prefilled = client.get(
        f"/wireguard/peers?device_id={device_id}&interface=wg-hub"
        "&create_name=Ester%20Fonte%20-%20AP%20App.%20Ospiti",
    )
    assert prefilled.status_code == 200, prefilled.text
    assert 'value="Ester Fonte - AP App. Ospiti"' in prefilled.text
    script = client.get("/static/wireguard_peers.js").text
    assert "root.getElementById('wg-peer-name').value.trim()" in script
    assert "psk:" not in script


def test_wireguard_peer_search_filter_is_preserved_after_create_and_rename(client):
    script = client.get("/static/wireguard_peers.js").text
    create = script.split("async function createPeer", 1)[1].split(
        "root.getElementById('wg-peer-create-form')", 1,
    )[0]
    rename = script.split("root.getElementById('wg-peer-rename-form').addEventListener", 1)[1].split(
        "root.getElementById('wg-peer-search').addEventListener", 1,
    )[0]

    assert "wg-peer-search" not in create
    assert "wg-peer-search" not in rename


def test_wireguard_peer_actions_use_icon_controls_with_tooltips_and_labels(client):
    script = client.get("/static/wireguard_peers.js").text

    for action, label in (
        ("rename", "renameLabel"),
        ("toggle", "toggleLabel"),
        ("regenerate", "regenerateLabel"),
        ("delete", "deleteLabel"),
    ):
        assert f'data-peer-action="{action}"' in script
        assert f'aria-label="${{escapeHtml({label})}}" title="${{escapeHtml({label})}}"' in script
    for icon in ("rename", "pause", "play", "regenerate", "delete"):
        assert f"{icon}:" in script
    assert '<svg aria-hidden="true"' in script


def test_wireguard_peer_export_modal_copies_the_active_format_on_open(client):
    script = client.get("/static/wireguard_peers.js").text
    show_export = script.split("function showExport", 1)[1].split(
        "function renderExport", 1,
    )[0]

    assert "copyActiveExport();" in show_export
    assert "exportFormat === 'conf' ? exportData.config : exportData.script" in script
    assert "showCopyFeedback(error.message, true)" in script


def test_wireguard_peer_connection_badge_requires_recent_handshake():
    from app.routes.wireguard_peers import _peer_row

    connected = _peer_row({".id": "*1", "interface": "wg0", "name": "online",
                           "last-handshake": "30s", "disabled": "false"})
    assert connected["connected"]
    assert connected["connection_status"] == "connected"
    assert connected["handshake"] == "30s"
    idle = _peer_row({".id": "*2", "interface": "wg0", "name": "idle",
                      "last-handshake": "6m", "disabled": "false"})
    assert not idle["connected"]
    assert idle["handshake"] == ""
    assert not _peer_row({".id": "*3", "interface": "wg0", "name": "never",
                          "disabled": "false"})["connected"]
    disabled = _peer_row({".id": "*4", "interface": "wg0", "name": "disabled",
                          "last-handshake": "2s", "disabled": "true"})
    assert not disabled["connected"]
    assert disabled["connection_status"] == "disabled"
    assert disabled["handshake"] == ""


def test_wireguard_peer_row_exposes_psk_presence_without_exposing_the_key():
    from app.routes.wireguard_peers import _peer_row

    secret = "sensitive-preshared-key"
    with_psk = _peer_row({
        ".id": "*psk", "interface": "wg0", "name": "protected",
        "preshared-key": secret,
    })
    without_psk = _peer_row({
        ".id": "*plain", "interface": "wg0", "name": "legacy",
    })

    assert with_psk["uses_psk"] is True
    assert without_psk["uses_psk"] is False
    assert "preshared-key" not in with_psk
    assert secret not in str(with_psk)


def test_wireguard_peer_table_places_psk_shield_in_the_status_badge(client):
    script = client.get("/static/wireguard_peers.js").text

    assert "peer.uses_psk" in script
    assert "const pskIndicator = peer.uses_psk" in script
    assert "wg-peer-psk-indicator" in script
    assert script.count("${pskIndicator}") == 3
    assert "wg-peer-psk-badge" not in script


def test_wireguard_peer_table_exposes_state_and_traffic_sort_controls(client, router):
    device_id = _wireguard_peer_device(client, router, "wg-peer-sort")

    response = client.get(f"/wireguard/peers?device_id={device_id}")

    assert response.status_code == 200
    assert 'data-sort="status"' in response.text
    assert 'data-sort="traffic"' in response.text
    assert 'data-sort="endpoint"' in response.text
    assert 'id="wg-peer-count"' in response.text
    assert "Client search" in response.text
    assert "Abilitato" not in response.text
    assert 'id="wg-peer-copy-feedback"' in response.text
    assert 'aria-live="polite"' in response.text

def test_wireguard_client_script_includes_server_management_address():
    from app.wireguard_clients import build_routeros_script

    script = build_routeros_script(
        client_ip="10.30.0.5", prefix=24, private_key="PRIVATE=",
        server_public_key="SERVER=", server_endpoint="vpn.example.com:13231",
        allowed_ips=["10.30.0.0/24"], server_ip="3.0.0.1",
        interface_name="Wireguard-Resnovae", preshared_key="SHARED=",
    )

    assert 'add name="wireguard-resnovae"' in script
    assert 'interface="wireguard-resnovae"' in script
    assert 'add address="10.30.0.5/24" network="10.30.0.0"' in script
    assert "/ip/firewall/address-list\nadd address=3.0.0.1 list=MANAGEMENT" in script
    peer_command = next(line for line in script.splitlines()
                        if line.startswith("add interface=") and "public-key=" in line)
    assert 'preshared-key="SHARED="' in peer_command
    assert 'preshared-key="SHARED="' not in script.split("/ip/firewall/address-list")[1]


def test_wireguard_public_endpoint_accepts_host_or_ip_with_optional_port():
    import pytest

    from app.wireguard_clients import resolve_public_endpoint

    assert resolve_public_endpoint("mailserver.resnovae.it:13231", 51820) == (
        "mailserver.resnovae.it:13231")
    assert resolve_public_endpoint("mailserver.resnovae.it", 13231) == (
        "mailserver.resnovae.it:13231")
    assert resolve_public_endpoint("203.0.113.10:13231", 51820) == "203.0.113.10:13231"
    assert resolve_public_endpoint("2001:db8::1", 13231) == "[2001:db8::1]:13231"
    assert resolve_public_endpoint("[2001:db8::1]:51820", 13231) == "[2001:db8::1]:51820"
    with pytest.raises(ValueError):
        resolve_public_endpoint("vpn.example.com:70000", 13231)
    with pytest.raises(ValueError):
        resolve_public_endpoint("https://vpn.example.com", 13231)


def test_wireguard_peer_settings_persist_per_interface_and_render_controls(client, router):
    from app.database import query_one

    device_id = _wireguard_peer_device(client, router, "wg-peer-settings")
    client.get("/lang/ru", follow_redirects=False)
    router.wg_interfaces.append({
        ".id": "*11", "name": "wg-hub-2", "listen-port": "51820",
        "public-key": "OTHERHUBPUBLICKEY00000000000000000000000000000=",
        "running": "true",
    })
    router.ip_addresses.append({
        ".id": "*wg-peer-address-2", "address": "10.31.0.1/24",
        "interface": "wg-hub-2",
    })

    saved = client.post("/api/wg/peers/settings", json={
        "device_id": device_id,
        "interface": "wg-hub",
        "public_endpoint": "mailserver.resnovae.it",
    })

    assert saved.status_code == 200, saved.text
    assert saved.json()["settings"] == {"public_endpoint": "mailserver.resnovae.it"}
    row = query_one(
        "SELECT * FROM wg_peer_settings WHERE device_id=? AND interface=?",
        (device_id, "wg-hub"),
    )
    assert tuple(row) == (device_id, "wg-hub", "mailserver.resnovae.it", row["updated_at"])
    assert set(row.keys()) == {"device_id", "interface", "public_endpoint", "updated_at"}

    page = client.get(f"/wireguard/peers?device_id={device_id}&interface=wg-hub").text
    assert 'value="mailserver.resnovae.it"' in page
    assert "DNAT" not in page
    assert 'id="wg-peer-endpoint-form"' in page
    assert 'id="wg-peer-dnat-form"' not in page
    assert '<details class="panel wg-peer-endpoint-settings">' in page
    assert '<details class="panel wg-peer-endpoint-settings" open' not in page
    assert "Endpoint settings" in page
    endpoint_settings = page.split(
        '<details class="panel wg-peer-endpoint-settings">', 1,
    )[1].split("</details>", 1)[0]
    summary = endpoint_settings.split("</summary>", 1)[0]
    endpoint_body = endpoint_settings.split(
        '<div class="wg-peer-endpoint-settings-body">', 1,
    )[1]
    assert 'id="wg-peer-endpoint-form"' in endpoint_settings
    assert 'href="/wireguard/peers/discovery?' not in summary
    assert 'href="/wireguard/peers/discovery?' in endpoint_body
    assert '<h2>wg-peer-settings <span class="h2-extra muted">' not in page
    endpoint_row = page.split('<div class="wg-peer-endpoint-row">', 1)[1].split("</div>", 1)[0]
    assert "Save endpoint" in endpoint_row
    assert "Save endpoint" in page

    other_saved = client.post("/api/wg/peers/settings", json={
        "device_id": device_id,
        "interface": "wg-hub-2",
        "public_endpoint": "other.example.net:51821",
    })
    assert other_saved.status_code == 200, other_saved.text
    other = query_one(
        "SELECT * FROM wg_peer_settings WHERE device_id=? AND interface=?",
        (device_id, "wg-hub-2"),
    )
    assert other["public_endpoint"] == "other.example.net:51821"

    created = client.post("/api/wg/peers/create", json={
        "device_id": device_id, "interface": "wg-hub", "name": "Endpoint test",
    })
    assert created.status_code == 200, created.text
    assert "Endpoint = mailserver.resnovae.it:13231" in created.json()["peer"]["config"]


def test_wireguard_peer_snapshot_and_table_have_no_dnat_data(client, router):
    device_id = _wireguard_peer_device(client, router, "wg-peer-no-dnat")
    router.wg_peers.append({
        ".id": "*peer-no-dnat", "interface": "wg-hub", "name": "Router client",
        "allowed-address": "10.30.7.24/32", "disabled": "false",
    })

    saved = client.post("/api/wg/peers/settings", json={
        "device_id": device_id, "interface": "wg-hub",
        "public_endpoint": "vpn.example.net",
        "dnat_base": 30000, "dnat_multiplier": 1000,
    })
    assert saved.status_code == 200, saved.text
    assert saved.json()["settings"] == {"public_endpoint": "vpn.example.net"}

    page = client.get(f"/wireguard/peers?device_id={device_id}&interface=wg-hub").text
    assert "DNAT" not in page
    assert 'data-sort="dnat"' not in page
    assert '"dnat_port"' not in page

    snapshot = client.get(f"/api/wg/peers?device_id={device_id}&interface=wg-hub")
    assert snapshot.status_code == 200
    assert "dnat_port" not in snapshot.json()["peers"][0]


def test_peer_client_legacy_endpoint_is_a_warned_unsaved_fallback(client, router):
    from app.database import execute

    device_id = _wireguard_peer_device(client, router, "wg-peer-legacy-endpoint")
    execute(
        "INSERT INTO wg_hubs (device_id,interface,public_host,lan_subnets,listen_port,updated_at) "
        "VALUES (?,?,?,?,?,datetime('now'))",
        (device_id, "wg-hub", "site.example.net", "", 51820),
    )

    page = client.get(f"/wireguard/peers?device_id={device_id}&interface=wg-hub").text

    assert "site.example.net:13231" in page
    assert 'name="public_endpoint" type="text"' in page
    assert 'value="site.example.net"' not in page
    assert "No endpoint is saved for client peers" in page


def test_peer_client_page_has_no_dnat_copy_or_help_text(client, router):
    device_id = _wireguard_peer_device(client, router, "wg-peer-no-dnat-translation")
    client.get("/lang/it", follow_redirects=False)

    page = client.get(f"/wireguard/peers?device_id={device_id}&interface=wg-hub").text

    assert 'lang="it"' in page
    assert "Impostazioni EndPoint" in page
    assert "DNAT" not in page
    assert "Copia la porta" not in page
    script = client.get("/static/wireguard_peers.js").text
    assert "wg-peer-dnat-form" not in script
    assert "dnat_port" not in script
    client.get("/lang/en", follow_redirects=False)


def test_wireguard_peer_settings_validate_input_and_permission_scope(client, router):
    device_id = _wireguard_peer_device(client, router, "wg-peer-settings-scope")
    _make_user(client, "peer-settings-denied", ["wireguard.manage"])

    with _as("peer-settings-denied") as denied:
        response = denied.post("/api/wg/peers/settings", json={
            "device_id": device_id, "interface": "wg-hub",
            "public_endpoint": "vpn.example.com",
        })
        assert response.status_code == 403

    _make_user(client, "peer-settings-outside", ["wireguard.peers.manage"],
               scope_all=False, devices=[])
    with _as("peer-settings-outside") as out_of_scope:
        response = out_of_scope.post("/api/wg/peers/settings", json={
            "device_id": device_id, "interface": "wg-hub",
            "public_endpoint": "vpn.example.com",
        })
        assert response.status_code == 403

    for payload in (
        {"public_endpoint": "vpn.example.com:70000"},
        {"dnat_base": 30000, "dnat_multiplier": 1000},
    ):
        response = client.post("/api/wg/peers/settings", json={
            "device_id": device_id, "interface": "wg-hub", **payload,
        })
        assert response.status_code == 400, response.text

    response = client.post("/api/wg/peers/settings", json={
        "device_id": device_id, "interface": "not-active",
        "public_endpoint": "vpn.example.com",
    })
    assert response.status_code == 400

    client.get("/lang/en", follow_redirects=False)
    invalid_endpoint = client.post("/api/wg/peers/settings", json={
        "device_id": device_id, "interface": "wg-hub",
        "public_endpoint": "vpn.example.com:70000",
    })
    assert invalid_endpoint.json()["error"] == "Invalid public endpoint or port."
    client.get("/lang/ru", follow_redirects=False)


def test_wireguard_peer_endpoint_settings_update(client, router):
    from app.database import query_one

    device_id = _wireguard_peer_device(client, router, "wg-peer-settings-partial")
    initial = client.post("/api/wg/peers/settings", json={
        "device_id": device_id, "interface": "wg-hub",
        "public_endpoint": "vpn.example.com:13231",
    })
    assert initial.status_code == 200, initial.text

    endpoint_update = client.post("/api/wg/peers/settings", json={
        "device_id": device_id, "interface": "wg-hub",
        "public_endpoint": "new-vpn.example.com",
    })
    assert endpoint_update.status_code == 200, endpoint_update.text
    row = query_one(
        "SELECT * FROM wg_peer_settings WHERE device_id=? AND interface=?",
        (device_id, "wg-hub"),
    )
    assert row["public_endpoint"] == "new-vpn.example.com"
    page = client.get(f"/wireguard/peers?device_id={device_id}&interface=wg-hub").text
    assert "DNAT" not in page


def test_wireguard_peer_page_remembers_last_device_for_each_user(client, router):
    from app.database import execute

    first_id = _wireguard_peer_device(client, router, "wg-peer-recent-first")
    second_id = _wireguard_peer_device(client, router, "wg-peer-recent-second")

    selected = client.get(f"/wireguard/peers?device_id={first_id}")
    assert selected.status_code == 200

    reopened = client.get("/wireguard/peers")
    assert f'<option value="{first_id}" selected>' in reopened.text
    assert f'<option value="{second_id}" selected>' not in reopened.text

    cleared = client.get("/wireguard/peers?device_id=0")
    assert cleared.status_code == 200
    reopened = client.get("/wireguard/peers")
    assert f'<option value="{first_id}" selected>' not in reopened.text

    limited_user_id = _make_user(
        client, "wg-peer-recent-limited", ["wireguard.peers.manage"],
        scope_all=False, devices=[second_id],
    )
    execute(
        "INSERT INTO wg_peer_user_preferences (user_id,device_id,updated_at) "
        "VALUES (?,?,datetime('now'))", (limited_user_id, first_id),
    )
    with _as("wg-peer-recent-limited") as limited:
        scoped_page = limited.get("/wireguard/peers")
        assert scoped_page.status_code == 200
        assert f'<option value="{first_id}" selected>' not in scoped_page.text
        assert f'<option value="{second_id}" selected>' not in scoped_page.text

        limited.get(f"/wireguard/peers?device_id={second_id}")
        scoped_reopened = limited.get("/wireguard/peers")
        assert f'<option value="{second_id}" selected>' in scoped_reopened.text


def test_wireguard_peer_page_defaults_to_interface_with_saved_endpoint(client, router):
    from app.database import execute

    device_id = _wireguard_peer_device(client, router, "wg-peer-endpoint-interface-default")
    router.wg_interfaces.append({
        ".id": "*12", "name": "wg-hub-2", "listen-port": "51821",
        "public-key": "OTHERHUBPUBLICKEY00000000000000000000000000000=",
        "running": "true",
    })
    router.ip_addresses.append({
        ".id": "*wg-peer-address-2", "address": "10.31.0.1/24",
        "interface": "wg-hub-2",
    })
    execute(
        "INSERT INTO device_ports (device_id,name,kind,running,disabled,updated_at) "
        "VALUES (?,?,?,?,?,datetime('now'))",
        (device_id, "wg-hub-2", "wireguard", 1, 0),
    )
    saved = client.post("/api/wg/peers/settings", json={
        "device_id": device_id, "interface": "wg-hub-2",
        "public_endpoint": "hub2.example.net",
    })
    assert saved.status_code == 200, saved.text
    endpoint_only = client.post("/api/wg/peers/settings", json={
        "device_id": device_id, "interface": "wg-hub",
        "public_endpoint": "hub.example.net",
    })
    assert endpoint_only.status_code == 200, endpoint_only.text
    execute(
        "UPDATE wg_peer_settings SET updated_at='9999-01-01T00:00:00Z' "
        "WHERE device_id=? AND interface='wg-hub-2'", (device_id,),
    )

    page = client.get(f"/wireguard/peers?device_id={device_id}")

    assert page.status_code == 200
    assert f'<option value="{device_id}" selected>' in page.text
    assert '<option value="wg-hub-2" selected>' in page.text
    assert "DNAT" not in page.text
    assert 'value="hub2.example.net"' in page.text
    reopened = client.get("/wireguard/peers")
    assert f'<option value="{device_id}" selected>' in reopened.text
    assert '<option value="wg-hub-2" selected>' in reopened.text


def test_wireguard_peer_rows_link_managed_devices_by_normalized_ip(client, router):
    import json

    from app.database import execute

    hub_id = _wireguard_peer_device(client, router, "wg-peer-ip-match-hub")
    managed_id = _add_device(client, router, "managed-v6-client")
    execute("UPDATE devices SET host=? WHERE id=?", ("2001:0db8:0:0::2", managed_id))
    router.wg_peers.extend([
        {".id": "*managed-client", "interface": "wg-hub", "name": "Managed client",
         "allowed-address": "2001:db8::2/128", "disabled": "false"},
        {".id": "*unmanaged-client", "interface": "wg-hub", "name": "New client",
         "allowed-address": "2001:db8::3/128", "disabled": "false"},
    ])

    snapshot = client.get(f"/api/wg/peers?device_id={hub_id}&interface=wg-hub")

    assert snapshot.status_code == 200, snapshot.text
    peers = {peer["id"]: peer for peer in snapshot.json()["peers"]}
    assert peers["*managed-client"]["managed_devices"] == [{
        "id": managed_id, "name": "managed-v6-client",
    }]
    assert peers["*unmanaged-client"]["managed_devices"] == []
    assert "username" not in str(snapshot.json())

    page = client.get(f"/wireguard/peers?device_id={hub_id}&interface=wg-hub").text
    initial = page.split('id="wg-peer-initial">', 1)[1].split("</script>", 1)[0]
    page_peers = {peer["id"]: peer for peer in json.loads(initial)}
    assert page_peers["*managed-client"]["managed_devices"] == peers["*managed-client"]["managed_devices"]
    script = client.get("/static/wireguard_peers.js").text
    assert 'href="/devices/${Number(managedDevice.id)}"' in script
    assert 'href="/devices?add_name=' in script
    assert 'class="wg-peer-name-link"' in script
    assert "wg-peer-add-device" in script
    assert "wg-peer-fleet-cell" not in script


def test_wireguard_peer_page_does_not_match_devices_outside_user_scope(client, router):
    from app.database import execute

    hub_id = _wireguard_peer_device(client, router, "wg-peer-ip-scope-hub")
    managed_id = _add_device(client, router, "private-managed-client")
    execute("UPDATE devices SET host=? WHERE id=?", ("10.30.0.2", managed_id))
    router.wg_peers.append({
        ".id": "*private-client", "interface": "wg-hub", "name": "Private client",
        "allowed-address": "10.30.0.2/32", "disabled": "false",
    })
    _make_user(client, "wg-peer-narrow", ["wireguard.peers.manage"],
               scope_all=False, devices=[hub_id])

    with _as("wg-peer-narrow") as limited:
        snapshot = limited.get(f"/api/wg/peers?device_id={hub_id}&interface=wg-hub")

    assert snapshot.status_code == 200, snapshot.text
    peer = next(item for item in snapshot.json()["peers"] if item["id"] == "*private-client")
    assert peer["managed_devices"] == []
    execute("UPDATE devices SET host=? WHERE id=?", ("127.0.0.1", managed_id))


def test_device_add_link_prefills_existing_device_form(client):
    import json

    page = client.get("/devices?add_name=New%20client&add_host=2001%3Adb8%3A%3A3")

    assert page.status_code == 200
    payload = page.text.split('id="device-prefill">', 1)[1].split("</script>", 1)[0]
    assert json.loads(payload) == {"host": "2001:db8::3", "name": "New client"}
    script = client.get("/static/app.js").text
    assert "device-prefill" in script
    assert "$('#device-form [name=host]').value = values.host || '';" in script


def test_wireguard_peer_add_link_requires_device_edit_permission(client, router):
    device_id = _wireguard_peer_device(client, router, "wg-peer-no-device-add")
    _make_user(client, "wg-peer-no-device-edit", ["wireguard.peers.manage"])

    with _as("wg-peer-no-device-edit") as limited:
        page = limited.get(f"/wireguard/peers?device_id={device_id}")

    assert page.status_code == 200
    assert 'data-can-add-device="false"' in page.text


def test_wireguard_peer_router_selector_excludes_inactive_interfaces(client, router):
    from app.database import execute

    _wireguard_peer_device(client, router, "wg-peer-selector-active")
    disabled_id = _add_device(client, router, "wg-peer-selector-disabled")
    stopped_id = _add_device(client, router, "wg-peer-selector-stopped")
    execute(
        "INSERT INTO device_ports (device_id,name,kind,running,disabled,updated_at) "
        "VALUES (?,?,?,1,1,datetime('now'))",
        (disabled_id, "wg-disabled", "wireguard"),
    )
    execute(
        "INSERT INTO device_ports (device_id,name,kind,running,disabled,updated_at) "
        "VALUES (?,?,?,0,0,datetime('now'))",
        (stopped_id, "wg-stopped", "wireguard"),
    )

    page = client.get("/wireguard/peers").text

    assert "wg-peer-selector-active" in page
    assert "wg-peer-selector-disabled" not in page
    assert "wg-peer-selector-stopped" not in page


def test_wireguard_peer_client_create_returns_ephemeral_client_exports(client, router):
    device_id = _wireguard_peer_device(client, router, "wg-peer-create")
    router.wg_interfaces[0]["name"] = "Wireguard-ResNovae"
    router.ip_addresses[-1]["interface"] = "Wireguard-ResNovae"

    response = client.post("/api/wg/peers/create", json={
        "device_id": device_id, "interface": "Wireguard-ResNovae", "name": "Telefono",
    })

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["peer"]["ip"] == "10.30.0.2"
    assert "PrivateKey = " in body["peer"]["config"]
    assert "PresharedKey = " in body["peer"]["config"]
    assert "/interface/wireguard/peers" in body["peer"]["script"]
    assert "preshared-key=" in body["peer"]["script"]
    assert 'add name="wireguard-resnovae"' in body["peer"]["script"]
    assert 'network="10.30.0.0" interface="wireguard-resnovae"' in body["peer"]["script"]
    assert body["peer"]["script"].count('interface="wireguard-resnovae"') == 2
    assert "/ip/firewall/address-list\nadd address=10.30.0.1 list=MANAGEMENT" in body["peer"]["script"]
    assert body["peer"]["qr"].startswith("<svg")
    peer = next(p for p in router.wg_peers if p.get("name") == "Telefono")
    assert peer["interface"] == "Wireguard-ResNovae"
    assert peer["allowed-address"] == "10.30.0.2/32"
    assert peer["public-key"]
    assert peer["preshared-key"]


def test_wireguard_peer_client_psk_is_generated_exported_and_not_exposed_in_list_or_database(
    client, router,
):
    import base64

    from app.database import query

    device_id = _wireguard_peer_device(client, router, "wg-peer-psk")
    response = client.post("/api/wg/peers/create", json={
        "device_id": device_id, "interface": "wg-hub", "name": "PSK client",
    })

    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    peer = next(p for p in router.wg_peers if p.get("name") == "PSK client")
    psk = peer["preshared-key"]
    assert len(base64.b64decode(psk, validate=True)) == 32

    exports = response.json()["peer"]
    assert f"PresharedKey = {psk}" in exports["config"]
    assert f'preshared-key="{psk}"' in exports["script"]
    assert exports["qr"].startswith("<svg")

    snapshot = client.get(
        f"/api/wg/peers?device_id={device_id}&interface=wg-hub",
    )
    assert snapshot.status_code == 200
    assert psk not in snapshot.text
    for table in ("devices", "audit_log", "jobs", "job_items"):
        assert psk not in str([dict(row) for row in query(f"SELECT * FROM {table}")]), table


def test_wireguard_peer_client_psk_is_preserved_when_regenerating_client_key(client, router):
    device_id = _wireguard_peer_device(client, router, "wg-peer-psk-regenerate")
    router.wg_interfaces[0]["name"] = "Wireguard-ResNovae"
    router.ip_addresses[-1]["interface"] = "Wireguard-ResNovae"
    created = client.post("/api/wg/peers/create", json={
        "device_id": device_id, "interface": "Wireguard-ResNovae",
        "name": "Rotating PSK client",
        "psk": True,
    })
    assert created.status_code == 200, created.text
    peer = next(p for p in router.wg_peers if p.get("name") == "Rotating PSK client")
    psk = peer["preshared-key"]

    regenerated = client.post("/api/wg/peers/regenerate", json={
        "device_id": device_id, "interface": "Wireguard-ResNovae", "id": peer[".id"],
    })

    assert regenerated.status_code == 200, regenerated.text
    assert f"PresharedKey = {psk}" in regenerated.json()["peer"]["config"]
    assert f'preshared-key="{psk}"' in regenerated.json()["peer"]["script"]
    assert 'add name="wireguard-resnovae"' in regenerated.json()["peer"]["script"]
    assert peer["preshared-key"] == psk


def _wireguard_m2m_token(client, device_id, interface="wg-hub",
                         scopes=None):
    from app.wireguard_api_tokens import create_token

    return create_token(
        label="API test",
        device_id=device_id,
        interface=interface,
        scopes=scopes or {
            "check_peer", "create_peer", "regenerate_peer",
            "delete_peer", "toggle_peer",
        },
        expires_days=30,
        created_by="admin",
    )


def test_wireguard_m2m_matches_manager_peer_lifecycle_contract(client, router):
    device_id = _wireguard_peer_device(client, router, "wg-m2m-contract")
    token = _wireguard_m2m_token(client, device_id)
    headers = {"Authorization": f"Bearer {token}"}
    url = "https://testserver/src/public-api.php"

    created = client.post(
        f"{url}?action=create_peer",
        headers=headers,
        json={"name": "M2M client"},
    )

    assert created.status_code == 200, created.text
    body = created.json()
    assert body["success"] is True
    peer_data = body["peer"]
    assert set(peer_data) >= {
        ".id", "name", "ip", "public_key", "private_key", "config", "script",
    }
    assert peer_data["name"] == "M2M client"
    assert peer_data["ip"] == "10.30.0.2"
    assert "server" not in peer_data
    assert "server_key" not in peer_data
    assert "PresharedKey = " in peer_data["config"]
    assert "preshared-key=" in peer_data["script"]
    assert "preshared_key" not in peer_data
    assert created.headers["cache-control"] == "no-store"
    old_private = peer_data["private_key"]
    old_psk = re.search(r"^PresharedKey = (.+)$", peer_data["config"], re.MULTILINE).group(1)

    checked = client.get(
        f"{url}?action=check_peer&name=M2M%20client",
        headers=headers,
    )
    assert checked.status_code == 200, checked.text
    assert checked.json() == {
        "success": True, "exists": True,
        "peer": {"name": "M2M client", "ip": "10.30.0.2"},
    }
    missing_peer = client.get(
        f"{url}?action=check_peer&name=not-present",
        headers=headers,
    )
    assert missing_peer.json() == {
        "success": True, "exists": False, "peer": None,
    }

    duplicate = client.post(
        f"{url}?action=create_peer",
        headers=headers,
        json={"name": "m2m CLIENT"},
    )
    assert duplicate.status_code == 200
    assert duplicate.json()["success"] is False
    assert "already exists" in duplicate.json()["error"]

    regenerated = client.post(
        f"{url}?action=regenerate_peer",
        headers=headers,
        json={"name": "M2M client"},
    )
    assert regenerated.status_code == 200, regenerated.text
    replacement = regenerated.json()["peer"]
    new_psk = re.search(
        r"^PresharedKey = (.+)$", replacement["config"], re.MULTILINE,
    ).group(1)
    assert replacement["ip"] == peer_data["ip"]
    assert replacement["private_key"] != old_private
    assert new_psk != old_psk

    toggled = client.post(
        f"{url}?action=toggle_peer",
        headers=headers,
        json={"name": "M2M client", "disabled": True},
    )
    assert toggled.status_code == 200, toggled.text
    assert toggled.json() == {
        "success": True,
        "peer": {"name": "M2M client", "ip": "10.30.0.2", "disabled": True},
    }

    reactivated = client.post(
        f"{url}?action=toggle_peer",
        headers=headers,
        json={"name": "M2M client", "disabled": "off"},
    )
    assert reactivated.status_code == 200, reactivated.text
    assert reactivated.json()["peer"]["disabled"] is False

    deleted = client.post(
        f"{url}?action=delete_peer",
        headers=headers,
        json={"name": "M2M client"},
    )
    assert deleted.status_code == 200, deleted.text
    assert deleted.json() == {
        "success": True,
        "deleted": {"name": "M2M client", "ip": "10.30.0.2"},
    }
    missing_delete = client.post(
        f"{url}?action=delete_peer",
        headers=headers,
        json={"name": "M2M client"},
    )
    assert missing_delete.status_code == 200
    assert missing_delete.json() == {
        "success": False,
        "error": "A peer with name 'M2M client' was not found.",
    }


def test_wireguard_m2m_requires_bearer_and_rejects_server_selector(client, router):
    device_id = _wireguard_peer_device(client, router, "wg-m2m-auth")
    token = _wireguard_m2m_token(client, device_id)
    url = "https://testserver/src/public-api.php"

    plain_http = client.post("/src/public-api.php?action=create_peer",
                             json={"name": "No token"})
    assert plain_http.status_code == 426
    assert plain_http.json() == {"success": False, "error": "HTTPS is required."}

    missing = client.post(f"{url}?action=create_peer", json={"name": "No token"})
    assert missing.status_code == 401
    assert missing.json() == {"success": False, "error": "Unauthorized"}

    invalid = client.get(
        f"{url}?action=check_peer&name=Nope",
        headers={"Authorization": "Bearer invalid-token"},
    )
    assert invalid.status_code == 401
    assert invalid.json() == {"success": False, "error": "Unauthorized"}

    server_parameter = client.post(
        f"{url}?action=create_peer&server=not-configured",
        headers={"Authorization": f"Bearer {token}"},
        json={"name": "No fallback"},
    )
    assert server_parameter.status_code == 400
    assert server_parameter.json() == {
        "success": False,
        "error": "The server parameter is not supported; this token targets one router interface.",
    }
    server_in_body = client.post(
        f"{url}?action=create_peer",
        headers={"Authorization": f"Bearer {token}"},
        json={"name": "No fallback", "server": "not-configured"},
    )
    assert server_in_body.status_code == 400
    assert server_in_body.json() == server_parameter.json()
    assert not any(peer.get("name") == "No fallback" for peer in router.wg_peers)

    malformed = client.post(
        f"{url}?action=create_peer",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        content="{",
    )
    assert malformed.status_code == 200
    assert malformed.json() == {"success": False, "error": "Invalid JSON body"}

    invalid_toggle = client.post(
        f"{url}?action=toggle_peer",
        headers={"Authorization": f"Bearer {token}"},
        json={"name": "unknown", "disabled": "yes"},
    )
    assert invalid_toggle.status_code == 400
    assert invalid_toggle.json() == {
        "success": False, "error": "Invalid disabled value.",
    }
    control_name = client.post(
        f"{url}?action=create_peer",
        headers={"Authorization": f"Bearer {token}"},
        json={"name": "bad\nname"},
    )
    assert control_name.status_code == 200
    assert control_name.json() == {
        "success": False,
        "error": "Peer name contains unsupported control characters.",
    }


def test_wireguard_m2m_is_not_rewritten_by_screenshot_mode(client, router):
    device_id = _wireguard_peer_device(client, router, "wg-m2m-demo")
    token = _wireguard_m2m_token(client, device_id)
    client.post("/demo/on", data={"next": "/settings"}, follow_redirects=False)
    try:
        response = client.post(
            "https://testserver/src/public-api.php?action=create_peer",
            headers={"Authorization": f"Bearer {token}"},
            json={"name": "Demo-safe peer"},
        )
        assert response.status_code == 200, response.text
        peer = response.json()["peer"]
        assert f"PrivateKey = {peer['private_key']}" in peer["config"]
        assert peer["private_key"] not in str(router.wg_peers)
    finally:
        client.post("/demo/off", data={"next": "/settings"}, follow_redirects=False)


def test_wireguard_api_tokens_are_one_time_hashed_scoped_and_revocable(client, router):
    import hashlib

    from app.database import query, query_one

    device_id = _wireguard_peer_device(client, router, "wg-m2m-token-admin")
    target = f"{device_id}:wg-hub"
    plain_page = client.get("/settings/wireguard-api-tokens")
    assert plain_page.status_code == 200
    page = client.get("https://testserver/settings/wireguard-api-tokens")
    assert page.status_code == 200
    assert re.search(
        r'<input id="wg-api-label" name="label" type="text"', page.text,
    )
    assert 'name="server_key"' not in page.text
    assert "Server key" not in page.text

    plain_http = client.post("/settings/wireguard-api-tokens", data={
        "label": "insecure issuance",
        "target": target,
        "expires_days": "30",
        "scopes": ["create_peer"],
    })
    assert plain_http.status_code == 426
    assert query_one(
        "SELECT id FROM wg_api_tokens WHERE label=?", ("insecure issuance",),
    ) is None

    created = client.post("https://testserver/settings/wireguard-api-tokens", data={
        "label": "customer automation",
        "target": target,
        "expires_days": "30",
        "scopes": ["check_peer", "create_peer"],
    })

    assert created.status_code == 200, created.text
    assert created.headers["cache-control"] == "no-store"
    match = re.search(
        r'id="fresh-wg-api-token"[^>]*value="([^"]+)"', created.text,
    )
    assert match is not None
    raw_token = match.group(1)
    row = query_one(
        "SELECT token_hash,token_prefix,scopes FROM wg_api_tokens WHERE label=?",
        ("customer automation",),
    )
    assert row["token_hash"] == hashlib.sha256(raw_token.encode()).hexdigest()
    assert raw_token not in str(dict(row))
    assert row["token_prefix"] == raw_token[:13]
    assert set(row["scopes"].split(",")) == {"check_peer", "create_peer"}
    assert raw_token not in str([
        dict(entry) for entry in query("SELECT * FROM audit_log")
    ])

    listing = client.get("https://testserver/settings/wireguard-api-tokens")
    assert listing.status_code == 200
    assert raw_token not in listing.text
    plain_listing = client.get("/settings/wireguard-api-tokens")
    assert plain_listing.status_code == 200
    assert raw_token not in plain_listing.text
    assert "Optional server key" not in listing.text
    assert row["token_prefix"] in listing.text

    denied_action = client.post(
        "https://testserver/src/public-api.php?action=delete_peer",
        headers={"Authorization": f"Bearer {raw_token}"},
        json={"name": "anything"},
    )
    assert denied_action.status_code == 403
    assert denied_action.json() == {
        "success": False, "error": "Insufficient permissions",
    }

    _make_user(client, "wg-token-manager", ["settings.view"])
    with _as("wg-token-manager") as limited:
        assert limited.get(
            "https://testserver/settings/wireguard-api-tokens",
        ).status_code == 403
        assert limited.post("https://testserver/settings/wireguard-api-tokens", data={
            "label": "not allowed",
            "target": target,
            "expires_days": "30",
            "scopes": ["create_peer"],
        }).status_code == 403

    token_id = query_one(
        "SELECT id FROM wg_api_tokens WHERE label=?",
        ("customer automation",),
    )["id"]
    revoked = client.post(
        f"https://testserver/settings/wireguard-api-tokens/{token_id}/revoke",
    )
    assert revoked.status_code == 200, revoked.text
    rejected = client.get(
        "https://testserver/src/public-api.php?action=check_peer&name=anything",
        headers={"Authorization": f"Bearer {raw_token}"},
    )
    assert rejected.status_code == 401
    assert rejected.json() == {"success": False, "error": "Unauthorized"}

    from app.wireguard_api_tokens import create_token

    expired_token = create_token(
        label="expired automation",
        device_id=device_id,
        interface="wg-hub",
        scopes={"check_peer"},
        expires_days=30,
        created_by="admin",
    )
    token_id = query_one(
        "SELECT id FROM wg_api_tokens WHERE label=?",
        ("expired automation",),
    )["id"]
    from app.database import execute

    execute(
        "UPDATE wg_api_tokens SET expires_at='2000-01-01 00:00:00' WHERE id=?",
        (token_id,),
    )
    expired = client.get(
        "https://testserver/src/public-api.php?action=check_peer&name=anything",
        headers={"Authorization": f"Bearer {expired_token}"},
    )
    assert expired.status_code == 401
    assert expired.json() == {"success": False, "error": "Unauthorized"}


def test_wireguard_api_token_can_have_no_expiration(client, router):
    from app.database import query_one

    device_id = _wireguard_peer_device(client, router, "wg-m2m-no-expiry")
    response = client.post("https://testserver/settings/wireguard-api-tokens", data={
        "label": "long-lived integration",
        "target": f"{device_id}:wg-hub",
        "expires_days": "never",
        "scopes": ["check_peer"],
    })

    assert response.status_code == 200, response.text
    assert 'value="never"' in response.text
    match = re.search(
        r'id="fresh-wg-api-token"[^>]*value="([^"]+)"', response.text,
    )
    assert match is not None
    raw_token = match.group(1)
    row = query_one(
        "SELECT expires_at FROM wg_api_tokens WHERE label=?",
        ("long-lived integration",),
    )
    assert row["expires_at"] is None

    checked = client.get(
        "https://testserver/src/public-api.php?action=check_peer&name=not-present",
        headers={"Authorization": f"Bearer {raw_token}"},
    )
    assert checked.status_code == 200, checked.text
    assert checked.json() == {
        "success": True, "exists": False, "peer": None,
    }


def test_wireguard_peer_client_psk_cannot_be_disabled(client, router):
    device_id = _wireguard_peer_device(client, router, "wg-peer-psk-invalid")

    response = client.post("/api/wg/peers/create", json={
        "device_id": device_id, "interface": "wg-hub", "name": "Invalid PSK",
        "psk": False,
    })

    assert response.status_code == 400
    assert not any(p.get("name") == "Invalid PSK" for p in router.wg_peers)


def test_wireguard_peer_ip_allocation_skips_every_local_interface_address(client, router):
    device_id = _wireguard_peer_device(client, router, "wg-peer-address-pool")
    router.ip_addresses.append({
        ".id": "*wg-peer-address-reserved", "address": "10.30.0.2/24",
        "interface": "wg-hub",
    })

    response = client.post("/api/wg/peers/create", json={
        "device_id": device_id, "interface": "wg-hub", "name": "Pool test",
    })

    assert response.status_code == 200, response.text
    assert response.json()["peer"]["ip"] == "10.30.0.3"


def test_wireguard_peer_ip_allocation_skips_inventory_host_addresses(client, router, request):
    from app.database import execute, query_one

    device_id = _wireguard_peer_device(client, router, "wg-peer-inventory-address")
    existing_device_id = _add_device(client, router, "old-peer-device")
    original_host = query_one(
        "SELECT host FROM devices WHERE id=?", (existing_device_id,),
    )["host"]
    request.addfinalizer(lambda: execute(
        "UPDATE devices SET host=? WHERE id=?", (original_host, existing_device_id),
    ))
    execute("UPDATE devices SET host=? WHERE id=?", ("10.30.0.2", existing_device_id))

    response = client.post("/api/wg/peers/create", json={
        "device_id": device_id, "interface": "wg-hub", "name": "new-peer",
    })

    assert response.status_code == 200, response.text
    assert response.json()["peer"]["ip"] == "10.30.0.3"


def test_wireguard_peer_client_has_independent_permission_and_respects_scope(client, router):
    device_id = _wireguard_peer_device(client, router, "wg-peer-permission")
    _make_user(client, "onlylinks", ["wireguard.manage"])

    with _as("onlylinks") as limited:
        assert limited.get(f"/wireguard/peers?device_id={device_id}").status_code == 403
        assert limited.get(
            f"/wireguard/peers/discovery?device_id={device_id}",
        ).status_code == 403
        assert limited.post("/api/wg/peers/create", json={
            "device_id": device_id, "interface": "wg-hub", "name": "Nope",
        }).status_code == 403

    _make_user(client, "peeroperator", ["wireguard.peers.manage"],
               scope_all=False, devices=[])
    with _as("peeroperator") as out_of_scope:
        assert out_of_scope.get(f"/wireguard/peers?device_id={device_id}").status_code == 403
        assert out_of_scope.get(
            f"/wireguard/peers/discovery?device_id={device_id}",
        ).status_code == 403


def test_wireguard_peer_client_private_key_is_not_persisted(client, router):
    from app.database import query

    device_id = _wireguard_peer_device(client, router, "wg-peer-secret")
    response = client.post("/api/wg/peers/create", json={
        "device_id": device_id, "interface": "wg-hub", "name": "Secret client",
    })
    assert response.status_code == 200, response.text
    private = response.json()["peer"]["config"].split("PrivateKey = ", 1)[1].splitlines()[0]

    for table in ("devices", "audit_log", "jobs", "job_items"):
        assert private not in str([dict(row) for row in query(f"SELECT * FROM {table}")]), table


def test_wireguard_peer_client_lifecycle_is_limited_to_selected_interface(client, router):
    device_id = _wireguard_peer_device(client, router, "wg-peer-lifecycle")
    router.wg_peers.extend([
        {".id": "*wg-managed", "interface": "wg-hub", "name": "Tablet",
         "allowed-address": "10.30.0.8/32", "public-key": "OLDKEY=", "disabled": "false"},
        {".id": "*wg-other", "interface": "wg-other", "name": "Non toccare",
         "allowed-address": "10.31.0.8/32", "public-key": "OTHERKEY=", "disabled": "false"},
    ])

    rename = client.post("/api/wg/peers/rename", json={
        "device_id": device_id, "interface": "wg-hub", "id": "*wg-managed",
        "name": "Tablet nuova",
    })
    assert rename.status_code == 200, rename.text
    assert next(p for p in router.wg_peers if p[".id"] == "*wg-managed")["name"] == "Tablet nuova"

    wrong_interface = client.post("/api/wg/peers/delete", json={
        "device_id": device_id, "interface": "wg-hub", "id": "*wg-other",
    })
    assert wrong_interface.status_code == 404
    assert any(p[".id"] == "*wg-other" for p in router.wg_peers)

    disabled = client.post("/api/wg/peers/toggle", json={
        "device_id": device_id, "interface": "wg-hub", "id": "*wg-managed",
        "disabled": True,
    })
    assert disabled.status_code == 200, disabled.text
    assert next(p for p in router.wg_peers if p[".id"] == "*wg-managed")["disabled"] == "yes"

    rotated = client.post("/api/wg/peers/regenerate", json={
        "device_id": device_id, "interface": "wg-hub", "id": "*wg-managed",
    })
    assert rotated.status_code == 200, rotated.text
    body = rotated.json()["peer"]
    updated = next(p for p in router.wg_peers if p[".id"] == "*wg-managed")
    assert updated["public-key"] != "OLDKEY="
    assert "PrivateKey = " in body["config"]
    assert "PresharedKey = " in body["config"]
    assert updated["preshared-key"]

    deleted = client.post("/api/wg/peers/delete", json={
        "device_id": device_id, "interface": "wg-hub", "id": "*wg-managed",
    })
    assert deleted.status_code == 200, deleted.text
    assert not any(p[".id"] == "*wg-managed" for p in router.wg_peers)
    assert any(p[".id"] == "*wg-other" for p in router.wg_peers)


def test_wireguard_peer_client_creation_requires_router_derived_config(client, router):
    device_id = _add_device(client, router, "wg-peer-incomplete")
    router.wg_interfaces[0]["public-key"] = ""
    router.ip_addresses.append({
        ".id": "*wg-peer-address-missing", "address": "10.40.0.1/24",
        "interface": "wg-hub",
    })
    from app.database import execute

    execute(
        "INSERT INTO device_ports (device_id,name,kind,running,disabled,updated_at) "
        "VALUES (?,?,?,1,0,datetime('now'))",
        (device_id, "wg-hub", "wireguard"),
    )

    response = client.post("/api/wg/peers/create", json={
        "device_id": device_id, "interface": "wg-hub", "name": "No config",
    })

    assert response.status_code == 400
    assert not any(p.get("name") == "No config" for p in router.wg_peers)


def test_foreign_routes_are_not_deletable(client, router):
    """Маршрут без метки панели удалить нельзя: он чужой."""
    device_id = _wg_hub(client, router)
    router.ip_routes.append({".id": "*555", "dst-address": "172.16.0.0/12",
                             "gateway": "ether1", "comment": "важный маршрут"})

    r = client.post("/api/wg/routes/delete", json={"device_id": device_id, "id": "*555"})
    assert r.status_code == 403
    assert any(x[".id"] == "*555" for x in router.ip_routes)




def test_hub_settings_are_read_from_the_router(client, router):
    """
    Раздел сам подтягивает интерфейс, туннельный адрес и сети хаба.

    Всё это уже есть на роутере, и спрашивать его об этом дешевле, чем
    заставлять человека переписывать в поля то, что панель видит сама.
    Раньше до первого сохранения раздел выглядел пустым, хотя туннель
    работал.
    """
    device_id = _add_device(client, router, "wg-fresh")

    router.ip_addresses += [
        # Туннель: должен попасть в своё поле и не попасть в список LAN
        {".id": "*20", "address": "10.20.0.1/24", "interface": "wg-hub"},
        {".id": "*21", "address": "192.168.10.1/24", "interface": "bridge"},
        # Выключенный адрес и одиночный /32 сетями хаба не считаются
        {".id": "*22", "address": "192.168.99.1/24", "interface": "ether5",
         "disabled": "true"},
        {".id": "*23", "address": "203.0.113.7/32", "interface": "ether2"},
    ]

    page = client.get(f"/wireguard?device_id={device_id}").text

    assert 'value="10.20.0.1/24"' in page, "туннельный адрес не прочитан"
    assert "192.168.10.0/24" in page, "сеть хаба не определена"
    assert "10.0.0.0/24" in page, "вторая сеть хаба не определена"
    assert "192.168.99.0/24" not in page, "выключенный адрес попал в LAN"
    assert "203.0.113.7" not in page, "одиночный /32 попал в LAN"
    # Интерфейс выбран сам, хотя ничего ещё не сохранено
    assert re.search(r'value="wg-hub"\s+selected', page), "интерфейс не выбран сам"
    # А раз туннель прочитан, есть и первый свободный адрес для споука
    assert 'value="10.20.0.2"' in page


def test_free_address_skips_the_ones_already_given_out(client, router):
    """
    Свободный адрес ищется с учётом уже выданных.

    `allowed-address` приходит одной строкой «10.8.0.5/32,192.168.5.0/24»,
    и разбор её целиком не удавался. Занятых адресов будто не было вовсе,
    и панель раз за разом предлагала второй адрес подсети, выданный ещё
    первому споуку.
    """
    from app.wireguard import next_free_tunnel_ip

    taken = [f"10.8.0.{n}/32,192.168.{n}.0/24" for n in range(2, 56)]
    assert next_free_tunnel_ip("10.8.0.1/24", taken) == "10.8.0.56"

    # Сети дальней стороны на раздачу туннельных адресов не влияют
    assert next_free_tunnel_ip("10.8.0.1/24", ["10.8.0.0/24"]) == "10.8.0.2"

    # То же самое через страницу: пиры уже занимают адреса
    device_id = _wg_hub(client, router)
    for n in (2, 3, 4):
        router.wg_peers.append({
            ".id": f"*3{n}", "interface": "wg-hub", "public-key": f"KEY{n}=",
            "allowed-address": f"10.20.0.{n}/32,192.168.{n}.0/24",
            "comment": f"wgpanel:точка {n}",
        })
    assert 'value="10.20.0.5"' in client.get(f"/wireguard?device_id={device_id}").text


def test_old_routes_are_switched_to_tunnel_gateways(client, router):
    """
    Маршруты через имя интерфейса переводятся на туннельные адреса.

    Чужое при этом не трогается: правильный маршрут остаётся как есть,
    маршрут без метки панели тоже.
    """
    device_id = _wg_hub(client, router)
    client.post("/api/wg/links", json={
        "device_id": device_id, "name": "Старая точка",
        "tunnel_ip": "10.20.0.43", "subnets": "192.168.43.0/24"})

    # Так маршрут выглядел раньше
    old = next(r for r in router.ip_routes if r.get("comment") == "wgpanel:Старая точка")
    old["gateway"] = "wg-hub"
    router.ip_routes.append({".id": "*888", "dst-address": "172.20.0.0/16",
                             "gateway": "wg-hub", "comment": "чужой маршрут"})

    r = client.post("/api/wg/routes/fix-gateways", json={"device_id": device_id})
    assert r.status_code == 200 and r.json()["fixed"] == 1

    assert old["gateway"] == "10.20.0.43"
    foreign = next(x for x in router.ip_routes if x[".id"] == "*888")
    assert foreign["gateway"] == "wg-hub", "тронули чужой маршрут"

    # Повторный вызов ничего не меняет
    assert client.post("/api/wg/routes/fix-gateways",
                       json={"device_id": device_id}).json()["fixed"] == 0


def test_handshake_column_sorts_by_age(client, router):
    """
    Рукопожатие сортируется по возрасту, а не по надписи.

    Как текст «45s» больше «1m30s», поэтому колонка с ключом сортировки
    из самой строки показывала бы обратный порядок. Отсутствие связи
    уходит в конец: это не «связь самая свежая».
    """
    from app.routes.wireguard import NO_HANDSHAKE, _links
    from app.wireguard import duration_seconds

    assert duration_seconds("45s") == 45
    assert duration_seconds("1m30s") == 90
    assert duration_seconds("2h3m10s") == 7390
    assert duration_seconds("1w1d") == 691200
    assert duration_seconds("") is None

    rows = _links([
        {"comment": "wgpanel:Далёкая", "allowed-address": "10.20.0.3/32",
         "last-handshake": "1m30s"},
        {"comment": "wgpanel:Свежая", "allowed-address": "10.20.0.2/32",
         "last-handshake": "45s"},
        {"comment": "wgpanel:Молчит", "allowed-address": "10.20.0.4/32"},
    ])
    assert [r["name"] for r in rows] == ["Свежая", "Далёкая", "Молчит"]
    assert [r["handshake_key"] for r in rows] == [45, 90, NO_HANDSHAKE]

    # Ключи попадают в таблицу, иначе сортировка по клику снова станет текстовой
    device_id = _wg_hub(client, router)
    router.wg_peers.append({
        ".id": "*40", "interface": "wg-hub", "public-key": "K=",
        "allowed-address": "10.20.0.6/32", "comment": "wgpanel:Точка",
        "last-handshake": "1m30s", "rx": "2048", "tx": "1024"})
    page = client.get(f"/wireguard?device_id={device_id}").text
    assert 'data-sort="90"' in page
    assert 'data-sort="3072"' in page


def test_gateway_list_is_ordered_by_address(client, router):
    """
    Список шлюзов идёт по адресам, а не по свежести связи.

    В нём ищут глазами нужный адрес, поэтому порядок должен быть
    предсказуемым и числовым: строкой 10.20.0.9 встаёт после 10.20.0.10.
    """
    device_id = _wg_hub(client, router)
    for number, handshake in ((10, "5s"), (9, "1h"), (2, "3m")):
        router.wg_peers.append({
            ".id": f"*5{number}", "interface": "wg-hub", "public-key": f"K{number}=",
            "allowed-address": f"10.20.0.{number}/32", "last-handshake": handshake,
            "comment": f"wgpanel:точка {number}"})

    page = client.get(f"/wireguard?device_id={device_id}").text
    block = page.split('id="wg-route-gw"')[1].split("</select>")[0]
    found = re.findall(r'<option value="(10\.20\.0\.\d+)"', block)
    assert found == ["10.20.0.2", "10.20.0.9", "10.20.0.10"]


def test_qr_is_built_for_a_new_link_only(client, router):
    """
    QR отдаётся только вместе с приватным ключом.

    Смысл кода в том, чтобы внести конфигурацию в телефон. У существующего
    линка ключа нет и быть не должно, поэтому и кода нет: пустой квадрат
    лучше рабочего на вид, но нерабочего.
    """
    device_id = _wg_hub(client, router)

    body = client.post("/api/wg/links", json={
        "device_id": device_id, "name": "Телефон", "tunnel_ip": "10.20.0.15",
        "subnets": "192.168.15.0/24"}).json()

    assert body["qr"].startswith("<svg") and "<path" in body["qr"]
    # В QR попадает та же конфигурация, что и в текстовом поле
    assert "PrivateKey" in body["config"]

    # Разбираем нарисованное обратно в матрицу и сверяем с исходной:
    # ошибка в рисовании дала бы красивый, но нечитаемый квадрат
    import segno

    from app.wireguard import qr_svg

    svg = qr_svg(body["config"])
    full = int(re.search(r'viewBox="0 0 (\d+)', svg).group(1))
    drawn = [[0] * full for _ in range(full)]
    for x, y, width in re.findall(r"M(\d+) (\d+)h(\d+)v1", svg):
        for column in range(int(x), int(x) + int(width)):
            drawn[int(y)][column] = 1

    border = (full - len(segno.make(body["config"], error="m").matrix)) // 2
    for y, row in enumerate(segno.make(body["config"], error="m").matrix):
        for x, value in enumerate(row):
            assert drawn[y + border][x + border] == value, (x, y)

    again = client.post("/api/wg/links/script",
                        json={"device_id": device_id, "name": "Телефон"}).json()
    assert again["qr"] == ""


# ===========================================================================
#                     расписание бэкапов и архив панели
# ===========================================================================

def test_next_run_respects_time_and_weekdays():
    """
    Расчёт следующего запуска: время суток и дни недели.

    Считается в местном времени сервера, а в базу кладётся UTC. Правило
    «03:00» должно означать три часа ночи там, где сервер стоит, иначе
    ночное окно обслуживания у половины пользователей окажется днём.
    """
    from datetime import datetime, timedelta, timezone

    from app.schedules import is_due, next_run, parse_days, parse_time

    assert parse_time("03:00") == (3, 0)
    assert parse_time("3.5") == (3, 5)
    assert parse_time("25:00") is None
    assert parse_time("") is None
    assert parse_days("1,3,5,9,nonsense") == [1, 3, 5]

    # Понедельник, 10 августа 2026, полдень по местному времени
    monday = datetime(2026, 8, 10, 12, 0).astimezone()

    # Ежедневное правило: следующий запуск завтра ночью
    daily = next_run("03:00", [], after=monday)
    planned = datetime.strptime(daily, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    assert planned.astimezone().strftime("%Y-%m-%d %H:%M") == "2026-08-11 03:00"

    # Правило «по средам» от понедельника ждёт двое суток
    wednesday = next_run("03:00", [3], after=monday)
    planned = datetime.strptime(wednesday, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    assert planned.astimezone().strftime("%Y-%m-%d %H:%M") == "2026-08-12 03:00"
    assert planned.astimezone().isoweekday() == 3

    # Сегодняшнее время, которое ещё не наступило, берётся сегодня же
    early = datetime(2026, 8, 10, 1, 0).astimezone()
    today = next_run("03:00", [], after=early)
    planned = datetime.strptime(today, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    assert planned.astimezone().strftime("%Y-%m-%d") == "2026-08-10"

    # Без времени правило не запускается вовсе
    assert next_run("", []) is None

    now = datetime.now(timezone.utc)
    assert is_due((now - timedelta(minutes=1)).strftime("%Y-%m-%d %H:%M:%S"))
    assert not is_due((now + timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S"))
    assert not is_due("")


def test_schedule_creates_a_backup_job(client, router):
    """Наступило время правила — появляется задача бэкапа."""
    import json

    from app.database import execute, query_one

    device_id = _add_device(client, router, "sched-backup")

    r = client.post("/api/backup-schedules", json={
        "target": "all", "at_time": "03:00", "keep": 3})
    assert r.status_code == 200, r.text

    rule = query_one("SELECT * FROM backup_schedules ORDER BY id DESC LIMIT 1")
    assert rule["next_run_at"], "время следующего запуска не рассчитано"

    # Переводим время в прошлое: правило должно сработать
    execute("UPDATE backup_schedules SET next_run_at = datetime('now','-1 minute') "
            "WHERE id = ?", (rule["id"],))
    overdue = query_one(
        "SELECT next_run_at FROM backup_schedules WHERE id = ?", (rule["id"],))["next_run_at"]

    from app import worker

    assert worker.run_due_schedules() == [rule["id"]]

    job = query_one("SELECT * FROM jobs WHERE schedule_id = ?", (rule["id"],))
    assert job is not None, "задача по расписанию не создана"
    assert job["action"] == "backup"
    assert job["username"] == "scheduler"

    # Время следующего запуска сдвинулось вперёд, повтора не будет
    again = query_one("SELECT * FROM backup_schedules WHERE id = ?", (rule["id"],))
    assert again["next_run_at"] > overdue
    assert again["last_run_at"], "запуск не отмечен"
    assert worker.run_due_schedules() == []

    # Пароли в текстовый export по расписанию не попадают: такой файл лежит
    # на диске месяцами, и решение о нём принимается руками
    params = json.loads(job["params_json"])
    assert params["do_binary"] == "1" and params["do_export"] == "1"
    assert params["show_sensitive"] == ""
    assert rule["show_sensitive"] == 0

    assert device_id in [
        int(i["device_id"]) for i in query(
            "SELECT device_id FROM job_items WHERE job_id = ?", (job["id"],))
    ]


def test_schedule_copies_to_keep_is_per_rule_and_defaults_new_rules_to_three(
    client, router,
):
    """Each recurring rule stores its own N; a new rule defaults to 3."""
    from app.database import query

    for name, payload in (
        ("keep-seven", {"keep": 7}),
        ("keep-two", {"keep": 2}),
        ("keep-default", {}),
        ("keep-min", {"keep": 0}),
        ("keep-max", {"keep": 1000}),
    ):
        response = client.post("/api/backup-schedules", json={
            "target": "all",
            "at_time": "03:00",
            "name": name,
            **payload,
        })
        assert response.status_code == 200, response.text

    rules = {row["name"]: row["keep"] for row in query(
        "SELECT name, keep FROM backup_schedules "
        "WHERE name IN ('keep-seven','keep-two','keep-default','keep-min','keep-max')"
    )}
    assert rules == {
        "keep-seven": 7,
        "keep-two": 2,
        "keep-default": 3,
        "keep-min": 1,
        "keep-max": 999,
    }


def test_schedule_ui_shows_each_rules_retention_value(client, router):
    """The schedule list and form expose the per-rule Copies to keep value."""
    device_rule = client.post("/api/backup-schedules", json={
        "target": "all", "at_time": "03:00", "keep": 17, "name": "device retention",
    })
    panel_rule = client.post("/api/backup-schedules", json={
        "target": "panel", "at_time": "03:01", "keep": 5, "name": "panel retention",
    })
    assert device_rule.status_code == 200, device_rule.text
    assert panel_rule.status_code == 200, panel_rule.text
    page = client.get("/backups").text
    device_row = page.split("device retention", 1)[1].split("</tr>", 1)[0]
    panel_row = page.split("panel retention", 1)[1].split("</tr>", 1)[0]

    assert '<td class="nowrap">17</td>' in device_row
    assert '<td class="nowrap">5</td>' in panel_row
    assert 'id="r-keep"' in page
    assert 'value="3" min="1" max="999"' in page
    warning = page.split('id="backup-retention-warning"', 1)[1].split("</div>", 1)[0]
    assert "Only recurring schedules prune copies" in warning
    assert "each applies its own N" in warning
    assert "lower N permanently removes older sets" in warning


def test_panel_archive_schedule_uses_its_rule_retention(monkeypatch):
    """A panel archive schedule prunes to its own saved limit."""
    from pathlib import Path

    from app import panelbackup, worker
    used_limits = []
    monkeypatch.setattr(panelbackup, "build", lambda: Path("scheduled-panel.tar.gz"))
    monkeypatch.setattr(panelbackup, "prune", lambda keep: used_limits.append(keep) or 0)

    worker._run_schedule({
        "id": 987654,
        "target": "panel",
        "name": "panel retention compatibility",
        "keep": 5,
    })

    assert used_limits == [5]


def test_panel_archive_resolve_rejects_paths_outside_archive_directory(
    monkeypatch, tmp_path,
):
    """A generated-looking archive name cannot resolve to a sibling directory."""
    from app import panelbackup

    archive_root = tmp_path / "panel-archives"
    outside = tmp_path / "panel-archives-outside"
    archive_root.mkdir()
    outside.mkdir()
    (outside / "outside.tar.gz").write_bytes(b"outside")
    monkeypatch.setattr(panelbackup, "archive_dir", lambda: archive_root)

    name = "tikpilot-panel-escape/../../panel-archives-outside/outside.tar.gz"
    assert panelbackup.resolve(name) is None


def test_manual_panel_archives_wait_for_the_next_scheduled_prune(
    client, router, monkeypatch, tmp_path,
):
    """Manual archive builds can exceed N until a recurring archive rule runs."""
    from app import panelbackup, worker
    from app.database import query_one

    archive_dir = tmp_path / "panel-archives"
    archive_dir.mkdir()
    monkeypatch.setattr(panelbackup, "archive_dir", lambda: archive_dir)

    old_names = [
        f"tikpilot-panel-2025010{day}-000000.tar.gz"
        for day in range(1, 4)
    ]
    for name in old_names:
        (archive_dir / name).write_bytes(b"old")

    new_names = iter((
        "tikpilot-panel-20260101-000000.tar.gz",
        "tikpilot-panel-20260102-000000.tar.gz",
    ))

    def build(include_device_backups=True, include_code=True):
        path = archive_dir / next(new_names)
        path.write_bytes(b"new")
        return path

    monkeypatch.setattr(panelbackup, "build", build)

    response = client.post("/api/panel-backup", json={"include_backups": False})
    assert response.status_code == 200, response.text
    manual_name = response.json()["name"]
    assert len(panelbackup.listing()) == 4

    scheduled = client.post("/api/backup-schedules", json={
        "target": "panel", "at_time": "03:00", "keep": 1,
        "name": "scheduled archive retention",
    })
    assert scheduled.status_code == 200, scheduled.text
    rule = query_one("SELECT * FROM backup_schedules ORDER BY id DESC LIMIT 1")

    worker._run_schedule(dict(rule))

    retained = {item["name"] for item in panelbackup.listing()}
    assert len(retained) == 1
    assert manual_name not in retained
    assert "tikpilot-panel-20260102-000000.tar.gz" in retained


def test_schedule_can_include_sensitive_export(client, router):
    """An explicitly opted-in scheduled rule passes show-sensitive to export."""
    import json

    from app.database import execute, query_one

    device_id = _add_device(client, router, "sched-sensitive")
    response = client.post("/api/backup-schedules", json={
        "target": "all", "at_time": "03:00", "keep": 3,
        "show_sensitive": True,
    })
    assert response.status_code == 200, response.text

    rule = query_one("SELECT * FROM backup_schedules ORDER BY id DESC LIMIT 1")
    assert rule["show_sensitive"] == 1
    execute("UPDATE backup_schedules SET next_run_at = datetime('now','-1 minute') "
            "WHERE id = ?", (rule["id"],))

    from app import worker

    assert worker.run_due_schedules() == [rule["id"]]
    job = query_one("SELECT * FROM jobs WHERE schedule_id = ?", (rule["id"],))
    params = json.loads(job["params_json"])
    assert params["show_sensitive"] == "1"


def test_only_last_backup_sets_are_kept(client, router):
    """
    Лишние наборы удаляются вместе с файлами.

    Два формата одной операции считаются одним набором. Если считать их
    отдельно, на диске могло бы остаться меньше N завершённых копий.
    """
    from app.config import settings
    from app.database import execute, utcnow
    from app.worker import prune_backups

    device_id = _add_device(client, router, "keep-test")

    made = []
    for number in range(6):
        for kind, suffix in (("binary", ".backup"), ("export", ".rsc")):
            name = f"keep-test-{number}{suffix}"
            path = settings.backup_dir / name
            path.write_text("x", encoding="utf-8")
            execute(
                "INSERT INTO backups (device_id, device_name, kind, filename, size,"
                " created_at) VALUES (?,?,?,?,?,?)",
                (device_id, "keep-test", kind, name, 1, utcnow()),
            )
            made.append(path)

    assert prune_backups([device_id], 2) == 8

    rows = query("SELECT kind, filename FROM backups WHERE device_id = ?", (device_id,))
    assert len(rows) == 4, rows
    assert sum(1 for r in rows if r["kind"] == "binary") == 2
    assert sum(1 for r in rows if r["kind"] == "export") == 2

    # Записи удалены вместе с файлами: запись без файла хуже, чем ничего
    alive = {r["filename"] for r in rows}
    for path in made:
        assert path.exists() == (path.name in alive), path.name

    # Ноль означает «не трогать»: так правило без настроенного хранения
    # не сотрёт всё разом
    assert prune_backups([device_id], 0) == 0


def test_backup_retention_does_not_delete_paths_outside_backup_directory(
    client, router,
):
    """A malformed backup path must not let retention delete a sibling file."""
    from app.config import settings
    from app.database import execute, utcnow
    from app.worker import prune_backups

    device_id = _add_device(client, router, "retention-path-check")
    backup_root = settings.backup_dir.resolve()
    outside = backup_root.parent / f"{backup_root.name}-outside" / "keep-me.rsc"
    outside.parent.mkdir(parents=True, exist_ok=True)
    outside.write_text("not a backup", encoding="utf-8")
    outside_relative = os.path.relpath(outside, backup_root)
    old_path = settings.backup_dir / "retention-safe-old.rsc"
    new_path = settings.backup_dir / "retention-safe-new.rsc"
    old_path.write_text("old", encoding="utf-8")
    new_path.write_text("new", encoding="utf-8")

    for filename in (old_path.name, new_path.name):
        execute(
            "INSERT INTO backups (device_id, device_name, kind, filename, size, created_at) "
            "VALUES (?,?, 'export', ?, 1, ?)",
            (device_id, "retention-path-check", filename, utcnow()),
        )
    execute(
        "INSERT INTO backups (device_id, device_name, kind, filename, size, created_at) "
        "VALUES (?,?, 'export', ?, 1, ?)",
        (device_id, "retention-path-check", outside_relative, utcnow()),
    )

    prune_backups([device_id], 1)

    assert outside.exists()
    assert new_path.exists()
    assert not old_path.exists()
    assert query_one(
        "SELECT id FROM backups WHERE device_id = ? AND filename = ?",
        (device_id, outside_relative),
    ) is not None


def test_loading_preferences_does_not_prune_existing_backups(client, router):
    """Applying preferences at startup leaves all backup copies untouched."""
    from app import prefs
    from app.config import settings
    from app.database import execute, query_one, utcnow

    device_id = _add_device(client, router, "retention-startup")
    paths = []
    try:
        for number in range(5):
            filename = f"retention-startup-{device_id}-{number}.backup"
            path = settings.backup_dir / filename
            path.write_bytes(b"old")
            paths.append(path)
            execute(
                "INSERT INTO backups (device_id, device_name, kind, filename, size, created_at) "
                "VALUES (?,?,'binary',?,3,?)",
                (device_id, "retention-startup", filename, utcnow()),
            )

        prefs.apply()

        assert all(path.exists() for path in paths)
        assert query_one(
            "SELECT COUNT(*) AS total FROM backups WHERE device_id = ?", (device_id,)
        )["total"] == 5
    finally:
        for path in paths:
            path.unlink(missing_ok=True)


def test_panel_archive_holds_everything_needed(client, router, tmp_path, monkeypatch):
    """
    Архив панели содержит базу, ключ и пояснение.

    База копируется механизмом SQLite, а не как файл: на ходу часть данных
    лежит в журнале WAL, и простая копия может не открыться. Проверяем, что
    копия рабочая и данные в ней те же.
    """
    import json
    import sqlite3
    import tarfile
    import tempfile
    from pathlib import Path

    from app import panelbackup

    # Never let this test archive the repository's real environment or source tree.
    code_root = tmp_path / "code"
    for relative in (
        "Dockerfile", "docker-compose.yml", ".dockerignore", "requirements.txt",
        "app/main.py", "templates/base.html",
    ):
        path = code_root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("synthetic test artifact\n", encoding="utf-8")
    monkeypatch.setattr(panelbackup, "BASE_DIR", code_root)

    _add_device(client, router, "archive-device")

    r = client.post("/api/panel-backup", json={"include_backups": False})
    assert r.status_code == 200, r.text
    name = r.json()["name"]

    path = panelbackup.resolve(name)
    assert path is not None and path.exists()
    # Ключ внутри, поэтому файл не должен читаться всеми подряд
    assert oct(path.stat().st_mode)[-3:] == "600"

    with tarfile.open(path) as archive:
        names = archive.getnames()
        # Всё внутри одной папки: распаковка не должна рассыпать сотню
        # файлов по текущему каталогу
        root = names[0].split("/")[0]
        assert root.startswith("tikpilot-panel-")
        assert all(n == root or n.startswith(root + "/") for n in names)

        for required in ("data/tikpilot.db", "data/fernet.key", "README.txt",
                         "README.it.txt",
                         "manifest.json", "Dockerfile", "docker-compose.yml",
                         ".dockerignore",
                         "requirements.txt", "app/main.py", "templates/base.html"):
            assert f"{root}/{required}" in names, f"в архиве нет {required}"
        assert f"{root}/env" not in names
        assert not any(
            n.endswith(("/restore.sh", "/install-ubuntu.sh", "/restore-data.sh"))
            for n in names
        )

        # Мусор и чужие данные внутрь не попадают: архив уезжает с сервера
        for entry in names:
            assert "__pycache__" not in entry, entry
            assert not entry.endswith(".pyc"), entry
            assert "/.venv/" not in entry, entry
            # devices.csv может содержать настоящие адреса и учётные записи
            assert not entry.endswith("devices.csv"), entry

        notes = archive.extractfile(f"{root}/README.txt").read().decode("utf-8")
        assert "SENSITIVE ARCHIVE" in notes
        assert "docker cp data/. tikpilot2:/data/" in notes
        assert "docker start tikpilot2" in notes
        assert "docker start tikpilot2-archive-empty-v4" in notes
        assert (
            "/home/rollopack/Scrivania/temp/tikpilot-panel-20261216-150333/data/."
            in notes
        )
        assert "docker restart tikpilot2-archive-empty-v4" in notes
        assert "sudo systemctl" not in notes
        notes_it = archive.extractfile(f"{root}/README.it.txt").read().decode("utf-8")
        assert "Database e chiave di cifratura sono conservati insieme" in notes_it
        assert "docker cp data/. tikpilot2:/data/" in notes_it
        assert "docker start tikpilot2" in notes_it
        assert "docker start tikpilot2-archive-empty-v4" in notes_it
        assert (
            "/home/rollopack/Scrivania/temp/tikpilot-panel-20261216-150333/data/."
            in notes_it
        )
        assert "docker restart tikpilot2-archive-empty-v4" in notes_it
        assert "sudo systemctl" not in notes_it

        manifest = json.loads(
            archive.extractfile(f"{root}/manifest.json").read().decode("utf-8"))
        assert manifest["devices"] >= 1, "в описи нет устройств"
        assert manifest["with_code"] is True
        assert "with_restore" not in manifest
        assert "with_env" not in manifest

        with tempfile.TemporaryDirectory() as tmp:
            archive.extract(f"{root}/data/tikpilot.db", tmp)
            copy = sqlite3.connect(str(Path(tmp) / root / "data" / "tikpilot.db"))
            found = copy.execute(
                "SELECT name FROM devices WHERE name = ?", ("archive-device",)).fetchone()
            copy.close()
            assert found, "устройства нет в копии базы"

    # Скачивание работает, а выход за пределы каталога — нет
    assert client.get(f"/panel-backup/{name}").status_code == 200
    # Проверку обхода каталога делаем на самой функции: тестовый клиент
    # нормализует «..» в адресе ещё до отправки, и через HTTP такой путь
    # до роута просто не доходит
    assert panelbackup.resolve("../../.env") is None
    assert panelbackup.resolve("tikpilot-panel-../../.env.tar.gz") is None

    assert client.post(f"/api/panel-backup/{name}/delete").status_code == 200
    assert panelbackup.resolve(name) is None


def test_panel_archive_needs_its_own_right(client, router):
    """
    Архив панели закрыт отдельным правом.

    Права видеть и скачивать бэкапы устройств для него мало: в архиве
    лежат пароли всех роутеров сразу.
    """
    _make_user(client, "backuponly", ["backups.view", "backups.download"])

    with _as("backuponly") as limited:
        assert limited.post("/api/panel-backup", json={}).status_code == 403
        assert limited.get("/panel-backup/tikpilot-panel-x.tar.gz").status_code == 403
        # И расписание тоже не его дело
        assert limited.post("/api/backup-schedules", json={
            "target": "all", "at_time": "03:00"}).status_code == 403

        # Список файлов при этом виден: право на него есть
        page = limited.get("/backups")
        assert page.status_code == 200
        assert "Panel archive" not in page.text


def test_schedule_input_is_checked(client, router):
    """Неверное расписание не создаётся: молчащее правило хуже отказа."""
    assert client.post("/api/backup-schedules", json={
        "target": "all", "at_time": "midnight"}).status_code == 400
    assert client.post("/api/backup-schedules", json={
        "target": "group", "at_time": "03:00"}).status_code == 400
    assert client.post("/api/backup-schedules", json={
        "target": "nonsense", "at_time": "03:00"}).status_code == 400


# ===========================================================================
#              дребезг, дифф конфигураций, поиск и отчёт
# ===========================================================================

def test_short_outages_are_damped_in_history_not_in_status(client, router):
    """
    Моргание не идёт в простой и в ленту событий, но статус остаётся честным.

    Так выглядит канал на месторождении: связь пропадает на полминуты
    и возвращается. Раньше выдержка стояла на подъёме, и точка, доступная
    девять минут из десяти, висела «офлайн» бессрочно: хватало одного
    промаха, чтобы счётчик удачных проверок обнулился. Панель, которая
    врёт про доступность, хуже шумной истории.
    """
    from app.config import settings
    from app.database import execute, query_one
    from app.monitor import apply_result, availability, recent_events

    device_id = _add_device(client, router, "blinky")
    saved = settings.monitor_min_outage
    settings.monitor_min_outage = 120
    try:
        def row():
            return dict(query_one(
                "SELECT id, name, host, status, fail_streak, status_changed_at "
                "FROM devices WHERE id = ?", (device_id,)))

        # Короткое пропадание: упало и через полминуты вернулось
        apply_result(row(), alive=False, error="Таймаут подключения", threshold=1)
        assert row()["status"] == "offline"
        execute("UPDATE devices SET status_changed_at = datetime('now','-30 seconds') "
                "WHERE id = ?", (device_id,))
        apply_result(row(), alive=True)

        # Статус честный: точка отвечает — значит в сети
        assert row()["status"] == "online"

        # Обе записи помечены как моргание, в ленту они не попадают
        marks = query("SELECT status, short FROM status_events WHERE device_id = ? "
                      "ORDER BY id", (device_id,))
        assert [m["short"] for m in marks] == [1, 1], marks
        assert not [e for e in recent_events(50) if e["device_id"] == device_id]

        # И в простой тоже: сутки прошли без падений
        stats = next(r for r in availability(24) if r["id"] == device_id)
        assert stats["down_seconds"] == 0
        assert stats["outages"] == 0
        assert stats["flaps"] == 1

        # Настоящее падение считается как раньше
        apply_result(row(), alive=False, error="Таймаут подключения", threshold=1)
        execute("UPDATE devices SET status_changed_at = datetime('now','-30 minutes') "
                "WHERE id = ?", (device_id,))
        apply_result(row(), alive=True)

        stats = next(r for r in availability(24) if r["id"] == device_id)
        assert stats["outages"] == 1
        assert 1700 < stats["down_seconds"] < 1900, stats
        assert stats["flaps"] == 1
        assert [e["device_id"] for e in recent_events(50)].count(device_id) == 2
    finally:
        settings.monitor_min_outage = saved


def test_flap_damping_is_off_by_default(client, router):
    """Без настройки поведение прежнее: записывается каждое пропадание."""
    from app.config import settings
    from app.database import execute, query_one
    from app.monitor import apply_result

    assert settings.monitor_min_outage == 0

    device_id = _add_device(client, router, "asis")

    def row():
        return dict(query_one(
            "SELECT id, name, host, status, fail_streak, status_changed_at "
            "FROM devices WHERE id = ?", (device_id,)))

    apply_result(row(), alive=False, error="Таймаут подключения", threshold=1)
    execute("UPDATE devices SET status_changed_at = datetime('now','-5 seconds') "
            "WHERE id = ?", (device_id,))
    apply_result(row(), alive=True)

    marks = query("SELECT short FROM status_events WHERE device_id = ?", (device_id,))
    assert [m["short"] for m in marks] == [0, 0]


def test_config_diff_ignores_the_export_header():
    """
    Шапка экспорта в сравнении не участвует.

    RouterOS пишет в первую строку дату и версию, поэтому две одинаковые
    конфигурации отличались бы всегда, и ответ «изменений нет» не наступал
    бы никогда. А нужен обычно именно он.
    """
    from app.configdiff import compare, is_volatile

    assert is_volatile("# aug/06/2026 08:44:00 by RouterOS 7.14.3")
    assert is_volatile("# 2026-08-06 08:44:00 by RouterOS 7.14.3")
    assert not is_volatile("/ip address")
    assert not is_volatile("# comment about the rule")

    old = [
        "# aug/05/2026 03:00:01 by RouterOS 7.14.3",
        "/ip address",
        "add address=10.0.0.1/24 interface=ether1",
        "/ip dns",
        "set servers=8.8.8.8",
    ]
    same = ["# aug/06/2026 03:00:02 by RouterOS 7.14.3"] + old[1:]

    result = compare(old, same)
    assert result["same"], result["rows"]
    assert result["added"] == 0 and result["removed"] == 0

    changed = list(same)
    changed[-1] = "set servers=1.1.1.1"
    result = compare(old, changed)
    assert not result["same"]
    assert result["added"] == 1 and result["removed"] == 1
    texts = {row["kind"]: row["text"] for row in result["rows"] if row["kind"] in ("add", "del")}
    assert texts["add"] == "set servers=1.1.1.1"
    assert texts["del"] == "set servers=8.8.8.8"


def test_device_list_shows_the_model(client, router):
    """
    Модель видна в списке, ищется поиском и попадает в выгрузку.

    Вопрос «что там за коробка» задают перед каждым обновлением прошивки
    и перед каждой закупкой замены, а до сих пор ответ был только
    в карточке, по одной точке за раз.
    """
    device_id = _add_device(client, router, "model-device")

    # Модель приезжает с устройства при проверке статуса
    from app.database import execute, query_one

    execute("UPDATE devices SET board_name = ?, architecture = ? WHERE id = ?",
            ("hAP ac lite", "mipsbe", device_id))

    page = client.get("/devices?status=")
    assert page.status_code == 200
    assert "hAP ac lite" in page.text
    assert "Model" in page.text

    # Поиск по модели: «покажи все hAP ac lite»
    found = client.get("/devices?q=hAP+ac&status=")
    assert "model-device" in found.text
    other = client.get("/devices?q=CCR2004&status=")
    assert "model-device" not in other.text

    csv_text = client.get("/api/devices/export/csv").text
    assert "model" in csv_text.splitlines()[0]
    assert "hAP ac lite" in csv_text

    assert query_one("SELECT board_name FROM devices WHERE id = ?",
                     (device_id,))["board_name"] == "hAP ac lite"


def test_diff_side_by_side_pairs_the_replaced_line():
    """
    Изменённая строка стоит напротив своей пары, а не съезжает вниз.

    В этом весь смысл двух колонок: замена видна как замена. В едином
    списке она выглядит как «минус здесь, плюс где-то ниже», и совпадают
    ли они между собой, приходится решать глазами.
    """
    from app.configdiff import compare_sides

    old = [
        "# aug/05/2026 03:00:01 by RouterOS 7.14.3",
        "/ip dns",
        "set servers=8.8.8.8",
    ]
    new = [
        "# aug/06/2026 03:00:02 by RouterOS 7.14.3",
        "/ip dns",
        "set servers=1.1.1.1",
    ]

    result = compare_sides(old, new)
    assert result["changes"] == 2
    changed = [row for row in result["rows"] if row["kind"] == "change"]
    assert len(changed) == 1
    assert changed[0]["left"] == "set servers=8.8.8.8"
    assert changed[0]["right"] == "set servers=1.1.1.1"
    # Номера настоящие, из файла: по ним человек находит место в скачанном .rsc
    assert changed[0]["left_no"] == 3 and changed[0]["right_no"] == 3


def test_diff_side_by_side_folds_untouched_parts():
    """
    Неизменные куски сворачиваются и подписаны словами.

    Раньше на их месте стояло `@@ -77,8 +77,7 @@`. Эти числа понятны тому,
    кто живёт в `git diff`, и не отвечают ни на один вопрос, который
    задают, глядя на конфиг.
    """
    from app.configdiff import compare_sides

    old = ["/ip dns"] + [f"add comment=строка-{n}" for n in range(40)]
    new = list(old)
    new[20] = "add comment=правка"

    result = compare_sides(old, new)
    skips = [row for row in result["rows"] if row["kind"] == "skip"]
    assert skips, "неизменные строки не свёрнуты"
    assert all(row["skipped"] > 0 for row in skips)
    assert not any(row.get("text", "").startswith("@@") for row in result["rows"])

    # Вокруг правки соседние строки остались: без них непонятно, где мы
    same = [row for row in result["rows"] if row["kind"] == "same"]
    assert len(same) >= 6


def test_diff_page_shows_two_columns(client, router):
    """Страница сравнения по умолчанию показывает две колонки с номерами."""
    from app.config import settings
    from app.database import execute, query_one, utcnow

    device_id = _add_device(client, router, "sides-device")

    ids = []
    for number, dns in enumerate(("8.8.8.8", "1.1.1.1")):
        name = f"sides-device-{number}.rsc"
        (settings.backup_dir / name).write_text(
            "# aug/0%d/2026 03:00:00 by RouterOS 7.14.3\n/ip dns\nset servers=%s\n"
            % (number + 1, dns),
            encoding="utf-8",
        )
        execute(
            "INSERT INTO backups (device_id, device_name, kind, filename, size, created_at)"
            " VALUES (?,?,?,?,?,?)",
            (device_id, "sides-device", "export", name, 60, utcnow()),
        )
        ids.append(query_one("SELECT MAX(id) AS id FROM backups")["id"])

    page = client.get(f"/backups/{ids[1]}/diff")
    assert page.status_code == 200
    assert 'class="dt"' in page.text, "нет таблицы сравнения"
    assert "dt-del" in page.text and "dt-add" in page.text
    assert "@@" not in page.text, "загадочные строки с решётками вернулись"

    # Единый список остаётся под ссылкой: на узком экране он читается лучше
    unified = client.get(f"/backups/{ids[1]}/diff?view=unified")
    assert unified.status_code == 200
    assert 'class="diff"' in unified.text


def test_config_diff_page_compares_two_copies(client, router):
    """Страница сравнения берёт предыдущую копию этой же точки."""
    from app.config import settings
    from app.database import execute, query_one, utcnow

    device_id = _add_device(client, router, "diff-device")

    ids = []
    for number, dns in enumerate(("8.8.8.8", "1.1.1.1")):
        name = f"diff-device-{number}.rsc"
        (settings.backup_dir / name).write_text(
            "# aug/0%d/2026 03:00:00 by RouterOS 7.14.3\n/ip dns\nset servers=%s\n"
            % (number + 1, dns),
            encoding="utf-8",
        )
        execute(
            "INSERT INTO backups (device_id, device_name, kind, filename, size, created_at)"
            " VALUES (?,?,?,?,?,?)",
            (device_id, "diff-device", "export", name, 60, utcnow()),
        )
        ids.append(query_one("SELECT MAX(id) AS id FROM backups")["id"])

    page = client.get(f"/backups/{ids[1]}/diff")
    assert page.status_code == 200
    assert "set servers=1.1.1.1" in page.text
    assert "set servers=8.8.8.8" in page.text

    # У первой копии сравнивать не с чем, и об этом сказано прямо
    first = client.get(f"/backups/{ids[0]}/diff")
    assert first.status_code == 200
    assert "no earlier copy" in first.text.lower()

    # Бинарный бэкап сравнивать нечем: это непрозрачный слепок
    execute(
        "INSERT INTO backups (device_id, device_name, kind, filename, size, created_at)"
        " VALUES (?,?,?,?,?,?)",
        (device_id, "diff-device", "binary", "diff-device.backup", 10, utcnow()),
    )
    binary_id = query_one("SELECT MAX(id) AS id FROM backups")["id"]
    binary_diff = client.get(f"/backups/{binary_id}/diff")
    assert binary_diff.status_code == 400
    assert binary_diff.json()["error"] == "Only text exports can be compared"
    from app import i18n

    i18n.load_catalogs()
    assert i18n.translate_text("Only text exports can be compared", "it") == (
        "È possibile confrontare solo gli export testuali"
    )


def test_search_looks_inside_the_latest_export(client, router):
    """
    Поиск идёт по содержимому последней копии каждой точки.

    Смысл в вопросе «где ещё остался этот адрес»: обойти полсотни точек
    руками через WebFig дольше, чем поставить панель.
    """
    from app.config import settings
    from app.database import execute, utcnow

    for name, dns in (("search-a", "10.10.5.1"), ("search-b", "8.8.8.8")):
        device_id = _add_device(client, router, name)
        filename = f"{name}.rsc"
        (settings.backup_dir / filename).write_text(
            f"/ip dns\nset servers={dns}\n/system identity\nset name={name}\n",
            encoding="utf-8",
        )
        execute(
            "INSERT INTO backups (device_id, device_name, kind, filename, size, created_at)"
            " VALUES (?,?,?,?,?,?)",
            (device_id, name, "export", filename, 50, utcnow()),
        )

    page = client.get("/backups/search?q=10.10.5.1")
    assert page.status_code == 200
    assert "search-a" in page.text
    assert "set servers=10.10.5.1" in page.text
    # Точка с другим адресом в выдачу не попадает
    assert "search-b" not in page.text.split("Found")[-1]

    # Регистр не важен: в конфигурации пишут и так, и эдак
    assert "search-a" in client.get("/backups/search?q=SET SERVERS=10.225").text

    # За пределы каталога бэкапов поиск не выходит
    from app.configdiff import safe_path

    assert safe_path("../../.env") is None
    assert safe_path("") is None


def test_availability_report_is_a_csv_excel_understands(client, router):
    """
    Отчёт открывается в Excel без танцев.

    Точка с запятой как разделитель, запятая в дробях и метка BOM: без них
    русский Excel показывает всё одной колонкой, а проценты считает текстом.
    """
    device_id = _add_device(client, router, "report-device")

    from app.database import execute, utcnow

    execute(
        "INSERT INTO status_events (device_id, device_name, device_host, status,"
        " reason, downtime, ts) VALUES (?,?,?,?,?,?,?)",
        (device_id, "report-device", "127.0.0.1", "online", "", 3600, utcnow()),
    )

    r = client.get("/monitoring/report.csv?hours=720")
    assert r.status_code == 200
    assert "attachment" in r.headers["content-disposition"]
    assert ".csv" in r.headers["content-disposition"]

    text = r.text
    assert text.startswith("﻿"), "нет метки BOM, Excel испортит кириллицу"
    header, *lines = text.lstrip("﻿").splitlines()
    assert header.split(";")[0] == "Site"
    assert header.count(";") == 10

    row = next(line for line in lines if line.startswith("report-device"))
    cells = row.split(";")
    # Час простоя за месяц: доступность около 99,86 процента
    assert cells[5].replace(",", ".").startswith("1"), cells
    assert "." not in cells[4], "точка в дробях, Excel посчитает это текстом"

    client.get("/lang/it", follow_redirects=False)
    italian = client.get("/monitoring/report.csv?hours=720").text.lstrip("﻿")
    assert italian.splitlines()[0].split(";")[0] == "Sito"
    client.get("/lang/en", follow_redirects=False)


def test_availability_report_page_is_a_printable_document(client, router):
    """
    Отчёт открывается как готовый документ: сводка, график, таблицы.

    Его несут руководству, поэтому проверяем не только цифры, но и то,
    что страница вообще пригодна к печати: без правил `@media print`
    браузер выведет на бумагу серый фон и кнопки.
    """
    device_id = _add_device(client, router, "report-page-device")

    from app.database import execute, utcnow

    execute(
        "INSERT INTO status_events (device_id, device_name, device_host, status,"
        " reason, downtime, ts) VALUES (?,?,?,?,?,?,?)",
        (device_id, "report-page-device", "127.0.0.1", "online", "", 7200, utcnow()),
    )

    r = client.get("/monitoring/report?hours=720")
    assert r.status_code == 200

    text = r.text
    assert "Network availability report" in text
    assert "report-page-device" in text
    assert "<svg" in text, "нет графика"
    assert "@media print" in text, "документ не готов к печати"
    assert "Outage log" in text
    # Два часа простоя видны и в сводке, и в журнале падений
    assert "2 h 0 min" in text, "простой не посчитан"
    # Меню панели в документе не нужно
    assert "openActionModal" not in text


def test_report_shows_only_devices_in_scope(client, router):
    """
    Отчёт подчиняется области видимости.

    Иначе подрядчик, которому открыты две точки, выгрузил бы документ
    со всем парком и адресами. Проверка стоит в самом роуте, а не
    в шаблоне.
    """
    _add_device(client, router, "scope-report-mine")
    _add_device(client, router, "scope-report-other")

    from app.database import query_one

    mine = query_one("SELECT id FROM devices WHERE name = ?", ("scope-report-mine",))["id"]
    _make_user(client, "reporter", [], scope_all=False, devices=[mine])

    with _as("reporter") as guest:
        r = guest.get("/monitoring/report?hours=24")
        assert r.status_code == 200
        assert "scope-report-mine" in r.text
        assert "scope-report-other" not in r.text


def test_report_chart_counts_the_whole_fleet(client, router):
    """
    Столбик графика это доля времени в сети по всем точкам сразу.

    Считать средним по процентам точек нельзя: одна лежащая точка из
    пятидесяти и пятьдесят лежащих по минуте дают одно и то же среднее,
    хотя это совершенно разные истории.
    """
    from app import monitor
    from app.database import execute, query_one, utcnow

    _add_device(client, router, "bucket-device")
    device_id = query_one("SELECT id FROM devices WHERE name = ?", ("bucket-device",))["id"]
    execute(
        "INSERT INTO status_events (device_id, device_name, device_host, status,"
        " reason, downtime, ts) VALUES (?,?,?,?,?,?,?)",
        (device_id, "bucket-device", "127.0.0.1", "online", "", 3600, utcnow()),
    )

    scope = (" AND d.id = ?", [device_id])
    buckets = monitor.availability_buckets(24, scope)

    assert buckets, "график пустой"
    assert all(0 <= b["percent"] <= 100 for b in buckets)
    down = sum(b["down_seconds"] for b in buckets)
    assert 3500 <= down <= 3700, f"час простоя разложен по часам неверно: {down}"
    assert any(b["percent"] < 100 for b in buckets)

    # Тот же простой, тем же числом, в журнале падений
    intervals = monitor.outage_intervals(24, scope)
    assert len(intervals) == 1
    assert 3500 <= intervals[0]["seconds"] <= 3700
    assert intervals[0]["ongoing"] is False


# ===========================================================================
#                            живая консоль
# ===========================================================================

def test_console_shows_what_the_panel_does(client):
    """
    В консоль попадает то, что панель делает: проверки, задачи, ошибки.

    Строки берутся из обычного журнала приложения, поэтому отдельно
    «добавлять в консоль» ничего не нужно и забыть об этом невозможно.
    """
    import logging

    from app import activity

    activity.install()
    activity.clear()

    logging.getLogger("tikpilot.worker").info("console job completed")

    rows = activity.tail(limit=200)
    texts = " | ".join(r["text"] for r in rows)
    assert "console job completed" in texts, texts[:400]
    assert any(r["source"] == "jobs" for r in rows), {r["source"] for r in rows}

    # Страница и опрос отдают то же самое
    page = client.get("/console")
    assert page.status_code == 200
    feed = client.get("/api/console?after=0").json()
    assert feed["rows"] and feed["last"] == feed["rows"][-1]["id"]

    # Опрос по номеру последней строки отдаёт только новое
    logging.getLogger("tikpilot.worker").info("свежая строка")
    again = client.get(f"/api/console?after={feed['last']}").json()
    assert [r["text"] for r in again["rows"]] == ["свежая строка"]

    # Фильтр по уровню оставляет только проблемы
    logging.getLogger("tikpilot.monitor").warning("что-то не так")
    problems = client.get("/api/console?after=0&level=warning").json()
    assert problems["rows"]
    assert all(r["level"] in ("warning", "error", "critical") for r in problems["rows"])

    # Очистка не трогает ни историю задач, ни журнал действий
    jobs_before = len(query("SELECT id FROM jobs"))
    assert client.post("/api/console/clear").status_code == 200
    # Сама очистка это тоже действие, и она записывается: иначе консоль
    # можно было бы вычистить незаметно
    left = activity.tail()
    assert [r["source"] for r in left] == ["actions"]
    assert "Console cleared" in left[0]["text"]
    assert len(query("SELECT id FROM jobs")) == jobs_before


def test_console_never_shows_passwords():
    """
    Пароли и ключи вырезаются на входе в буфер.

    Полагаться на аккуратность каждой строчки кода нельзя: достаточно
    один раз залогировать словарь параметров целиком, и пароль от парка
    окажется на экране, а то и на скриншоте в переписке.
    """
    from app.activity import add, clear, hide_secrets, tail

    assert hide_secrets("add name=wg password=Secret123") == "add name=wg password=***"
    assert hide_secrets('/user add password="Слож ный" x=1') == '/user add password=*** x=1'
    assert hide_secrets("private-key=abc/def+11=") == "private-key=***"
    assert hide_secrets("preshared-key: 'zzz'") == "preshared-key: ***"
    assert hide_secrets("token = qwerty") == "token = ***"
    # Обычный текст не портим
    assert hide_secrets("Кедр 73: готово") == "Кедр 73: готово"

    clear()
    add("INFO", "/user add name=x password=Secret123")
    assert "Secret123" not in tail()[0]["text"]
    clear()


def test_console_needs_permission(client, router):
    """Консоль закрыта отдельным правом: там видны имена точек и ошибки."""
    _make_user(client, "noconsole", ["backups.view"])

    with _as("noconsole") as limited:
        assert limited.get("/console").status_code == 403
        assert limited.get("/api/console").status_code == 403
        assert limited.post("/api/console/clear").status_code == 403
        assert "/console" not in limited.get("/backups").text


def test_live_console_source_labels_use_english_and_italian():
    from app import activity, i18n

    i18n.load_catalogs()
    assert activity.SOURCES["tikpilot.audit"] == "actions"
    assert activity.source_name("tikpilot.monitor") == "monitoring"
    assert i18n.translate_text("actions", "it") == "azioni"
    assert i18n.translate_text("monitoring", "it") == "monitoraggio"




def test_console_shows_what_people_do(client):
    """
    Действия людей тоже видно: вход, запуск задачи, правка карточки.

    Иначе консоль показывала бы, что делает панель, но не что делают
    в панели, а на вопрос «кто это запустил» пришлось бы уходить
    в журнал действий.
    """
    from app import activity
    from app.database import log_audit

    activity.install()
    activity.clear()

    cursor = activity.last_id()
    log_audit("admin", "Started: Check status", "1 device")

    texts = [
        row["text"]
        for row in activity.tail(after=cursor, limit=activity.CAPACITY)
        if row["source"] == "actions"
    ]
    assert any("Started:" in t for t in texts), texts

    # Подробности обрезаются: параметры задач бывают длинными
    log_audit("maxim", "Проверка длины", "точка", "ы" * 500)
    line = [r for r in activity.tail() if "Проверка длины" in r["text"]][0]
    assert len(line["text"]) < 300, len(line["text"])

    # Неудачный вход — предупреждение, его ищут глазами
    log_audit("admin", "Неудачный вход", ip="10.0.0.1")
    bad = [r for r in activity.tail() if "Неудачный вход" in r["text"]][0]
    assert bad["level"] == "warning"
    assert "10.0.0.1" in bad["text"]




@pytest.mark.slow
def test_login_pauses_after_several_misses(client, router):
    """
    Подбор пароля становится дорогим.

    Остановить настойчивого паузой нельзя, для этого есть длинный пароль
    и ограничение по сетям. Смысл в том, чтобы тысяча попыток в секунду
    перестала быть возможной.
    """
    from app import loginguard

    loginguard.reset()
    try:
        fresh = TestClient(app)
        for _ in range(5):
            assert fresh.post("/login", data={"username": "admin", "password": "нет"},
                              follow_redirects=False).status_code == 401

        # Шестая попытка уже не проверяется: адрес под паузой
        blocked = fresh.post("/login", data={"username": "admin", "password": "нет"},
                             follow_redirects=False)
        assert blocked.status_code == 429
        assert "Too many attempts" in blocked.text

        # И верный пароль в паузу тоже не пускает: иначе она ничего не стоит
        assert fresh.post("/login", data={"username": "admin", "password": "s3cret1"},
                          follow_redirects=False).status_code == 429

        assert loginguard.state()["blocked"]
    finally:
        # Иначе адрес тестового клиента остался бы под паузой для всех
        # остальных проверок в этом прогоне
        loginguard.reset()


def test_login_pause_message_uses_italian_when_selected(client):
    """The login guard's user-facing response follows the selected locale."""
    from app import loginguard

    loginguard.reset()
    try:
        with _anon() as client:
            client.get("/lang/it", follow_redirects=False)
            for _ in range(5):
                client.post(
                    "/login",
                    data={"username": "admin", "password": "wrong"},
                    follow_redirects=False,
                )
            response = client.post(
                "/login",
                data={"username": "admin", "password": "wrong"},
                follow_redirects=False,
            )
            assert response.status_code == 429
            assert "Troppi tentativi" in response.text
    finally:
        loginguard.reset()


def test_login_guard_counts_by_address_and_forgets_on_success():
    """
    Счёт по адресу, а не по имени, и удачный вход обнуляет счётчик.

    По имени было бы удобнее подбирающему: чередуй admin, root, user —
    и блокировка не наступит. Заодно так нельзя заблокировать вход
    настоящему администратору, перебирая его имя.
    """
    from app import loginguard

    loginguard.reset()
    try:
        # Пять попыток разрешены: пауза включается на последней из них,
        # а мешать начинает следующей
        for _ in range(4):
            assert loginguard.register_miss("10.0.0.1") == 0
        assert loginguard.wait_seconds("10.0.0.1") == 0, "пауза раньше времени"

        delay = loginguard.register_miss("10.0.0.1")
        assert delay > 0
        assert loginguard.wait_seconds("10.0.0.1") > 0

        # Соседний адрес ни при чём
        assert loginguard.wait_seconds("10.0.0.2") == 0

        # Каждое следующее превышение дольше предыдущего
        second = loginguard.register_miss("10.0.0.1")
        assert second > delay

        loginguard.register_success("10.0.0.1")
        assert loginguard.wait_seconds("10.0.0.1") == 0
        assert not loginguard.state()["blocked"]
    finally:
        loginguard.reset()


# ===========================================================================
#                        журнал устройств (syslog)
# ===========================================================================

def test_syslog_parses_what_routers_actually_send():
    """
    Разбор строки syslog.

    Формат RFC3164 старше многих читателей, и каждый производитель понял
    его по-своему. Поэтому разбор мягкий: всё, что не удалось узнать,
    остаётся в тексте сообщения. Потерять содержимое из-за неподошедшего
    выражения гораздо хуже, чем не заполнить одно поле.
    """
    from app import syslog

    row = syslog.parse(
        "<134>Aug  7 10:15:00 PionernyybufetRaduga system,info dhcp lease added")
    assert row["severity"] == 6 and row["severity_name"] == "info"
    assert row["facility"] == 16
    assert row["host"] == "PionernyybufetRaduga"
    assert row["topics"] == "system,info"
    assert row["message"] == "dhcp lease added"

    # Ошибка: уровень важности вытаскивается из того же числа
    row = syslog.parse("<131>Aug  7 10:15:01 rtr wireless,error login failure")
    assert row["severity_name"] == "error"

    # Совсем без разметки строка не теряется, а целиком идёт в сообщение
    row = syslog.parse("что-то пошло не так")
    assert row["message"] == "что-то пошло не так"
    assert row["severity_name"] == "info"

    # Кириллица не должна пострадать по дороге
    row = syslog.parse("<134>Aug  7 10:15:02 точка script,info бэкап снят")
    assert row["message"] == "бэкап снят"

    # Формат CEF. Строка настоящая, снята с живого парка: разбор написан
    # по ней, а не по документации, и это принципиально. Здесь нет PRI,
    # темы лежат в поле названия, а не в коде события, важность записана
    # словом, а само сообщение только в хвосте, в msg=.
    row = syslog.parse(
        "Aug  7 16:53:02 office-1 CEF:0|MikroTik|hAP ac lite|"
        "7.21.5 (long-term)|10|system,error,critical|High|"
        "dvchost=office-1 dvc=192.168.88.1 "
        "msg=login failure for user operator from 10.10.0.199 via winbox "
        "app=winbox duser=operator outcome=failure src=10.10.0.199"
    )
    assert row["host"] == "office-1"
    assert row["topics"] == "system,error,critical", "темы не там, где их ищут"
    assert row["message"] == "login failure for user operator from 10.10.0.199 via winbox"
    # PRI в строке нет, и без разбора важности всё числилось бы «сведениями»
    assert row["severity_name"] == "crit", "важность взята не из тем"

    # Код события это просто число, темой он не является: на живом парке
    # в колонке «тема» стояли «10» и «16», и выглядело это осмысленно
    row = syslog.parse(
        "Aug  7 16:36:04 rtr CEF:0|MikroTik|hAP|7.21.5|10|"
        "Пришло что-то на человеческом языке|Medium|msg=defconf offering lease")
    assert row["topics"] == "", "в темы попал не список тем"
    assert row["message"] == "defconf offering lease"
    assert row["severity_name"] == "warning", "важность не взята из слова"


def test_silent_tcp_connection_is_closed_and_counted(client, router):
    """
    Молчащее соединение закрывается само, а открытые считаются.

    Точка на плохом канале пропадает без FIN: сокет остаётся открытым,
    приёмник ждёт данных, которых уже не будет. Полсотни точек, каждая
    переподключается при каждом обрыве, и через сутки процесс упирается
    в предел открытых файлов. Именно так панель и легла с «Too many open
    files», а выглядело это как падение точки.
    """
    import socket

    from app import syslog
    from app.config import settings

    syslog.stop()
    settings.syslog_enabled = True
    settings.syslog_udp_port = 15573
    settings.syslog_tcp_port = 15573
    # На время проверки молчание считается долгим сразу
    idle_before = syslog.IDLE_TIMEOUT
    syslog.IDLE_TIMEOUT = 1
    syslog.start()
    try:
        quiet = socket.create_connection(("127.0.0.1", 15573), timeout=5)
        deadline = time.time() + 10
        while time.time() < deadline and syslog.state["tcp_clients"] == 0:
            time.sleep(0.1)
        assert syslog.state["tcp_clients"] == 1, "соединение не посчитано"

        # Молчим: приёмник должен закрыть его сам
        deadline = time.time() + 10
        while time.time() < deadline and syslog.state["tcp_clients"]:
            time.sleep(0.2)
        assert syslog.state["tcp_clients"] == 0, "молчащее соединение висит вечно"
        quiet.close()
    finally:
        syslog.IDLE_TIMEOUT = idle_before
        syslog.stop()


def test_syslog_receives_over_real_sockets(client, router):
    """
    Строки принимаются по UDP и TCP и доезжают до страницы.

    Проверяется настоящей отправкой в сокет, а не вызовом внутренней
    функции: половина возможных ошибок здесь как раз в разборе потока
    и в границах сообщений, а не в логике.
    """
    import socket

    from app import syslog
    from app.config import settings

    device_id = _add_device(client, router, "syslog-device")

    # Приёмник поднимаем сами, на свободных портах. Сначала гасим: если
    # приложение уже подняло его на штатных 5514 (SYSLOG_ENABLED не выключен,
    # как это бывает в CI), повторный start() ничего не сделает, и тест будет
    # стучаться в порт, которого никто не слушает.
    syslog.stop()
    settings.syslog_enabled = True
    settings.syslog_udp_port = 15571
    settings.syslog_tcp_port = 15571
    syslog.start()
    try:
        syslog._sources.refresh(force=True)

        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.sendto(b"<134>Aug  7 10:15:00 rtr system,info udp line arrived",
                   ("127.0.0.1", 15571))

        tcp = socket.create_connection(("127.0.0.1", 15571), timeout=5)
        tcp.sendall(b"<131>Aug  7 10:15:01 rtr system,error tcp line arrived\n")
        # RouterOS умеет и вариант с длиной в начале строки
        body = b"<134>Aug  7 10:15:02 rtr system,info counted line arrived"
        tcp.sendall(b"%d " % len(body) + body)

        deadline = time.time() + 10
        while time.time() < deadline:
            syslog.flush()
            rows = query("SELECT message FROM syslog WHERE device_id = ?", (device_id,))
            if len(rows) >= 3:
                break
            time.sleep(0.2)
        tcp.close()

        messages = {r["message"] for r in
                    query("SELECT message FROM syslog WHERE device_id = ?", (device_id,))}
        assert "udp line arrived" in messages, "строка по UDP не дошла"
        assert "tcp line arrived" in messages, "строка по TCP не дошла"
        assert "counted line arrived" in messages, "строка с длиной в начале не разобрана"

        page = client.get("/syslog").text
        assert "udp line arrived" in page
    finally:
        syslog.stop()


def test_syslog_survives_a_failing_write(client, router):
    """
    Ошибка записи не гасит приём журнала навсегда.

    Так и случилось на живой панели: запись упала, поток записи умер,
    приём продолжал набивать очередь, очередь переполнилась, и сутки
    строки уходили в никуда. Панель при этом выглядела здоровой, помог
    только перезапуск службы.

    Проверяем то самое: после неудачной пачки поток жив, ошибка видна
    в состоянии, а следующие строки доезжают до базы.
    """
    from app import syslog
    from app.config import settings

    device_id = _add_device(client, router, "syslog-writer")

    syslog.stop()
    settings.syslog_enabled = True
    settings.syslog_udp_port = 0          # сокеты тут не нужны
    settings.syslog_tcp_port = 15573
    syslog.state["write_errors"] = 0
    syslog.start()

    real_save = syslog.save
    calls = {"n": 0}

    def broken_save(rows):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("database is locked")
        return real_save(rows)

    try:
        syslog._sources.refresh(force=True)
        syslog.save = broken_save

        syslog.receive_for_tests(
            "<134>Aug  7 10:15:00 rtr system,info first line", "127.0.0.1")
        deadline = time.time() + 10
        while time.time() < deadline and syslog.state["write_errors"] == 0:
            time.sleep(0.2)
        assert syslog.state["write_errors"] == 1, "ошибка записи не замечена"
        assert "locked" in syslog.state["last_error"]

        # Главное: поток записи пережил ошибку и работает дальше
        assert syslog.alive(), "поток записи умер вместе с ошибкой"

        syslog.receive_for_tests(
            "<134>Aug  7 10:15:01 rtr system,info second line", "127.0.0.1")
        deadline = time.time() + 10
        while time.time() < deadline:
            rows = query("SELECT message FROM syslog WHERE device_id = ?", (device_id,))
            if any("second line" in str(r["message"]) for r in rows):
                break
            time.sleep(0.2)

        messages = {str(r["message"]) for r in
                    query("SELECT message FROM syslog WHERE device_id = ?", (device_id,))}
        assert "second line" in messages, "после ошибки запись не возобновилась"
    finally:
        syslog.save = real_save
        syslog.stop()


def test_syslog_survives_a_device_deleted_mid_flight(client, router):
    """
    Удаление точки не роняет приём журнала.

    Это и случилось на живой панели: строки точки стояли в очереди,
    точку удалили, и вся пачка отлетела по внешнему ключу. Поток записи
    умер, очередь забилась, и сутки журнал не собирался.

    Строка при этом ценна и без ссылки на карточку: в ней есть адрес,
    имя на момент приёма и сам текст. Проверяем, что она доезжает
    до базы, а ссылка снимается.
    """
    from app import syslog
    from app.database import execute_changes, forget_device_traces

    device_id = _add_device(client, router, "syslog-doomed")
    syslog._sources.refresh(force=True)

    # Строка принята, пока точка ещё есть
    syslog.receive_for_tests(
        "<134>Aug  7 10:15:00 rtr system,info line from a doomed site", "127.0.0.1")

    # ...и записывается уже после удаления
    forget_device_traces([device_id])
    execute_changes("DELETE FROM devices WHERE id = ?", (device_id,))

    syslog.flush()

    row = query_one(
        "SELECT device_id, device_name, source, message FROM syslog"
        " WHERE message = 'line from a doomed site'")
    assert row is not None, "строка потеряна вместе с удалённой точкой"
    assert row["device_id"] is None, "ссылка на удалённую точку осталась"
    assert row["device_name"] == "syslog-doomed", "имя на момент приёма стёрлось"
    assert row["source"] == "127.0.0.1"


def test_syslog_watchdog_notices_a_dead_thread(client, router):
    """
    Сторож поднимает приём, если поток остановился.

    Умерший поток никого не извещает: панель работает, страницы
    открываются, а журнал пуст. Сторож раз в полминуты сверяет список
    потоков, и здесь мы проверяем саму сверку и подъём, не дожидаясь
    его круга.
    """
    from app import syslog
    from app.config import settings

    syslog.stop()
    settings.syslog_enabled = True
    settings.syslog_udp_port = 0
    settings.syslog_tcp_port = 15574
    syslog.start()
    try:
        assert syslog.alive()

        # Останавливаем приём наполовину, как это делает умерший поток
        syslog._stop.set()
        deadline = time.time() + 5
        while time.time() < deadline and syslog.alive():
            time.sleep(0.1)
        assert not syslog.alive(), "потоки не остановились, проверять нечего"

        syslog.restart()
        assert syslog.alive(), "приём не поднялся заново"
    finally:
        syslog.stop()


def test_syslog_keeps_the_original_line(client, router):
    """
    Исходная строка сохраняется целиком, рядом с разобранными полями.

    Разбор форматов дело гадательное: RouterOS шлёт то BSD, то CEF, а на
    практике выяснилось, что и версии ведут себя по-разному. Если поля
    разобрались неверно, восстановить содержимое можно только из исходной
    строки, поэтому она хранится всегда.
    """
    from app import syslog

    device_id = _add_device(client, router, "raw-keeper")
    syslog._sources.refresh(force=True)

    line = ("Aug  7 10:15:00 rtr CEF:0|MikroTik|hAP ac lite|7.21.5 (long-term)|10|"
            "system,info|Low|dvchost=rtr msg=user admin logged in from 10.0.0.5 "
            "app=winbox")
    syslog.receive_for_tests(line, "127.0.0.1")
    syslog.flush()

    row = query_one(
        "SELECT raw, message, topics FROM syslog WHERE device_id = ? ORDER BY id DESC",
        (device_id,))
    assert row is not None, "строка не сохранилась"
    assert row["raw"] == line, "исходная строка потеряна"
    assert row["topics"] == "system,info"
    assert "logged in" in row["message"]


def test_syslog_ignores_strangers():
    """
    Строки с чужих адресов не принимаются.

    Syslog ничем не подписан: кто дотянулся до порта, тот и пишет в журнал.
    Открытый для всех приёмник это приглашение забить диск, поэтому по
    умолчанию принимаем только от заведённых устройств.
    """
    from app import syslog

    syslog._sources.refresh(force=True)
    before = query_one("SELECT COUNT(*) AS c FROM syslog")["c"]
    dropped = syslog.state["dropped"]

    syslog.receive_for_tests("<134>Aug  7 10:00:00 rtr system,info привет", "203.0.113.7")
    syslog.flush()

    after = query_one("SELECT COUNT(*) AS c FROM syslog")["c"]
    assert after == before, "строка с чужого адреса попала в журнал"
    assert syslog.state["dropped"] > dropped


def test_syslog_feed_scrolls_instead_of_paging(client, router):
    """
    Журнал устройств это лента, а не страницы.

    Страницы годятся там, где данные стоят на месте. В потоке они врут:
    пока человек читает вторую страницу, сверху добавляются новые строки,
    всё съезжает, и одну и ту же запись можно увидеть дважды или пропустить.
    Поэтому свежие внизу, старые подгружаются при прокрутке вверх.
    """
    from app import syslog
    from app.database import execute

    _add_device(client, router, "feed-device")
    syslog._sources.refresh(force=True)
    execute("DELETE FROM syslog")

    for number in range(420):
        syslog.receive_for_tests(
            f"<134>Aug  7 10:00:00 rtr system,info строка {number}", "127.0.0.1")
    syslog.flush()

    page = client.get("/syslog").text
    assert 'class="pager"' not in page, "листалка вернулась в ленту"
    # Показывается последняя порция, а не всё сразу
    assert "строка 419" in page and "строка 0<" not in page
    # Свежие внизу: так читают любой журнал
    assert page.index("строка 120") < page.index("строка 419")
    # И видно, что выше что-то есть
    assert "more above, scroll up" in page

    ids = [r["id"] for r in query("SELECT id FROM syslog ORDER BY id")]

    # Старые строки: отдаются по возрастанию, чтобы страница вставила их
    # сверху одним куском, не переставляя уже показанное
    older = client.get(f"/api/syslog?before={ids[200]}&limit=50").json()
    assert len(older["rows"]) == 50
    assert older["rows"] == sorted(older["rows"], key=lambda r: r["id"])
    assert all(r["id"] < ids[200] for r in older["rows"])
    assert older["first"] == older["rows"][0]["id"], "нет якоря для следующей порции"

    # Новые строки для живой ленты
    newer = client.get(f"/api/syslog?after={ids[-5]}&limit=50").json()
    assert [r["id"] for r in newer["rows"]] == ids[-4:]

    # Фильтры действуют и на подгрузку старых, иначе лента показывала бы
    # не то, что человек выбрал
    filtered = client.get(f"/api/syslog?before={ids[200]}&q=строка 15").json()
    assert filtered["rows"], "фильтр отсёк всё"
    assert all("строка 15" in r["message"] for r in filtered["rows"])


def test_syslog_source_can_be_allowed_by_hand(client, router):
    """
    Чужой адрес разрешается кнопкой и привязывается к точке по имени.

    Роутер выбирает отправителя по маршруту до панели, и в туннеле это
    его туннельный адрес, а не тот, по которому панель к нему обращается.
    Заставлять человека править .env ради этого неправильно, а принимать
    молча со всех адресов нельзя: syslog ничем не заверен.
    """
    from app import syslog
    from app.database import execute

    device_id = _add_device(client, router, "tunnel-device")
    # Устройство подписывается своим identity, панель его уже знает
    execute("UPDATE devices SET identity = ? WHERE id = ?", ("PionernyybufetRaduga", device_id))
    syslog._sources.refresh(force=True)
    syslog.state["rejected"].clear()

    line = "<134>Aug  7 10:15:00 PionernyybufetRaduga system,info из туннеля"
    syslog.receive_for_tests(line, "10.8.0.34")
    syslog.flush()

    assert "10.8.0.34" in syslog.state["rejected"], "адрес не попал в отвергнутые"
    assert syslog.state["rejected"]["10.8.0.34"]["host"] == "PionernyybufetRaduga", \
        "имя отправителя не запомнено, человеку не по чему решать"

    # Страница показывает адрес и предлагает его принять
    page = client.get("/syslog").text
    assert "10.8.0.34" in page and "PionernyybufetRaduga" in page

    r = client.post("/api/syslog/sources",
                    json={"address": "10.8.0.34", "host": "PionernyybufetRaduga"})
    assert r.status_code == 200, r.text
    assert r.json()["device_id"] == device_id, "точка не опознана по имени"

    # Теперь строки принимаются и сразу привязаны к устройству
    syslog.receive_for_tests(line, "10.8.0.34")
    syslog.flush()
    row = query_one("SELECT device_id, message FROM syslog ORDER BY id DESC")
    assert row["device_id"] == device_id
    assert row["message"] == "из туннеля"
    assert "10.8.0.34" not in syslog.state["rejected"], "адрес остался в отвергнутых"

    # И перестают, когда адрес убрали
    assert client.post("/api/syslog/sources/delete",
                       json={"address": "10.8.0.34"}).status_code == 200
    before = query_one("SELECT COUNT(*) AS c FROM syslog")["c"]
    syslog.receive_for_tests(line, "10.8.0.34")
    syslog.flush()
    assert query_one("SELECT COUNT(*) AS c FROM syslog")["c"] == before


def test_syslog_sender_name_wins_over_source_address(client, router):
    """
    Строку подписывает имя отправителя, а не адрес, с которого она пришла.

    За хабом SSTP стоит весь парк, хаб подставляет в отправителя свой
    адрес, и этот адрес заведён в панели как устройство. Пока адрес
    побеждал имя, журнал всех точек был подписан хабом, и найти в нём
    что-либо по точке было нельзя.
    """
    from app import syslog
    from app.database import execute

    # Порядок важен: адрес у заглушки один на всех, и по адресу панель
    # находит заведённое последним. Значит хаб должен быть последним,
    # иначе проверка прошла бы и без починки.
    site_id = _add_device(client, router, "NV st. 253")
    execute("UPDATE devices SET identity = '' WHERE id = ?", (site_id,))
    hub_id = _add_device(client, router, "hub-sstp")
    syslog._sources.refresh(force=True)

    by_address, _, allowed = syslog._sources.match("127.0.0.1")
    assert allowed and by_address == hub_id, "по адресу должен находиться хаб"

    # Пробел в имени узла syslog не пропускает, RouterOS его выбрасывает:
    # точка «NV st. 253» приезжает как «NVst.253»
    syslog.receive_for_tests(
        "<134>Aug  7 10:15:00 NVst.253 system,info из-за хаба", "127.0.0.1")
    syslog.flush()

    row = query_one("SELECT device_id, device_name FROM syslog ORDER BY id DESC")
    assert row["device_id"] == site_id, "строка подписана не той точкой"
    assert row["device_name"] == "NV st. 253"


def test_report_picker_lays_points_out_by_group(client, router):
    """
    Выбор отдельных точек разложен по группам, и одинаково в обоих отчётах.

    Плоский список на полсотни площадок приходилось читать целиком: имена
    похожие, а группа была видна только припиской справа от имени. Теперь
    у каждой группы заголовок, и он же служит якорем при выборе.

    Точки без группы идут последними: это остаток, а не раздел наравне
    с остальными.
    """
    import re
    from app.database import execute

    client.get("/lang/en", follow_redirects=False)
    north_name = f"North-{router.port}"
    city_name = f"City-{router.port}"
    north = client.post("/api/groups", data={"name": north_name}).json()["id"]
    city = client.post("/api/groups", data={"name": city_name}).json()["id"]

    north_site = f"tower-{router.port}"
    city_site = f"shop-{router.port}"
    ungrouped_site = f"ungrouped-{router.port}"
    at_north = _add_device(client, router, north_site)
    at_city = _add_device(client, router, city_site)
    homeless = _add_device(client, router, ungrouped_site)
    execute("UPDATE devices SET group_id = ? WHERE id = ?", (north, at_north))
    execute("UPDATE devices SET group_id = ? WHERE id = ?", (city, at_city))
    execute("UPDATE devices SET group_id = NULL WHERE id = ?", (homeless,))

    # Оба отчёта берут один и тот же кусок разметки: разъехаться им нельзя,
    # иначе привыкший к одному списку в другом будет искать заново
    for url in ("/monitoring/report", "/monitoring/summary"):
        page = client.get(url).text
        assert "Individual sites" in page, f"{url}: выбора точек нет вовсе"

        # Проверяем правило, а не готовый список: база в общем прогоне
        # несёт следы соседних тестов, и сверка с тремя именами была бы
        # зелёной в одиночку и красной вместе со всеми
        headings = re.findall(r'dev-group-name">([^<]+)<', page)
        assert {north_name, city_name} <= set(headings), \
            f"{url}: заголовков групп нет: {headings}"
        assert headings[-1] == "No group", \
            f"{url}: остаток без группы должен идти последним: {headings}"
        named = headings[:-1]
        assert named == sorted(named, key=str.casefold), \
            f"{url}: группы не по алфавиту: {named}"

        # Точка стоит под своей группой, а не просто где-то на странице
        blocks = dict(zip(headings, re.split(r'dev-group-name">[^<]+<', page)[1:]))
        assert north_site in blocks[north_name], f"{url}: point missing from its group"
        assert city_site in blocks[city_name], f"{url}: point missing from its group"
        assert ungrouped_site in blocks["No group"], f"{url}: ungrouped site missing"


def test_syslog_cef_keeps_the_whole_name_of_the_point(client, router):
    """
    В CEF-строке имя точки берётся целиком, вместе с пробелами.

    Заголовок syslog отдаёт только первое слово: пробел там разделяет поля,
    и «Sergeeva N. N. Tekhnolog» приезжает как «Sergeeva». Ни с одним
    identity такое не совпадает, поэтому строки точки оставались без имени
    и в журнале были подписаны адресом хаба, через который пришли. Целое
    имя лежит в dvchost, и оно сильнее заголовка.
    """
    from app import syslog
    from app.database import execute

    # Хаб заведён последним: по адресу заглушки панель находит именно его,
    # значит без починки строка досталась бы хабу, а не точке
    site_id = _add_device(client, router, "Сергеева")
    execute("UPDATE devices SET identity = ? WHERE id = ?",
            ("Sergeeva N. N. Tekhnolog", site_id))
    _add_device(client, router, "hub-sstp")
    syslog._sources.refresh(force=True)

    syslog.receive_for_tests(
        "Sep 13 07:04:59 Sergeeva N. N. Tekhnolog "
        "CEF:0|MikroTik|hAP ac lite|7.23.5 (long-term)|34|sstp,ppp,info|Low|"
        "dvchost=Sergeeva N. N. Tekhnolog dvc=192.168.124.1 "
        "msg=discount34: authenticated", "127.0.0.1")
    syslog.flush()

    row = query_one("SELECT device_id, device_name, topics, message "
                    "FROM syslog ORDER BY id DESC")
    assert row["device_id"] == site_id, "строка подписана не той точкой"
    assert row["device_name"] == "Сергеева"
    assert row["topics"] == "sstp,ppp,info"
    assert row["message"] == "discount34: authenticated"


def test_syslog_cef_without_dvchost_reads_the_whole_header():
    """
    Без dvchost имя всё равно достаётся целиком.

    Поле необязательное, а имя в CEF-строке стоит ещё и до самого «CEF:0|».
    Разбор syslog успевает откусить от него первое слово, поэтому остаток
    надо приклеить обратно: иначе потеряется ровно то же, что терялось
    с dvchost, только тише.
    """
    from app.syslog import parse

    row = parse("Sep 13 07:04:59 NV st. 253 CEF:0|MikroTik|hAP ac lite|"
                "7.21.5|10|script,info|Low|msg=lte-watchdog: panel unreachable")
    assert row["host"] == "NV st. 253"
    assert row["message"] == "lte-watchdog: panel unreachable"


def test_syslog_highlighting_rules(client, router):
    """
    Подсветка: побеждает первое подошедшее правило.

    Порядок задаёт человек, и «первое сверху» это единственный порядок,
    который не надо объяснять.
    """
    from app import syslog

    assert client.post("/api/syslog/rules", json={
        "pattern": "login failure", "color": "err", "note": "подбор пароля"}).status_code == 200
    assert client.post("/api/syslog/rules", json={
        "pattern": "login", "color": "warn"}).status_code == 200

    rules = syslog.rules()
    assert len(rules) >= 2
    assert syslog.match_color("login failure for user admin", rules) == "err"
    assert syslog.match_color("login ok", rules) == "warn"
    assert syslog.match_color("dhcp lease added", rules) == ""

    # Кривое выражение отвергается сразу, а не при первом совпадении
    bad = client.post("/api/syslog/rules",
                      json={"pattern": "(unclosed", "is_regex": True, "color": "err"})
    assert bad.status_code == 400

    # Выключенное правило не красит. Правило ищем по образцу, а не по номеру
    # в списке: рядом живут правила из других тестов и предлагаемое панелью
    rule_id = next(r["id"] for r in rules if r["pattern"] == "login failure")
    assert client.post(f"/api/syslog/rules/{rule_id}/toggle").status_code == 200
    assert syslog.match_color("login failure for user admin", syslog.rules()) == "warn"
    assert client.post(f"/api/syslog/rules/{rule_id}/delete").status_code == 200


def test_every_rule_colour_is_paintable(client, router):
    """
    Каждый цвет из списка доходит до ленты и до таблицы стилей.

    Список цветов, класс в разметке и правило в CSS живут в трёх разных
    местах, и добавить цвет забыв про третье слишком легко: правило
    сохранится, а строка останется чёрной, и понять почему можно только
    в инструментах браузера.
    """
    from pathlib import Path

    from app import i18n, syslog
    from app.config import BASE_DIR
    from app.routes.syslog import COLORS

    css = Path(BASE_DIR, "static", "app.css").read_text(encoding="utf-8")

    english_names = {
        "err": "red", "warn": "yellow", "orange": "orange", "ok": "green",
        "teal": "teal", "info": "blue", "purple": "purple", "pink": "pink",
        "muted": "grey",
    }
    for key, name in COLORS.items():
        assert name == english_names[key]
        pattern = f"проверка цвета {key}"
        answer = client.post("/api/syslog/rules", json={"pattern": pattern, "color": key})
        assert answer.status_code == 200, (key, answer.text)
        assert syslog.match_color(pattern.upper(), syslog.rules()) == key

        assert f".sl-{key} " in css or f".sl-{key}\n" in css or f".sl-{key}{{" in css, key
        assert f".c-line.sl-{key}" in css, key
        # Название цвета человек читает в списке, значит оно переводится
        assert i18n.translate_text(name, "it") != name, name

    # Незнакомый цвет по-прежнему отвергается: список закрытый намеренно
    assert client.post("/api/syslog/rules", json={
        "pattern": "хаки", "color": "khaki"}).status_code == 400




def test_hidden_lines_stay_in_the_database(client, router):
    """
    Правило «не показывать» убирает строки из ленты, но не из базы.

    Разница принципиальная: человек прячет шум, а не удаляет историю.
    Выключил правило или поставил галочку «показать скрытые», и всё
    вернулось. Поэтому же скрытые строки остаются в выгрузке текстом.
    """
    from app import syslog
    from app.database import execute, query_one

    execute("DELETE FROM syslog")
    execute("DELETE FROM syslog_rules")
    syslog.forget_rules()

    noisy = ("<134>Aug  7 10:15:00 точка-шум system,info,account "
             "user operator logged in from 10.10.0.5 via api")
    useful = "<134>Aug  7 10:15:01 точка-шум system,error фатальная ошибка"

    device_id = _add_device(client, router, "hide-device")
    syslog.allow_source("127.0.0.1", device_id)
    syslog.receive_for_tests(noisy, "127.0.0.1")
    syslog.receive_for_tests(useful, "127.0.0.1")
    syslog.flush()

    stored = query_one("SELECT COUNT(*) AS c FROM syslog")["c"]
    assert stored == 2, "строки не записались, проверять нечего"

    assert client.post("/api/syslog/rules", json={
        "pattern": "logged in from .* via api", "is_regex": True,
        "action": "hide", "note": "входы панели"}).status_code == 200

    page = client.get("/syslog")
    assert page.status_code == 200
    assert "фатальная ошибка" in page.text
    # Ищем кусок самой строки, а не образец правила: образец в таблице правил
    # на этой же странице виден всегда
    assert "user operator" not in page.text, "скрытая строка всё равно показана"

    # Но в базе она на месте, и по галочке показывается снова
    assert query_one("SELECT COUNT(*) AS c FROM syslog")["c"] == stored
    assert "user operator" in client.get("/syslog?hidden=1").text

    # Живая лента прячет то же самое, иначе строка вернулась бы через минуту
    feed = client.get("/api/syslog?after=0").json()
    assert all("logged in from" not in r["message"] for r in feed["rows"])
    assert any("фатальная ошибка" in r["message"] for r in feed["rows"])

    execute("DELETE FROM syslog_rules")
    syslog.forget_rules()


def test_drop_rule_refuses_the_line_at_the_door(client, router):
    """
    Правило «не сохранять» отбрасывает строку до записи в базу.

    В этом весь смысл: шум не должен занимать место и вытеснять полезное
    из потолка хранения. Считается он отдельно от потерянного, потому что
    «выкинули по правилу» и «не справились» это разные новости.
    """
    from app import syslog
    from app.database import execute, query_one

    execute("DELETE FROM syslog")
    execute("DELETE FROM syslog_rules")
    syslog.forget_rules()

    device_id = _add_device(client, router, "drop-device")
    syslog.allow_source("127.0.0.1", device_id)

    assert client.post("/api/syslog/rules", json={
        "pattern": "via api", "action": "drop"}).status_code == 200

    before = syslog.state["ignored"]
    syslog.receive_for_tests(
        "<134>Aug  7 10:15:00 точка system,info,account user operator logged in "
        "from 10.10.0.5 via api", "127.0.0.1")
    syslog.receive_for_tests(
        "<134>Aug  7 10:15:01 точка system,error нужная строка", "127.0.0.1")
    syslog.flush()

    rows = [r["message"] for r in query("SELECT message FROM syslog")]
    assert any("нужная строка" in m for m in rows)
    assert not any("via api" in m for m in rows), "строка попала в базу"
    assert syslog.state["ignored"] == before + 1, "отброшенное не посчитано"
    assert query_one("SELECT COUNT(*) AS c FROM syslog")["c"] == 1

    execute("DELETE FROM syslog_rules")
    syslog.forget_rules()


def test_builtin_rule_is_offered_once_and_stays_off(client):
    """
    Предлагаемое правило заводится выключенным и не возвращается после удаления.

    Выключенным, потому что решение прятать часть журнала принимает человек.
    Не возвращается, потому что панель, которая раз за разом восстанавливает
    убранное, воспринимается как сломанная.
    """
    from app import syslog
    from app.database import execute, query_one

    execute("DELETE FROM syslog_rules")
    execute("DELETE FROM syslog_builtin")
    syslog.forget_rules()

    assert syslog.install_builtin_rules() == 1
    rule = query_one("SELECT * FROM syslog_rules WHERE builtin = 'api-login'")
    assert rule, "правило не появилось"
    assert rule["enabled"] == 0, "панель сама спрятала часть журнала"
    assert rule["action"] == "hide"

    # Второй запуск ничего не добавляет
    assert syslog.install_builtin_rules() == 0

    execute("DELETE FROM syslog_rules WHERE builtin = 'api-login'")
    assert syslog.install_builtin_rules() == 0, "удалённое правило вернулось"
    syslog.forget_rules()


def test_syslog_prune_respects_both_limits():
    """
    Чистка журнала: и по сроку, и по числу строк.

    Ограничений два, и оба нужны. Срок отвечает на вопрос «сколько держим
    историю», потолок спасает диск, когда одна точка за ночь пишет миллион
    строк об одной и той же ошибке.
    """
    from app import syslog
    from app.database import execute

    execute("DELETE FROM syslog")
    for number in range(30):
        execute(
            "INSERT INTO syslog (ts, device_name, message, severity, severity_name) "
            "VALUES (datetime('now'), 'точка', ?, 6, 'info')", (f"строка {number}",))
    # Старьё, которое должно уехать по сроку
    execute(
        "INSERT INTO syslog (ts, device_name, message, severity, severity_name) "
        "VALUES (datetime('now', '-90 days'), 'точка', 'древняя строка', 6, 'info')")

    assert syslog.prune(days=30, max_rows=0) == 1, "старая строка не удалилась"
    assert syslog.prune(days=0, max_rows=10) == 20, "потолок по числу строк не сработал"

    left = query("SELECT message FROM syslog ORDER BY id")
    assert len(left) == 10
    # Остаются свежие, а не первые попавшиеся
    assert left[-1]["message"] == "строка 29"


def test_syslog_needs_permission(client, router):
    """Журнал устройств закрыт отдельным правом: в строках бывают адреса."""
    _make_user(client, "logreader", ["devices.view"])
    with _as("logreader") as limited:
        assert limited.get("/syslog").status_code == 403
        assert limited.get("/api/syslog").status_code == 403


def test_logging_action_configures_the_router(router):
    """
    Действие «Слать журнал в панель» прописывает на устройстве получателя.

    Повторный запуск не плодит дубли: получатель и правила называются
    узнаваемо, и действие переписывает своё, не трогая чужие настройки
    логирования. На точке может стоять отправка ещё куда-то.
    """
    from app.actions import act_logging_to_panel

    device = _device(router)
    params = {
        "address": "10.10.0.5", "port": "5514",
        "protocol": "udp", "topics": "info,error",
    }
    with MikroTik(device, "s3cret") as mt:
        act_logging_to_panel(mt, device, params)

    assert len(router.log_actions) == 1, "получатель не создан"
    action = router.log_actions[0]
    assert action["remote"] == "10.10.0.5"
    assert action["remote-port"] == "5514"
    assert action["remote-protocol"] == "udp"
    assert {r["topics"] for r in router.log_rules} == {"info", "error"}

    # Формат в седьмой версии задаётся через remote-log-format. Флага
    # bsd-syslog там нет вовсе, и попытка его выставить валит всю команду:
    # именно так это и выяснилось, на полусотне живых точек сразу.
    #
    # По умолчанию ставится CEF, а не BSD. Это не выбор из документации:
    # с форматом по умолчанию строки до панели не доходили, а с CEF пошли.
    # Здесь стоит то, что проверено на живом парке.
    assert action.get("remote-log-format") == "cef"
    assert "bsd-syslog" not in action

    # Отправитель закрепляется за адресом, по которому панель знает точку.
    # Иначе роутер возьмёт адрес интерфейса, через который лежит маршрут
    # до панели, и та молча отбросит строки как чужие.
    assert action.get("src-address") == "127.0.0.1"

    # Второй запуск ничего не дублирует
    with MikroTik(device, "s3cret") as mt:
        act_logging_to_panel(mt, device, params)
    assert len(router.log_actions) == 1, "получатель задублировался"
    assert len(router.log_rules) == 2, "правила задублировались"


def test_audit_details_are_readable(client, router):
    """
    В журнале действий человеческий текст, а не JSON.

    Раньше туда клался словарь параметров как есть, и в истории стояло
    `{"channel": "long-term"}`, а у действий без параметров и вовсе `{}`.
    Пустые скобки это чистый мусор, а JSON читается медленнее, чем
    собственная подпись поля.
    """
    from app.actions import REGISTRY, describe_params

    # Действие без параметров не оставляет следа в колонке подробностей
    assert describe_params(REGISTRY["check"], {}) == ""

    described = describe_params(REGISTRY["logging_to_panel"], {
        "address": "10.10.0.5", "port": "5514",
        "protocol": "udp", "log_format": "cef", "topics": "error,warning"})
    assert "Panel address: 10.10.0.5" in described
    # У выпадающих списков подпись, а не внутреннее значение
    assert "Protocol: UDP" in described and "Format: CEF" in described

    # Галочки словами, а не единицей
    described = describe_params(REGISTRY["upgrade_ros"],
                                {"channel": "long-term", "make_backup": "1"})
    assert "Take a backup before upgrading: yes" in described
    # Длинное пояснение канала в журнал не тащим, там нужно само значение
    assert "Update channel: long-term" in described
    assert "maximum stability" not in described

    # Пароли не попадают в журнал ни при каких обстоятельствах
    described = describe_params(REGISTRY["run_source"],
                                {"source": ":log info x", "password": "secret"})
    assert "secret" not in described

    # Длинные значения обрезаются: журнал читают строкой
    described = describe_params(REGISTRY["run_source"], {"source": "x" * 400})
    assert len(described) < 200 and described.endswith("...")


def test_history_translates_action_parameter_summaries(client, router):
    """I dettagli composti delle azioni restano traducibili nella cronologia."""
    from app.actions import REGISTRY, describe_params
    from app.database import log_audit

    client.get("/lang/it", follow_redirects=False)
    try:
        script = describe_params(REGISTRY["remove_script"], {
            "script_name": "temp-reboot-script",
            "kind": "script",
        })
        upgrade = describe_params(REGISTRY["upgrade_ros"], {
            "make_backup": "1",
            "download_timeout": "1800",
            "wait_back": "360",
            "upgrade_routerboard": "1",
            "batch_size": "5",
            "batch_pause": "20",
        })
        log_audit("admin", "Started: " + REGISTRY["remove_script"].label,
                  "translation-smoke-test", script)
        log_audit("admin", "Started: " + REGISTRY["upgrade_ros"].label,
                  "translation-smoke-test", upgrade)

        page = unescape(client.get("/history?q=translation-smoke-test").text)

        assert "Nome sul dispositivo: temp-reboot-script" in page
        assert "Cosa eliminare: script" in page
        assert "Esegui un backup prima dell'aggiornamento: sì" in page
        assert "Attesa download pacchetti, secondi: 1800" in page
        assert "Attesa ritorno dispositivo, secondi: 360" in page
        assert "Aggiorna anche il bootloader RouterBOOT: sì" in page
        assert "Aggiorna in gruppi di dispositivi: 5" in page
        assert "Pausa tra i batch, in secondi: 20" in page
    finally:
        client.get("/lang/ru", follow_redirects=False)






def test_highlight_rule_audit_keeps_the_pattern(client, router):
    """
    В истории у правила журнала стоит образец, а не внутренний номер.

    «Удалено правило журнала · 5» через месяц не говорит ничего,
    а «login failure» говорит.
    """
    assert client.post("/api/syslog/rules", json={
        "pattern": "истории нужен образец", "color": "warn"}).status_code == 200
    rule_id = [r for r in query("SELECT id, pattern FROM syslog_rules")
               if r["pattern"] == "истории нужен образец"][0]["id"]

    assert client.post(f"/api/syslog/rules/{rule_id}/toggle").status_code == 200
    row = query_one("SELECT target, details FROM audit_log "
                    "WHERE action = 'Log rule changed' ORDER BY id DESC")
    assert row["target"] == "истории нужен образец"
    assert row["details"] == "disabled"

    assert client.post(f"/api/syslog/rules/{rule_id}/delete").status_code == 200
    row = query_one("SELECT target FROM audit_log "
                    "WHERE action = 'Log rule removed' ORDER BY id DESC")
    assert row["target"] == "истории нужен образец"


def test_logging_off_removes_only_our_own(router):
    """
    Отмена отправки убирает своё и не трогает чужое.

    На точке может стоять отправка ещё куда-то, к своему сборщику. Снести
    её заодно значит незаметно оставить человека без логов там, где он
    их ждёт.
    """
    from app.actions import act_logging_off, act_logging_to_panel

    device = _device(router)
    params = {
        "address": "10.10.0.5", "port": "5514", "protocol": "udp",
        "topics": "info,error",
    }

    # Чужая настройка логирования, которую трогать нельзя
    router.log_actions.append({".id": "*99", "name": "tosyslog", "target": "remote",
                               "remote": "10.10.0.199"})
    router.log_rules.append({".id": "*99", "action": "tosyslog", "topics": "warning"})

    with MikroTik(device, "s3cret") as mt:
        act_logging_to_panel(mt, device, params)
        assert len(router.log_actions) == 2

        act_logging_off(mt, device, {"name": "tikpilot"})
        assert [a["name"] for a in router.log_actions] == ["tosyslog"], (
            "убрали чужого получателя"
        )
        assert [r["action"] for r in router.log_rules] == ["tosyslog"], (
            "убрали чужие правила"
        )

        # Повторный запуск на чистом устройстве — это «нечего убирать».
        again = act_logging_off(mt, device, {"name": "tikpilot"})
        assert "No logging destination" in again

        # Встроенных получателей RouterOS действие не трогает.
        with pytest.raises(DeviceError, match="built-in RouterOS destination"):
            act_logging_off(mt, device, {"name": "memory"})
        assert [a["name"] for a in router.log_actions] == ["tosyslog"]


def test_logging_action_survives_routeros_6(router):
    """
    На шестой версии формат задаётся другим параметром.

    В седьмой это `remote-log-format`, в шестой отдельный флаг `bsd-syslog`,
    и чужой параметр роутер отвергает целиком, вместе со всей командой.
    Спрашивать версию не нужно: действие пробует оба и молча пропускает то,
    чего эта версия не знает.
    """
    from app.actions import act_logging_to_panel

    router.version = "6.49.10"
    device = _device(router)

    params = {
        "address": "10.10.0.5", "port": "5514", "protocol": "udp",
        "log_format": "bsd-syslog", "topics": "info",
    }
    with MikroTik(device, "s3cret") as mt:
        act_logging_to_panel(mt, device, params)

    action = router.log_actions[0]
    assert action.get("bsd-syslog") == "yes"
    assert "remote-log-format" not in action


# ===========================================================================
#                        терминал по SSH
# ===========================================================================

def _terminal_device(client, port: int, name: str = "ssh-device") -> int:
    """Устройство, указывающее на заглушку SSH."""
    from app.crypto import encrypt
    from app.database import execute

    return execute(
        "INSERT INTO devices (name, host, ssh_port, username, password_enc, "
        "created_at, updated_at) VALUES (?,?,?,?,?,datetime('now'),datetime('now'))",
        (name, "127.0.0.1", port, "tikpilot", encrypt("s3cret")),
    )


def _terminal_read(ws, needle: str, tries: int = 30) -> str:
    """Читать из сокета, пока не появится нужное или не кончится терпение."""
    import json

    got = ""
    for _ in range(tries):
        message = json.loads(ws.receive_text())
        if message["type"] == "error":
            return "ОШИБКА: " + message["text"]
        if message["type"] == "data":
            got += message["text"]
            if needle in got:
                break
    return got


def test_terminal_talks_to_a_real_ssh_server(client, router):
    """
    Терминал доводит нажатия до устройства и возвращает вывод.

    Проверяется настоящим сервером SSH, а не моком: половина возможных
    ошибок здесь в рукопожатии, запросе псевдотерминала и кодировках,
    а мок принял бы любую из них.
    """
    import json

    from tests.fake_ssh import FakeSSH

    ssh = FakeSSH()
    try:
        device_id = _terminal_device(client, ssh.port)

        with client.websocket_connect(f"/ws/terminal/{device_id}") as ws:
            assert "[admin@MikroTik]" in _terminal_read(ws, "MikroTik"), "нет приглашения"

            ws.send_text(json.dumps({"type": "data", "text": "/system/identity/print\r"}))
            assert "name: MikroTik" in _terminal_read(ws, "name: MikroTik")

        # Открытие, набранная команда и закрытие видны в журнале действий:
        # терминал обходит подтверждения, поэтому след обязателен
        actions = [r["action"] for r in query(
            "SELECT action FROM audit_log WHERE target = 'ssh-device' ORDER BY id")]
        assert "Terminal opened" in actions
        assert "Terminal command" in actions

        typed = query_one(
            "SELECT details FROM audit_log WHERE action = 'Terminal command' "
            "ORDER BY id DESC")
        assert typed["details"] == "/system/identity/print"
    finally:
        ssh.stop()


def test_ssh_handshake_failure_says_what_happened(client, router):
    """
    «No existing session» превращается в объяснение и вторую попытку.

    Так падала массовая команда на половине парка: соединение по TCP
    устанавливалось, а рукопожатие SSH не доезжало, и человек получал
    строку, по которой невозможно догадаться, что дело во времени.

    Проверяем оба лекарства: понятный текст и одну повторную попытку
    (сорванное рукопожатие обычно проходит со второго раза).
    """
    import paramiko

    from app import terminal

    device_id = _add_device(client, router, "ssh-handshake")
    device = dict(query_one("SELECT * FROM devices WHERE id = ?", (device_id,)))

    tries = {"n": 0}

    def flaky(self, **kwargs):  # noqa: ANN001 - подменяем метод paramiko
        tries["n"] += 1
        raise paramiko.SSHException("No existing session")

    real_connect = paramiko.SSHClient.connect
    try:
        paramiko.SSHClient.connect = flaky
        try:
            terminal.connect(device)
        except terminal.TerminalError as exc:
            text = str(exc)
        else:
            raise AssertionError("подключение должно было не удаться")

        assert tries["n"] == 2, "повторной попытки не было"
        assert "No existing session" not in text, text
        assert "SSH handshake" in text, text
        assert "smaller groups" in text, text
    finally:
        paramiko.SSHClient.connect = real_connect


def test_terminal_refuses_when_the_host_key_changed(client, router):
    """
    Смена ключа устройства останавливает подключение.

    Так выглядит подмена. Так же выглядит и законная перезаливка роутера,
    поэтому текст ошибки говорит про обе возможности, а забыть ключ можно
    кнопкой.
    """
    import json

    from app.database import execute
    from tests.fake_ssh import FakeSSH

    ssh = FakeSSH()
    try:
        device_id = _terminal_device(client, ssh.port, "key-device")

        # Первое подключение запоминает ключ
        with client.websocket_connect(f"/ws/terminal/{device_id}") as ws:
            _terminal_read(ws, "MikroTik")
        remembered = query_one(
            "SELECT fingerprint FROM ssh_hosts WHERE device_id = ?", (device_id,))
        assert remembered, "ключ не запомнился"

        # Подменяем запомненный отпечаток: для панели это то же самое,
        # что смена ключа на устройстве
        execute("UPDATE ssh_hosts SET fingerprint = ? WHERE device_id = ?",
                ("ssh-rsa SHA256:чужой", device_id))

        with client.websocket_connect(f"/ws/terminal/{device_id}") as ws:
            answer = json.loads(ws.receive_text())
            assert answer["type"] == "error"
            assert "host key has changed" in answer["text"]

        # Кнопка «забыть ключ» возвращает возможность подключиться
        assert client.post(f"/api/terminal/{device_id}/forget-key").status_code == 200
        with client.websocket_connect(f"/ws/terminal/{device_id}") as ws:
            assert "[admin@MikroTik]" in _terminal_read(ws, "MikroTik")
    finally:
        ssh.stop()


def test_terminal_needs_permission_and_scope(client, router):
    """
    Терминал закрыт отдельным правом и уважает область видимости.

    Это самая опасная возможность панели: она обходит подтверждения
    массовых действий. В набор прав по умолчанию не входит.
    """
    import json

    from tests.fake_ssh import FakeSSH

    ssh = FakeSSH()
    try:
        device_id = _terminal_device(client, ssh.port, "scope-device")
        _make_user(client, "nopower", ["devices.view"])

        with _as("nopower") as limited:
            assert limited.get("/terminal").status_code == 403

            # И через сокет тоже: спрятанная кнопка это не защита
            with limited.websocket_connect(f"/ws/terminal/{device_id}") as ws:
                answer = json.loads(ws.receive_text())
                assert answer["type"] == "error"
                assert "permission" in answer["text"].lower()
    finally:
        ssh.stop()


def test_ssh_port_is_set_from_the_device_form(client, router):
    """
    Порт SSH задаётся в карточке и доезжает до самого подключения.

    Просьба со стороны (issue #1): в живых сетях SSH почти никогда не на
    двадцать втором. Колонка в базе была с самого начала и терминал её
    читал, а задать её было нечем: в форме поля нет, API его не принимал.
    Значит, у всех, кто не лез в базу руками, там намертво стояло 22.
    """
    from tests.fake_ssh import FakeSSH

    ssh = FakeSSH()
    try:
        # Заводим точку так же, как это делает человек: через форму
        answer = client.post("/api/devices", data={
            "name": "порт-ssh", "host": "127.0.0.1", "api_port": str(router.port),
            "ssh_port": str(ssh.port), "username": "tikpilot", "password": "s3cret",
            "enabled": "1",
        })
        device_id = answer.json()["id"]
        assert query_one("SELECT ssh_port FROM devices WHERE id=?",
                         (device_id,))["ssh_port"] == ssh.port

        # И подключение действительно уходит на этот порт, а не на 22
        with client.websocket_connect(f"/ws/terminal/{device_id}") as ws:
            assert "[admin@MikroTik]" in _terminal_read(ws, "MikroTik")

        # Правка карточки порт не теряет и умеет его менять
        client.post(f"/api/devices/{device_id}/update", data={
            "name": "порт-ssh", "host": "127.0.0.1", "api_port": str(router.port),
            "ssh_port": "2222", "username": "tikpilot", "enabled": "1",
        })
        assert query_one("SELECT ssh_port FROM devices WHERE id=?",
                         (device_id,))["ssh_port"] == 2222
    finally:
        ssh.stop()


def test_ssh_port_travels_through_csv(client, router):
    """Порт SSH переносится импортом и уходит в выгрузку."""
    import io

    body = ("name;host;username;ssh_port\n"
            "csv-ssh;10.9.9.9;tikpilot;2200\n").encode("utf-8")
    answer = client.post("/api/devices/import",
                         files={"file": ("devices.csv", io.BytesIO(body), "text/csv")})
    assert answer.json()["created"] == 1
    assert query_one("SELECT ssh_port FROM devices WHERE name=?",
                     ("csv-ssh",))["ssh_port"] == 2200

    text = client.get("/api/devices/export/csv").text
    header, *lines = text.lstrip("﻿").splitlines()
    assert "ssh_port" in header.split(";")
    place = header.split(";").index("ssh_port")
    row = next(line for line in lines if line.startswith("csv-ssh"))
    assert row.split(";")[place] == "2200"

    # Не указали колонку — остаётся двадцать второй, как было
    plain = ("name;host;username\nssh-default;10.9.9.10;tikpilot\n").encode("utf-8")
    client.post("/api/devices/import",
                files={"file": ("devices.csv", io.BytesIO(plain), "text/csv")})
    assert query_one("SELECT ssh_port FROM devices WHERE name=?",
                     ("ssh-default",))["ssh_port"] == 22


def test_terminal_window_is_made_once_per_page():
    """
    Повторное подключение продолжает то же окно, а не открывает второе.

    Нашлось глазами: подключиться, отключиться и подключиться снова к той
    же точке. Каждое подключение создавало новый `Terminal` в том же блоке,
    а прежний оставался в разметке. Приглашение новой сессии уезжало вниз,
    между сессиями висела пустота, по краю ехали остатки измерителя ширины
    символа, и нажатия из мёртвого окна продолжали уходить в живой сокет.

    Проверяем то, из чего это следовало: окно создаётся ровно один раз и
    не внутри `connect()`, а опрос состояния не копится от подключения
    к подключению.
    """
    from pathlib import Path

    text = Path("templates/terminal.html").read_text(encoding="utf-8")
    assert text.count("new Terminal(") == 1, "окно создаётся больше одного раза"
    assert text.count("term.open(") == 1
    # Обработчик нажатий тоже один: второй слал бы каждый символ дважды
    assert text.count("term.onData(") == 1

    body = text.split("function connect()", 1)[1].split("\n    /**", 1)[0]
    assert "new Terminal(" not in body, "окно создаётся при каждом подключении"
    assert "clearInterval" in body, "таймер состояния не гасится"


def test_device_work_never_blocks_the_event_loop():
    """
    Ни один обработчик, ходящий на устройства, не объявлен `async`.

    Разница не косметическая. Асинхронный обработчик выполняется в общем
    цикле событий, и блокирующий поход по сети внутри него останавливает
    не свой запрос, а весь сервер: пока панель обходит полсотни точек,
    у всех и на всех страницах крутится ожидание.

    Обычную функцию Starlette уводит в отдельный поток, и остальные
    страницы продолжают отвечать. Проверка общая, а не про один роут:
    ошибка эта возвращается сама собой, стоит написать `async def`
    по привычке.
    """
    import inspect

    from app.main import app

    blocking = ("pool.borrow", "pool.poll", "MikroTik(", "run_cycle(")
    guilty = []
    for route in app.routes:
        endpoint = getattr(route, "endpoint", None)
        if endpoint is None or not inspect.iscoroutinefunction(endpoint):
            continue
        try:
            source = inspect.getsource(endpoint)
        except OSError:      # у роутов без исходников проверять нечего
            continue
        if any(mark in source for mark in blocking):
            guilty.append(f"{getattr(route, 'path', '?')} ({endpoint.__name__})")

    assert not guilty, (
        "эти обработчики ходят на устройства прямо в цикле событий "
        "и подвесят всю панель:\n  " + "\n  ".join(guilty)
    )


def test_collect_clients_can_be_limited_to_one_device(client, router):
    """
    Сбор клиентов умеет опрашивать одну точку вместо всего парка.

    Кнопку жмут, глядя на конкретную площадку. Обходить ради неё полсотни
    других значит ждать минуты вместо секунд.
    """
    device_id = _add_device(client, router, "collect-one")
    second_id = _add_device(client, router, "collect-two")

    r = client.post(f"/api/clients/collect?device_id={device_id}")
    assert r.status_code == 200, r.text
    assert r.json()["devices"] == 1, "опрошена не одна точка"

    # Без указания точки опрашиваются все доступные
    with _only_enabled_devices([device_id, second_id]):
        r = client.post("/api/clients/collect")
    assert r.json()["devices"] == 2


def test_monitoring_sections_can_be_folded(client, router):
    """
    Разделы мониторинга сворачиваются.

    Разметка проверяется, а не поведение: сворачивание живёт в браузере,
    но без атрибута на панели скрипту не за что зацепиться, и разделы
    молча перестанут складываться.
    """
    _add_device(client, router, "fold-device")
    page = client.get("/monitoring").text

    for section in ("map", "uptime", "latency", "events", "flapping"):
        assert f'data-fold="{section}"' in page, f"раздел {section} не сворачивается"


# ===========================================================================
#                        клиенты за роутерами
# ===========================================================================

def test_clients_merge_three_tables_by_mac():
    """
    Три таблицы роутера сливаются в одну строку на клиента.

    Поодиночке каждая неполна: аренды знают имя, но не видят тех, кому
    адрес прописан руками; ARP видит всех, но вместо порта показывает мост;
    таблица моста знает порт, но не знает ни имени, ни адреса.
    """
    from app.clients import merge

    rows = merge(
        leases=[{"mac-address": "BC:24:11:F0:70:DB", "address": "192.168.88.10",
                 "host-name": "касса-1", "server": "dhcp1", "dynamic": "false"}],
        arp=[
            {"mac-address": "BC:24:11:F0:70:DB", "address": "192.168.88.10",
             "interface": "bridge"},
            {"mac-address": "C0:56:E3:11:22:33", "address": "192.168.88.50",
             "interface": "bridge"},
        ],
        hosts=[
            {"mac-address": "bc-24-11-f0-70-db", "interface": "ether3", "vid": "10"},
            {"mac-address": "C0:56:E3:11:22:33", "interface": "ether5"},
        ],
    )
    assert len(rows) == 2, rows
    by_mac = {r["mac"]: r for r in rows}

    # Касса: имя из аренды, порт из моста, а не «bridge» из ARP
    till = by_mac["bc:24:11:f0:70:db"]
    assert till["hostname"] == "касса-1"
    assert till["ip"] == "192.168.88.10"
    assert till["port"] == "ether3", "порт должен приходить из таблицы моста"
    assert till["vlan"] == "10"
    assert till["dynamic"] is False, "статическая аренда — адрес закреплён"
    assert till["vendor"] == "Proxmox"

    # Камера: в арендах её нет, но она нашлась в ARP и в мосту
    camera = by_mac["c0:56:e3:11:22:33"]
    assert camera["hostname"] == ""
    assert camera["ip"] == "192.168.88.50"
    assert camera["port"] == "ether5"
    assert camera["vendor"] == "Hikvision"

    # Записи без разбираемого MAC отбрасываются молча
    assert merge([{"mac-address": "invalid"}], [], []) == []


def test_access_point_does_not_report_the_whole_network(client, router):
    """
    Точка доступа в общей сети не выдаёт чужой парк за своих клиентов.

    На точке нет ни DHCP, ни своего адреса: единственный источник это
    таблица моста, а в неё попадает каждый MAC, чей кадр прошёл через
    аплинк. На живой площадке так набралось 105 «клиентов» без имён и
    адресов, то есть весь широковещательный домен соседней сети.

    Аплинк вычисляется по шлюзу: адрес из маршрута по умолчанию, MAC
    из ARP, порт, на котором мост выучил этот MAC.
    """
    from app.clients import merge, uplink_ports

    gateway_mac = "00:0C:42:AA:BB:CC"
    routes = [{"dst-address": "0.0.0.0/0", "gateway": "10.225.15.1"}]
    arp = [{"mac-address": gateway_mac, "address": "10.225.15.1",
            "interface": "bridge"}]
    hosts = [
        {"mac-address": gateway_mac, "on-interface": "ether1"},
        # Чужие устройства из соседней сети: слышны только мостом и только
        # с аплинка
        {"mac-address": "AA:BB:CC:00:00:01", "on-interface": "ether1"},
        {"mac-address": "AA:BB:CC:00:00:02", "on-interface": "ether1"},
        # Свои: ноутбук в порту точки и телефон по воздуху
        {"mac-address": "BC:24:11:F0:70:DB", "on-interface": "ether3"},
        {"mac-address": "C0:56:E3:11:22:33", "on-interface": "wlan1"},
    ]
    wireless = [{"mac-address": "C0:56:E3:11:22:33", "interface": "wlan1",
                 "ssid": "otiz2g", "signal-strength": "-64"}]

    assert uplink_ports(arp, hosts, routes) == {"ether1"}

    rows = merge(arp=arp, hosts=hosts, wireless=wireless, routes=routes)
    macs = {row["mac"] for row in rows}
    assert macs == {"bc:24:11:f0:70:db", "c0:56:e3:11:22:33"}, rows

    # Запись ARP не спасает: точка доступа заводит их на соседей
    # по чужой сети точно так же, как на своих
    known = merge(
        arp=arp + [{"mac-address": "AA:BB:CC:00:00:01", "address": "10.225.15.7",
                    "interface": "bridge"}],
        hosts=hosts, routes=routes,
    )
    assert "aa:bb:cc:00:00:01" not in {row["mac"] for row in known}

    # А аренда от самого роутера спасает: адрес выдал он, значит клиент его
    served = merge(
        leases=[{"mac-address": "AA:BB:CC:00:00:02", "address": "10.225.15.8",
                 "host-name": "касса"}],
        arp=arp, hosts=hosts, routes=routes,
    )
    assert "aa:bb:cc:00:00:02" in {row["mac"] for row in served}

    # Без шлюза отсеивать нечего: лучше показать лишнее, чем спрятать нужное
    assert uplink_ports(arp, hosts, []) == set()
    assert len(merge(arp=arp, hosts=hosts)) == 5, "без маршрутов остаются все, включая шлюз"


def test_router_comment_becomes_the_name():
    """
    Комментарий с роутера показывается как имя клиента.

    Администратор уже подписал эту железку на самом устройстве, и
    заставлять его подписывать её второй раз в панели незачем. Имя,
    которое устройство сообщает о себе само, часто выглядит как
    «android-4f2a» и человеку не говорит ничего.
    """
    from app.clients import merge

    rows = merge(
        leases=[{"mac-address": "BC:24:11:F0:70:DB", "host-name": "android-4f2a",
                 "comment": "касса у входа"}],
        arp=[{"mac-address": "C0:56:E3:11:22:33", "address": "192.168.88.50",
              "comment": "камера склад"}],
        hosts=[],
    )
    by_mac = {r["mac"]: r for r in rows}
    assert by_mac["bc:24:11:f0:70:db"]["comment"] == "касса у входа"
    assert by_mac["bc:24:11:f0:70:db"]["hostname"] == "android-4f2a"
    # Комментарий из ARP берётся, когда аренды нет вовсе
    assert by_mac["c0:56:e3:11:22:33"]["comment"] == "камера склад"

    # Комментарий с аренды важнее, чем с ARP: аренда конкретнее
    both = merge(
        leases=[{"mac-address": "BC:24:11:F0:70:DB", "comment": "из аренды"}],
        arp=[{"mac-address": "BC:24:11:F0:70:DB", "comment": "из arp"}],
        hosts=[],
    )
    assert both[0]["comment"] == "из аренды"


def test_vendor_database_is_downloaded_from_ieee(client, monkeypatch):
    """
    Скачанные реестры IEEE дают имена, которых нет во встроенном списке.

    Короткий список покрывает частое железо, а на площадках стоит и
    редкое. Проверяем весь путь: скачивание, разбор, поиск и то, что
    скачанное сильнее встроенного.
    """
    from app import vendors

    registries = {
        "oui.csv": (
            "Registry,Assignment,Organization Name,Organization Address\n"
            "MA-L,ACDE48,Some Tiny Vendor Co.,Ltd.,Shenzhen\n"
            "MA-L,4C5E0C,Mikrotik Renamed Ltd,Riga\n"
        ),
        "mam.csv": (
            "Registry,Assignment,Organization Name,Organization Address\n"
            "MA-M,8C1F640,Medium Block Systems Ltd,Taipei\n"
        ),
        "oui36.csv": (
            "Registry,Assignment,Organization Name,Organization Address\n"
            "MA-S,70B3D5E1F,Small Block Technologies Inc.,Tokyo\n"
        ),
    }

    def fake_fetch(url, timeout):
        for name, text in registries.items():
            if url.endswith(name):
                return text
        raise AssertionError("неожиданный адрес: %s" % url)

    monkeypatch.setattr(vendors, "_fetch", fake_fetch)
    vendors.forget()
    try:
        assert vendors.update() == 4

        # Мелкий вендор из основного реестра
        assert vendors.lookup("ac:de:48:11:22:33") == "Some Tiny Vendor"
        # Блоки на 28 и 36 бит: их не найти по трём байтам
        assert vendors.lookup("8c:1f:64:0a:bb:cc") == "Medium Block"
        assert vendors.lookup("70:b3:d5:e1:f0:11") == "Small Block"
        # Тот же префикс, но чужой подблок: имя владельца блока не подходит
        assert vendors.lookup("70:b3:d5:aa:bb:cc") == ""
        # Скачанное сильнее встроенного списка
        assert vendors.lookup("4c:5e:0c:11:22:33") == "Mikrotik Renamed"
        assert vendors.state()["downloaded_at"] is not None
    finally:
        vendors.LOCAL_PATH.unlink(missing_ok=True)
        vendors.forget()

    # Без скачанного остаётся встроенный список
    assert vendors.lookup("4c:5e:0c:11:22:33") == "MikroTik"


def test_the_first_vendor_download_is_always_asked_for(client, monkeypatch):
    """
    Пока базу не скачали руками, панель за ней сама не пойдёт.

    Панель обещает работать в изолированной сети, и запрос в интернет
    через час после установки, которого никто не просил, это нарушение
    обещания. В CI это же поведение ломало тесты: фоновая уборка успевала
    скачать настоящие реестры посреди прогона, и вендор `4c:5e:0c`
    приезжал из IEEE вместо встроенного списка.

    А вот если базу однажды скачали, поддерживать её свежей никого
    не удивит.
    """
    from datetime import datetime, timedelta

    from app import vendors
    from app.config import settings

    def forbidden(url, timeout):
        raise AssertionError("панель полезла в интернет без спроса: %s" % url)

    monkeypatch.setattr(vendors, "_fetch", forbidden)
    monkeypatch.setattr(settings, "vendors_auto_update", True)
    vendors.LOCAL_PATH.unlink(missing_ok=True)
    vendors.forget()

    assert vendors.state()["stale"] is False, "отсутствие файла это не «устарело»"
    assert vendors.refresh_if_stale() == 0

    # Скачанное месяц назад обновляется само
    downloaded = {}

    def fake_fetch(url, timeout):
        downloaded[url] = True
        return ("Registry,Assignment,Organization Name,Organization Address\n"
                "MA-L,ACDE48,Fresh Vendor Inc.,Shenzhen\n")

    vendors.LOCAL_PATH.parent.mkdir(parents=True, exist_ok=True)
    vendors.LOCAL_PATH.write_bytes(b"")
    old = (datetime.now() - timedelta(days=vendors.REFRESH_DAYS + 1)).timestamp()
    import os

    os.utime(vendors.LOCAL_PATH, (old, old))
    monkeypatch.setattr(vendors, "_fetch", fake_fetch)
    try:
        assert vendors.state()["stale"] is True
        assert vendors.refresh_if_stale() == 1
        assert downloaded
    finally:
        vendors.LOCAL_PATH.unlink(missing_ok=True)
        vendors.forget()


def test_vendor_names_lose_their_legal_tails():
    """
    В реестре имена юридические, в таблице они не нужны.

    «TP-LINK TECHNOLOGIES CO.,LTD.» это TP-LINK. Имя из одного такого
    слова не режем: от «Systems Ltd» иначе не остаётся ничего.
    """
    from app.vendors import clean_name

    assert clean_name("Apple, Inc.") == "Apple"
    assert clean_name("TP-LINK TECHNOLOGIES CO.,LTD.") == "TP-LINK"
    assert clean_name("Hangzhou Hikvision Digital Technology Co.,Ltd.") == "Hangzhou Hikvision"
    assert clean_name("  Ubiquiti   Networks  Inc. ") == "Ubiquiti"
    assert clean_name("Ltd") == "Ltd"
    assert clean_name("") == ""


def test_vendor_update_survives_a_dead_registry(client, monkeypatch):
    """
    Реестр, который не ответил, не роняет обновление целиком.

    Две трети базы лучше, чем ничего, и неполноту видно по числу записей.
    А если молчат все три, честно сообщаем об ошибке.
    """
    from app import vendors

    def half_dead(url, timeout):
        if url.endswith("oui.csv"):
            return ("Registry,Assignment,Organization Name,Organization Address\n"
                    "MA-L,ACDE48,Live Vendor Inc.,Shenzhen\n")
        raise OSError("реестр недоступен")

    monkeypatch.setattr(vendors, "_fetch", half_dead)
    vendors.forget()
    try:
        assert vendors.update() == 1
        assert vendors.lookup("ac:de:48:00:00:01") == "Live Vendor"
    finally:
        vendors.LOCAL_PATH.unlink(missing_ok=True)
        vendors.forget()

    def all_dead(url, timeout):
        raise OSError("реестр недоступен")

    monkeypatch.setattr(vendors, "_fetch", all_dead)
    with pytest.raises(RuntimeError) as error:
        vendors.update()
    assert str(error.value) == "No IEEE registry responded"
    from app import i18n
    assert i18n.translate_text(str(error.value), "it") == (
        "Nessun registro IEEE ha risposto"
    )
    vendors.forget()


def test_vendor_update_needs_the_right(client):
    """Базу вендоров обновляет тот, кто управляет панелью."""
    _make_user(client, "любознательный", ["clients.view", "settings.view"])
    with _as("любознательный") as guest:
        assert guest.post("/settings/vendors", follow_redirects=False).status_code == 403




def test_random_mac_is_not_looked_up():
    """
    Локально назначенный MAC вендора не имеет.

    Телефоны придумывают такие сами ради приватности, и искать в списке
    производителя бессмысленно: его там нет и быть не может.
    """
    from app import i18n
    from app.clients import normalize_mac, vendor_of

    assert vendor_of("f6:4f:a8:13:e6:d4") == "random MAC"
    assert i18n.translate_text(vendor_of("f6:4f:a8:13:e6:d4"), "it") == "MAC casuale"
    assert vendor_of("4c:5e:0c:11:22:33") == "MikroTik"
    assert vendor_of("00:00:00:11:22:33") == ""

    # Разные написания дают один и тот же ключ, иначе клиент задвоится
    assert normalize_mac("BC-24-11-F0-70-DB") == normalize_mac("bc:24:11:f0:70:db")






def test_clients_are_collected_and_remembered(client, router):
    """
    Клиенты собираются с устройства и не пропадают, когда пропали сами.

    Вопрос «когда эту камеру видели последний раз» без сохранения истории
    ответа не имеет, поэтому строки обновляются, а не переписываются.
    """
    from app.database import execute, query_one

    device_id = _add_device(client, router, "shop-1")

    r = client.post(f"/api/clients/collect?device_id={device_id}")
    assert r.status_code == 200, r.text
    # Считаем по своей точке, а не по итогу: сбор идёт по всем видимым
    # устройствам, и от других тестов их в базе может быть сколько угодно
    mine = query("SELECT mac FROM clients WHERE device_id = ?", (device_id,))
    assert len(mine) == 3, [m["mac"] for m in mine]

    page = client.get("/clients")
    assert page.status_code == 200
    assert "касса-1" in page.text
    assert "ether3" in page.text, "порт из таблицы моста не показан"
    assert "Hikvision" in page.text
    # Комментарий с роутера важнее имени, которое устройство сообщает само
    assert "касса у входа" in page.text
    assert "камера склад" in page.text, "комментарий из ARP не показан"

    till = query_one(
        "SELECT * FROM clients WHERE mac = ? AND device_id = ?",
        ("bc:24:11:f0:70:db", device_id))
    assert till["comment"] == "касса у входа"
    assert till["hostname"] == "касса-1", "имя из аренды тоже сохраняется"
    assert till["device_id"] == device_id
    assert till["ip"] == "192.168.88.10"
    assert till["dynamic"] == 0
    first_seen = till["first_seen"]

    # Камеру увезли: со следующего сбора её в таблицах нет
    router.arp_entries = [e for e in router.arp_entries
                          if not e["mac-address"].startswith("C0:56")]
    router.bridge_hosts = [h for h in router.bridge_hosts
                           if not h["mac-address"].startswith("C0:56")]
    execute("UPDATE clients SET last_seen = datetime('now','-3 hours') "
            "WHERE device_id = ?", (device_id,))

    client.post(f"/api/clients/collect?device_id={device_id}")

    gone = query_one("SELECT * FROM clients WHERE mac = ? AND device_id = ?",
                     ("c0:56:e3:11:22:33", device_id))
    assert gone is not None, "пропавшего клиента забыли слишком рано"
    assert "-3 hours" not in str(gone["last_seen"])

    # А у кассы обновилось «видели», но не «впервые»
    till = query_one("SELECT * FROM clients WHERE mac = ? AND device_id = ?",
                     ("bc:24:11:f0:70:db", device_id))
    assert till["first_seen"] == first_seen
    assert till["last_seen"] > gone["last_seen"]

    # Фильтр «пропали» показывает именно её
    page = client.get(f"/clients?seen=gone&device_id={device_id}")
    assert "c0:56:e3:11:22:33" in page.text
    assert "bc:24:11:f0:70:db" not in page.text


def test_vlan_tag_comes_from_its_own_table():
    """
    Тег VLAN и родитель берутся из `/interface/vlan`, а не из общего списка.

    Сверка с парком: `vlan-id` и `interface` не приходят в `/interface/print`
    ни на одной из сорока семи коробок. Панель читала их оттуда, и подпись
    у VLAN-интерфейса была пустой всегда. Заглушка эти поля присылала,
    поэтому тесты видели ровно то, чего в жизни не бывает.
    """
    from app.inventory import merge_ports

    interfaces = [{"name": "vlan-100", "type": "vlan", "running": True}]
    vlans = [{"name": "vlan-100", "vlan-id": "100", "interface": "bridge"}]

    без_таблицы = merge_ports(interfaces)[0]
    assert без_таблицы["detail"] == "", "тег взялся из воздуха"

    с_таблицей = merge_ports(interfaces, vlans=vlans)[0]
    assert "100" in с_таблицей["detail"]
    assert "bridge" in с_таблицей["detail"]


def test_poe_state_comes_from_monitor():
    """
    Подано ли питание, знает `monitor`, а не `print`.

    В `/interface/ethernet/poe/print` лежат настройки: `poe-out`, приоритет,
    перезапуск по пингу. Живое состояние `poe-out-status` приходит только
    из `monitor`, и на всех сорока двух коробках с PoE его в `print` не было.
    Отметка «питание подано» в карточке не появлялась ни разу.
    """
    from app.inventory import merge_ports

    interfaces = [{"name": "ether2", "type": "ether", "running": True}]
    poe = [{"name": "ether2", "poe-out": "auto-on", "poe-priority": "10"}]
    live = [{"name": "ether2", "poe-out-status": "powered-on"}]

    без_монитора = merge_ports(interfaces, poe=poe)[0]
    assert без_монитора["poe"] == "auto-on"
    assert без_монитора["poe_status"] == ""

    с_монитором = merge_ports(interfaces, poe=poe, poe_live=live)[0]
    assert с_монитором["poe_status"] == "powered-on"


def test_port_that_cannot_report_its_link_is_not_called_dead():
    """
    `unknown` это «карта не умеет сказать», а не «линка нет».

    Документация RouterOS перечисляет ровно три значения: `link-ok`,
    `no-link` и `unknown`, и про последнее сказано прямо, что карта
    не сообщает состояние соединения. Панель считала его погасшим
    и затирала им флаг `running` из общего списка интерфейсов, хотя
    именно в этом случае он единственный источник правды.
    """
    from app.inventory import merge_ports

    живой = [{"name": "sfp1", "type": "ether", "running": True}]

    молчит = merge_ports(живой, monitor=[{"name": "sfp1", "status": "unknown"}])[0]
    assert молчит["running"] == 1, "порт погасили по «не знаю»"
    assert молчит["speed_class"] == "up"

    # А прямой ответ «линка нет» по-прежнему сильнее флага
    погас = merge_ports(живой, monitor=[{"name": "sfp1", "status": "no-link"}])[0]
    assert погас["running"] == 0


def test_broken_poe_port_is_not_shown_as_an_empty_one():
    """
    Замыкание на порту отличается от порта, в который ничего не воткнуто.

    Карточка красила отметку только у `powered-on`, а `short-circuit`,
    `overload` и «на порту чужое напряжение» выглядели ровно как пустой
    порт. Для точки это разница между «камеры тут нет» и «камера умерла».
    Список состояний взят из документации MikroTik, а не придуман: там же
    видно, что разделитель у них гуляет, `short-circuit` через дефис,
    а `power_reset` через подчёркивание.
    """
    from app.inventory import poe_state

    assert poe_state("powered-on") == "on"

    for поломка in ("short-circuit", "overload", "voltage-too-high",
                    "voltage-too-low", "current-too-low", "controller_error",
                    "voltage_on_poe-in"):
        assert poe_state(поломка) == "fault", поломка

    # Ищет нагрузку и просто выключен это обычная жизнь, не повод краснеть
    assert poe_state("waiting-for-load") == "idle"
    assert poe_state("off") == "idle"
    # Перезапуск питания проходит сам, пугать им человека незачем
    assert poe_state("power_reset") == "busy"
    assert poe_state("controller_upgrade") == "busy"
    # Незнакомое состояние из будущей версии не должно кричать «авария»
    assert poe_state("что-то-новое") == "idle"
    assert poe_state("") == ""


def test_device_card_marks_a_broken_poe_port(client, router):
    """
    Порт с замыканием видно на карточке, а не только в подсказке.

    Подсказка появляется, если навести мышь. На замыкание никто не наводит:
    порт выглядит пустым, и наводить не на что.
    """
    device_id = _add_device(client, router, "Ларёк с камерой")

    было = router.poe_monitor
    router.poe_monitor = [{"name": "ether2", "poe-out-status": "short-circuit"}]
    try:
        client.post(f"/api/devices/{device_id}/inventory")
        page = client.get(f"/devices/{device_id}").text
    finally:
        router.poe_monitor = было

    assert "port-poe-bad" in page
    assert "PoE!" in page


def test_wireless_ssid_comes_from_the_interface():
    """
    Имя сети берётся у интерфейса, а не из записи регистрации.

    Нашлось сверкой с настоящим RB4011: в таблице регистрации поля `ssid`
    нет вовсе, там `interface`, уровень сигнала и скорости. Заглушка его
    присылала, панель читала, и на живом железе колонка «сеть» была пустой
    всегда. Тесты этого не видели: ошибка сидела в заглушке и в коде
    одновременно.
    """
    from app.clients import merge

    # Запись регистрации ровно такая, как её отдаёт настоящий роутер
    air = [{"mac-address": "C0:56:E3:11:22:33", "interface": "wlan1",
            "signal-strength": "-64", "tx-rate": "144.4Mbps"}]
    radios = [{"name": "wlan1", "ssid": "Magazin", "band": "2ghz-b/g/n"}]

    rows = merge(wireless=air, radios=radios)
    assert len(rows) == 1
    assert rows[0]["ssid"] == "Magazin"
    assert rows[0]["link"] == "wireless"

    # Без списка интерфейсов сеть просто неизвестна, но клиент остаётся
    rows = merge(wireless=air)
    assert rows[0]["ssid"] == ""
    assert rows[0]["link"] == "wireless"


def test_zero_mac_is_not_a_client():
    """
    Адрес из одних нулей это не клиент.

    Мост такие записи заводит, и в списке клиентов живой точки первой
    строкой стоял `00:00:00:00:00:00` без имени, адреса и производителя.
    Широковещательный адрес отбрасываем заодно.
    """
    from app.clients import merge, normalize_mac

    assert normalize_mac("00:00:00:00:00:00") == ""
    assert normalize_mac("FF:FF:FF:FF:FF:FF") == ""
    assert normalize_mac("B0:FC:0D:F3:56:8F") == "b0:fc:0d:f3:56:8f"

    hosts = [{"mac-address": "00:00:00:00:00:00", "on-interface": "ether4"},
             {"mac-address": "BC:24:11:F0:70:DB", "on-interface": "ether3"}]
    macs = {row["mac"] for row in merge(hosts=hosts)}
    assert macs == {"bc:24:11:f0:70:db"}


def test_router_disk_is_judged_as_a_share(client, router):
    """
    Место на диске роутера считается долей, а не мегабайтами.

    Та же история, что была с памятью: 2 МиБ свободных на плате с 16 МБ
    флеша означают, что обновление не встанет, а на плате со 128 МБ это
    обычное дело. Объём диска роутер сообщает полем `total-hdd-space`,
    и до сверки с настоящей коробкой мы его не читали вовсе.
    """
    from app import attention, monitor
    from app.database import query_one

    device_id = _add_device(client, router, "тесный-диск")

    # Плата на 16 МБ, свободно чуть меньше мегабайта
    router.total_space = 16 * 1024 * 1024
    router.free_space = 900 * 1024
    _run_monitor_cycle_for_device(device_id, full=True)

    row = query_one("SELECT free_space, total_space FROM devices WHERE id = ?",
                    (device_id,))
    assert row["total_space"] == 16 * 1024 * 1024, "объём диска не записан"
    assert 0 < row["free_space"] < 1024 * 1024

    one: tuple[str, list] = (" AND d.id = ?", [device_id])
    item = next((i for i in attention.collect(one) if i.key == "space"), None)
    assert item is not None, "мало места на диске не замечено"
    assert "тесный-диск" in item.detail

    # Просторная плата в блок не попадает
    router.total_space = 1024 * 1024 * 1024
    router.free_space = 512 * 1024 * 1024
    _run_monitor_cycle_for_device(device_id, full=True)
    assert not any(i.key == "space" for i in attention.collect(one))


def test_clients_are_wired_or_wireless(client, router):
    """
    Клиент либо проводной, либо беспроводной, а порт это настоящий порт.

    Раньше в колонку порта попадал интерфейс из ARP, то есть «bridge»
    и «lte1». На вопрос «куда воткнут кабель» это не отвечает, а список
    заодно засорялся самим роутером и оборудованием провайдера.
    """
    from app.clients import merge
    from app.database import query_one

    device_id = _add_device(client, router, "shop-wifi")
    client.post(f"/api/clients/collect?device_id={device_id}")

    # Беспроводной: интерфейс из таблицы регистрации, сеть и сигнал
    air = query_one("SELECT * FROM clients WHERE mac = ? AND device_id = ?",
                    ("b0:fc:0d:f3:56:8f", device_id))
    assert air["link"] == "wireless"
    assert air["port"] == "wlan1"
    assert air["ssid"] == "Magazin"
    assert air["signal"] == "-64"

    # Проводной: порт из таблицы моста, поле on-interface в RouterOS 7
    wire = query_one("SELECT * FROM clients WHERE mac = ? AND device_id = ?",
                     ("bc:24:11:f0:70:db", device_id))
    assert wire["link"] == "wired"
    assert wire["port"] == "ether3"

    # Собственных интерфейсов роутера и шлюза провайдера в списке нет
    assert query_one("SELECT id FROM clients WHERE mac = ? AND device_id = ?",
                     ("cc:2d:e0:f2:4c:f3", device_id)) is None, "роутер попал в клиенты"
    assert query_one("SELECT id FROM clients WHERE mac = ? AND device_id = ?",
                     ("10:e8:40:18:73:0f", device_id)) is None, "шлюз провайдера в клиентах"

    # Фильтр по виду подключения
    page = client.get(f"/clients?device_id={device_id}&link=wireless")
    assert "b0:fc:0d:f3:56:8f" in page.text
    assert "bc:24:11:f0:70:db" not in page.text

    # Интерфейс из ARP портом не считается: «bridge» это не ответ
    only_arp = merge(arp=[{"mac-address": "AA:BB:CC:00:11:22", "address": "10.1.1.5",
                           "interface": "bridge"}])
    assert only_arp[0]["port"] == ""
    assert only_arp[0]["link"] == "wired"

    # Старое поле interface тоже понимаем: на RouterOS 6 оно единственное
    old = merge(hosts=[{"mac-address": "AA:BB:CC:00:11:22", "interface": "ether7"}])
    assert old[0]["port"] == "ether7"


def test_client_label_survives_cleanup(client, router):
    """
    Своя подпись живёт дольше срока хранения.

    Раз человек назвал строку «касса у входа», значит она ему нужна,
    и стирать её вместе с безымянными неправильно.
    """
    from app.clients import prune
    from app.database import execute, query_one

    device_id = _add_device(client, router, "shop-2")
    client.post(f"/api/clients/collect?device_id={device_id}")

    named = query_one(
        "SELECT id FROM clients WHERE mac = ? ORDER BY id DESC LIMIT 1",
        ("bc:24:11:f0:70:db",))
    assert client.post(f"/api/clients/{named['id']}/label",
                       json={"label": "касса у входа"}).status_code == 200
    assert query_one(
        "SELECT id FROM audit_log WHERE action = 'Client label' ORDER BY id DESC LIMIT 1"
    )

    execute("UPDATE clients SET last_seen = datetime('now','-90 days')")
    removed = prune(30)

    assert removed >= 1, "безымянные старые записи должны удаляться"
    kept = query_one("SELECT label FROM clients WHERE id = ?", (named["id"],))
    assert kept is not None and kept["label"] == "касса у входа"

    # Подпись видна на странице и её можно снять
    assert "касса у входа" in client.get("/clients").text
    client.post(f"/api/clients/{named['id']}/label", json={"label": ""})
    assert query_one("SELECT label FROM clients WHERE id = ?", (named["id"],))["label"] == ""
    assert query_one(
        "SELECT id FROM audit_log WHERE action = 'Client label removed' "
        "ORDER BY id DESC LIMIT 1"
    )


def test_missing_client_routes_use_english_source_message(client):
    from app import i18n

    i18n.load_catalogs()
    for response in (
        client.post("/api/clients/999999/label", json={"label": "test"}),
        client.post("/api/clients/999999/delete"),
    ):
        assert response.status_code == 404
        assert response.json()["error"] == "Client not found"
    assert i18n.translate_text("Client not found", "it") == "Client non trovato"
    assert i18n.translate_text("2 records", "it") == "2 record"
    assert i18n.translate_text("excluding labeled", "it") == (
        "escluse quelle con etichetta"
    )


def test_forget_all_respects_filters_and_labels(client, router):
    """
    «Забыть всех» удаляет ровно то, что видно на экране.

    Условия те же, что и у списка: выбрана точка — очистится только она.
    Подписанные строки остаются: их заводили руками, и стирать их заодно
    с мусором неправильно.
    """
    from app.database import query_one

    first = _add_device(client, router, "wipe-1")
    second = _add_device(client, router, "wipe-2")
    with _only_enabled_devices([first, second]):
        client.post("/api/clients/collect")

    named = query_one(
        "SELECT id FROM clients WHERE device_id = ? LIMIT 1", (first,))
    client.post(f"/api/clients/{named['id']}/label", json={"label": "не трогать"})

    before_second = len(query("SELECT id FROM clients WHERE device_id = ?", (second,)))
    assert before_second > 0

    # Чистим только первую точку
    r = client.post("/api/clients/forget-all", json={"device_id": str(first)})
    assert r.status_code == 200
    assert r.json()["removed"] > 0

    left = query("SELECT id, label FROM clients WHERE device_id = ?", (first,))
    assert [row["label"] for row in left] == ["не трогать"], left
    # Соседняя точка не тронута
    assert len(query("SELECT id FROM clients WHERE device_id = ?", (second,))) == before_second

    # Подписанную можно убрать только явным флагом
    client.post("/api/clients/forget-all",
                json={"device_id": str(first), "keep_labeled": False})
    assert query("SELECT id FROM clients WHERE device_id = ?", (first,)) == []

    # Урезанному пользователю чистка не даёт добраться до чужих точек
    _make_user(client, "narrowwipe", ["clients.view"], scope_all=False)
    with _as("narrowwipe") as narrow:
        assert narrow.post("/api/clients/forget-all", json={}).json()["removed"] == 0
    assert len(query("SELECT id FROM clients WHERE device_id = ?", (second,))) == before_second


def test_clients_need_permission_and_scope(client, router):
    """Клиенты закрыты правом и подчиняются области видимости."""
    device_id = _add_device(client, router, "shop-3")
    client.post(f"/api/clients/collect?device_id={device_id}")

    _make_user(client, "noclients", ["backups.view"])
    with _as("noclients") as limited:
        assert limited.get("/clients").status_code == 403
        assert limited.post("/api/clients/collect").status_code == 403

    # Пользователь с правом, но с пустой областью видимости, не видит ничего
    _make_user(client, "narrow", ["clients.view"], scope_all=False)
    with _as("narrow") as narrow:
        page = narrow.get("/clients")
        assert page.status_code == 200
        assert "bc:24:11:f0:70:db" not in page.text

        row = query("SELECT id FROM clients LIMIT 1")[0]
        assert narrow.post(f"/api/clients/{row['id']}/label",
                           json={"label": "чужое"}).status_code == 403
        assert narrow.post(f"/api/clients/{row['id']}/delete").status_code == 403


# ------------------------------------------------------------------ трафик
def test_traffic_rate_from_counters():
    """Скорость считается из разницы счётчиков, а не из мгновенного замера."""
    from app import traffic

    was = {"rx_bytes": 1_000_000, "tx_bytes": 500_000}
    now = {"rx-byte": "1_750_000".replace("_", ""), "tx-byte": "500000"}

    # За 60 секунд пришло 750 000 байт: это 100 000 бит в секунду
    assert traffic.rate(was, now, 60) == (100_000, 0)

    # Первый обход считать нечем
    assert traffic.rate(None, now, 60) is None


def test_traffic_skips_counter_reset_and_bad_spans():
    """
    Обнулившийся счётчик не превращается в всплеск на гигабиты.

    Роутер перезагрузили, интерфейс пересоздали, в шестой версии счётчик
    переполнился. Признак один: новое значение меньше прежнего.
    """
    from app import traffic

    was = {"rx_bytes": 10_000_000, "tx_bytes": 10_000_000}
    after_reboot = {"rx-byte": "1000", "tx-byte": "1000"}
    assert traffic.rate(was, after_reboot, 60) is None

    # Слишком короткий и слишком длинный интервалы тоже не считаем
    ok = {"rx-byte": "10001000", "tx-byte": "10001000"}
    assert traffic.rate(was, ok, 1) is None
    assert traffic.rate(was, ok, 100000) is None
    assert traffic.rate(was, ok, 60) is not None


def test_uplink_detected_from_default_route():
    """Аплинк узнаётся и в седьмой версии, и в шестой."""
    from app import traffic

    seven = [{"dst-address": "10.0.0.0/8", "gateway": "wg1"},
             {"dst-address": "0.0.0.0/0", "gateway": "10.8.0.1",
              "immediate-gw": "10.8.0.1%ether1"}]
    assert traffic.uplink_from_routes(seven) == "ether1"

    six = [{"dst-address": "0.0.0.0/0", "gateway": "192.168.1.1",
            "gateway-status": "192.168.1.1 reachable via ether5"}]
    assert traffic.uplink_from_routes(six) == "ether5"

    # Выключенный маршрут по умолчанию не считается, как и его отсутствие
    assert traffic.uplink_from_routes([{"dst-address": "0.0.0.0/0",
                                        "immediate-gw": "1.1.1.1%ether1",
                                        "disabled": True}]) == ""
    assert traffic.uplink_from_routes([]) == ""


def test_traffic_collected_for_uplink_only(client, router):
    """
    Полный обход снимает счётчики и пишет скорость только по аплинку.

    Остальные интерфейсы молчат, пока за ними не попросили следить: на
    коробке с тремя десятками VLAN лишние ряды не нужны никому.
    """
    from app import monitor, traffic

    device_id = _add_device(client, router, "traf-uplink")

    # Первый обход только запоминает точку отсчёта
    _run_monitor_cycle_for_device(device_id, full=True)
    assert traffic.history(device_id, "ether1", hours=1) == []
    device = query_one("SELECT uplink_interface FROM devices WHERE id = ?", (device_id,))
    assert device["uplink_interface"] == "ether1"

    # Счётчик отматывается назад, чтобы интервал получился зачётным
    from app.database import execute_changes
    execute_changes(
        "UPDATE traffic_counters SET ts = datetime(ts, '-60 seconds'),"
        " rx_bytes = rx_bytes - 750000 WHERE device_id = ? AND interface = 'ether1'",
        (device_id,),
    )

    _run_monitor_cycle_for_device(device_id, full=True)
    rows = traffic.history(device_id, "ether1", hours=1)
    assert len(rows) == 1, rows

    # Сверяем не абсолютную скорость, а арифметику: 750 000 байт это
    # 6 000 000 бит, и сколько бы ни занял сам обход, произведение
    # скорости на интервал обязано дать это число.
    #
    # Раньше здесь стояло «около 100 кбит/с»: на моей машине обход
    # укладывается в доли секунды и интервал выходил ровно минутой,
    # а в CI к этому тесту в базе набирается две сотни устройств,
    # полный обход занимает двадцать секунд, и честная скорость
    # оказывается ниже. Тест падал на здоровом коде.
    span = rows[0]["span"]
    assert traffic.MIN_SPAN <= span <= traffic.MAX_SPAN, span
    assert abs(rows[0]["rx_bps"] * span - 6_000_000) <= span, (rows[0]["rx_bps"], span)
    assert rows[0]["tx_bps"] == 0, rows[0]["tx_bps"]

    # По неотмеченным интерфейсам замеров нет
    assert traffic.history(device_id, "ether2", hours=1) == []


def test_traffic_watch_survives_inventory_refresh(client, router):
    """
    Отметка интерфейса переживает обновление паспорта.

    Паспорт при каждом обходе переписывается заново, поэтому галочка
    живёт в своей таблице, а не в списке портов.
    """
    from app import inventory, traffic

    device_id = _add_device(client, router, "traf-watch")
    traffic.set_watch(device_id, "ether2", True)
    assert traffic.watched(device_id) == {"ether2"}

    device = dict(query_one("SELECT * FROM devices WHERE id = ?", (device_id,)))
    with MikroTik(_device(router), "s3cret") as mt:
        inventory.save(device_id, inventory.collect(mt))

    assert traffic.watched(device_id) == {"ether2"}

    # Аплинк добавляется к отмеченному, а не заменяет его
    device["uplink_interface"] = "ether1"
    assert traffic.wanted(device) == {"ether1", "ether2"}

    traffic.set_watch(device_id, "ether2", False)
    assert traffic.watched(device_id) == set()


def test_traffic_panel_shows_interfaces_and_toggle(client, router):
    """
    В карточке есть раздел трафика: аплинк отмечен, остальные с галочкой.

    Проверяем и то, что галочка доходит до базы: страница показывает
    состояние наблюдения, и расхождение между ней и базой означало бы,
    что человек включил сбор, которого нет.
    """
    from app import monitor, traffic

    client.get("/lang/en", follow_redirects=False)
    device_id = _add_device(client, router, "traf-card")
    _run_monitor_cycle_for_device(device_id, full=True)

    page = client.get(f"/devices/{device_id}").text
    assert "Interface traffic" in page
    assert "ether2" in page
    assert "uplink" in page

    r = client.post(f"/api/devices/{device_id}/traffic-watch",
                    json={"interface": "ether2", "on": True})
    assert r.status_code == 200, r.text
    assert traffic.watched(device_id) == {"ether2"}
    assert query_one(
        "SELECT COUNT(*) AS c FROM audit_log WHERE action = 'Interface counters enabled'"
    )["c"] >= 1

    r = client.post(f"/api/devices/{device_id}/traffic-watch",
                    json={"interface": "", "on": True})
    assert r.status_code == 400


def test_traffic_watch_needs_permission_and_scope(client, router):
    """Наблюдение включает тот, кому позволено править карточку."""
    device_id = _add_device(client, router, "traf-rights")

    _make_user(client, "trafview", ["clients.view"])
    with _as("trafview") as limited:
        assert limited.post(f"/api/devices/{device_id}/traffic-watch",
                            json={"interface": "ether2", "on": True}).status_code == 403

    _make_user(client, "trafnarrow", ["devices.edit"], scope_all=False)
    with _as("trafnarrow") as narrow:
        assert narrow.post(f"/api/devices/{device_id}/traffic-watch",
                           json={"interface": "ether2", "on": True}).status_code == 403


# ------------------------------------------------------------------- пороги
def test_alert_rule_waits_for_the_hold_time(client, router):
    """
    Правило молчит, пока условие не продержится оговорённое время.

    Это главное в порогах: всплеск загрузки при ночном бэкапе событием
    не является, а полчаса на том же уровне является.
    """
    from app import alerts
    from app.database import execute, execute_changes, utcnow

    device_id = _add_device(client, router, "alert-hold")
    rule_id = alerts.save_rule({
        "metric": "cpu", "comparison": "above", "value": 50,
        "hold_minutes": 10, "scope_kind": "device", "scope_id": device_id,
    }, "admin")

    execute("INSERT INTO device_metrics (device_id, ts, cpu_load, free_memory)"
            " VALUES (?,?,?,?)", (device_id, utcnow(), 90.0, 1048576))

    # Первый проход только запоминает начало: выдержка ещё не вышла
    assert alerts.evaluate()["fired"] == 0
    assert [r for r in alerts.active() if r["rule_id"] == rule_id] == []
    assert any(r["rule_id"] == rule_id for r in alerts.pending())

    # Отматываем начало на одиннадцать минут назад
    execute_changes(
        "UPDATE alert_state SET since = datetime(since, '-11 minutes')"
        " WHERE rule_id = ?", (rule_id,))
    assert alerts.evaluate()["fired"] == 1

    firing = [r for r in alerts.active() if r["rule_id"] == rule_id]
    assert len(firing) == 1
    assert firing[0]["last_value"] == 90.0

    # Второй проход не плодит одинаковых событий
    assert alerts.evaluate()["fired"] == 0

    # Значение вернулось в норму: правило гаснет и пишет об этом
    execute("INSERT INTO device_metrics (device_id, ts, cpu_load, free_memory)"
            " VALUES (?,?,?,?)", (device_id, utcnow(), 5.0, 1048576))
    assert alerts.evaluate()["resolved"] == 1
    assert [r for r in alerts.active() if r["rule_id"] == rule_id] == []

    kinds = [e["kind"] for e in alerts.events(10) if e["rule_id"] == rule_id]
    assert kinds[:2] == ["resolved", "fired"], kinds


def test_ping_is_called_the_way_each_system_expects():
    """
    Команда `ping` собирается под свою систему.

    Ключи у неё разные, и перепутать их дорого: в Linux `-c` это число
    пакетов, а в Windows то же самое означает `-n`, где в Linux `-n`
    отключает разбор имён. Команда с чужими ключами не запускается вовсе,
    и её ненулевой код неотличим от честного «не ответила». Пока вызов
    был только линуксовым, на macOS и в Windows отвечающая точка получала
    отметку «ICMP не прошёл».
    """
    from app.icmp import command

    linux = command("ping", "10.0.0.1", 1, "linux")
    assert linux == ["ping", "-n", "-c", "1", "-w", "1", "10.0.0.1"]

    # У BSD предела в секундах на попытку нет, там -t на всю команду
    mac = command("ping", "10.0.0.1", 2, "darwin")
    assert mac == ["ping", "-n", "-c", "1", "-t", "2", "10.0.0.1"]
    assert "-w" not in mac

    # В Windows -n это счётчик, а ожидание задаётся в миллисекундах
    windows = command("ping", "10.0.0.1", 2, "win32")
    assert windows == ["ping", "-n", "1", "-w", "2000", "10.0.0.1"]

    # Незнакомая система лечится как Linux: это самый частый случай
    assert command("ping", "10.0.0.1", 1, "aix")[1:3] == ["-n", "-c"]


def test_ping_that_did_not_run_is_not_a_silent_site(monkeypatch):
    """
    Код возврата, которого у `ping` быть не должно, означает «не спросили».

    Ноль это ответ, единица это тишина. Всё остальное значит, что команда
    не отработала: не тот ключ, нет прав, не разобралось имя. Считать это
    молчанием площадки нельзя, иначе рабочая точка получит отметку
    о недоступности на ровном месте.
    """
    import subprocess

    from app import icmp

    class Answer:
        def __init__(self, code):
            self.returncode = code

    monkeypatch.setattr(icmp, "_binary", "/bin/ping")
    for code, expected in ((0, True), (1, False), (2, None), (127, None)):
        monkeypatch.setattr(subprocess, "run", lambda *a, code=code, **kw: Answer(code))
        assert icmp.alive("10.0.0.1") is expected, code


def test_missing_ping_binary_log_uses_english_source(monkeypatch, caplog):
    import logging

    from app import icmp

    monkeypatch.setattr(icmp, "_binary", False)
    monkeypatch.setattr(icmp.shutil, "which", lambda _name: None)
    caplog.set_level(logging.INFO, logger="tikpilot.icmp")

    assert icmp.available() is False
    assert "The ping command was not found; ICMP checks are disabled" in caplog.text


def test_status_is_about_the_site_and_api_is_separate(client, router):
    """
    Статус отвечает на вопрос «работает ли площадка», а не «отвечает ли API».

    Жалоба была такая: точка висит «не в сети», а в WinBox она открыта
    и работает. Панель не врала, она правда не могла подключиться, но
    отвечала не на тот вопрос: человеку в первую очередь важно, жива ли
    точка, и только потом, дотягивается ли до неё панель.

    Теперь роутер, который пингуется, остаётся «онлайн», а недоступный
    API это отдельная отметка. Оба сразу молчат - только тогда оффлайн.
    """
    from app import icmp, monitor
    from app.config import settings

    device_id = _add_device(client, router, "ping-check")
    client.get("/lang/en", follow_redirects=False)
    device = dict(query_one("SELECT * FROM devices WHERE id = ?", (device_id,)))

    real_alive = icmp.alive
    old_enabled = settings.icmp_check_enabled
    try:
        settings.icmp_check_enabled = True

        # Хост отвечает на ping, API молчит: точка на связи, но без управления
        icmp.alive = lambda host, timeout=1: True
        monitor.apply_result(device, False, "Connection timeout", threshold=1)

        row = query_one("SELECT * FROM devices WHERE id = ?", (device_id,))
        assert row["status"] == "online", "пингуется, значит площадка работает"
        assert row["api_ok"] == 0, "но панель ею не управляет"
        assert row["icmp_ok"] == 1 and row["icmp_at"]
        assert row["fail_streak"] == 0, "это не промах по доступности"
        assert row["last_error"] == "Connection timeout"

        page = client.get(f"/devices/{device_id}").text
        assert "API is not responding" in page

        # Молчит и то и другое: вот теперь оффлайн
        device = dict(row)
        icmp.alive = lambda host, timeout=1: False
        monitor.apply_result(device, False, "Connection timeout", threshold=1)
        row = query_one("SELECT * FROM devices WHERE id = ?", (device_id,))
        assert row["status"] == "offline"
        assert row["icmp_ok"] == 0 and row["api_ok"] == 0

        # API вернулся: всё в норме, отметки снимаются
        device = dict(row)
        monitor.apply_result(device, True, "", threshold=1)
        row = query_one("SELECT * FROM devices WHERE id = ?", (device_id,))
        assert row["status"] == "online" and row["api_ok"] == 1
        assert row["api_seen"], "время последнего ответа API не записано"
        assert row["icmp_ok"] is None, "старая отметка ping снята"

        # Пинга в системе нет: ведём себя как раньше, API решает всё
        device = dict(row)
        icmp.alive = lambda host, timeout=1: None
        monitor.apply_result(device, False, "Connection timeout", threshold=1)
        row = query_one("SELECT * FROM devices WHERE id = ?", (device_id,))
        assert row["status"] == "offline"
        assert row["icmp_ok"] is None and row["icmp_at"] is None
    finally:
        icmp.alive = real_alive
        settings.icmp_check_enabled = old_enabled


def test_panel_warns_about_its_own_disk(client, router):
    """
    Кончающееся место на диске панели становится событием и плашкой.

    Панель следила за полусотней роутеров и не следила за собой: диск
    сервера кончился, SQLite перестала писать, приём журнала встал,
    а сводка ушла шестьдесят раз подряд, потому что отметку об отправке
    тоже некуда было записать. Место при этом кончалось неделями.

    Проверяем всё, чего тогда не хватило: событие пишется один раз,
    гаснет само, попадает в сводку и видно на первой странице.
    """
    from app import alerts, disk
    from app.config import settings
    from app.database import execute_changes

    execute_changes("DELETE FROM alert_events WHERE metric = 'panel_disk'")
    client.get("/lang/en", follow_redirects=False)
    old_limit = settings.disk_min_free_percent
    real_space = disk.free_space

    try:
        # Диск почти полон: свободно 2%
        disk.free_space = lambda: {"total": 100, "used": 98, "free": 2}
        settings.disk_min_free_percent = 15

        assert alerts.check_panel_disk() == "fired"
        # Второй раз молчит: событие уже записано, а не повторяется каждую минуту
        assert alerts.check_panel_disk() == ""

        event = query_one(
            "SELECT * FROM alert_events WHERE metric = 'panel_disk' ORDER BY id DESC")
        assert event["kind"] == "fired"
        assert event["device_id"] is None, "диск это не свойство точки"
        assert event["value"] == 2.0

        # В сводку попадает человеческой строкой, а не «panel_disk 2»
        line = alerts.describe(dict(event))
        assert "Free space on the panel disk" in line, line
        assert "2 %" in line, line

        # И висит на дашборде, пока места мало
        assert disk.low() is True
        page = client.get("/").text
        assert "Low disk space on the panel" in page

        # Место вернулось: гаснет само, тоже один раз
        disk.free_space = lambda: {"total": 100, "used": 50, "free": 50}
        assert alerts.check_panel_disk() == "resolved"
        assert alerts.check_panel_disk() == ""
        assert disk.low() is False
        assert "Low disk space on the panel" not in client.get("/").text

        # Проверку можно выключить совсем
        disk.free_space = lambda: {"total": 100, "used": 99, "free": 1}
        settings.disk_min_free_percent = 0
        assert alerts.check_panel_disk() == ""
        assert disk.low() is False

        # Правило по этой метрике завести нельзя: она не про точку,
        # и «весь парк» размножил бы одно событие на полсотни
        assert client.post("/api/alerts/rules", json={
            "metric": "panel_disk", "comparison": "below", "value": 10,
        }).status_code == 400
    finally:
        disk.free_space = real_space
        settings.disk_min_free_percent = old_limit


def test_alert_message_tells_when_it_fell_and_when_it_came_back(client, router):
    """
    В сводке стоит время падения, а не время срабатывания.

    Разница между ними это выдержка правила: точка упала в 12:17,
    «не отвечает полчаса» загорелось в 12:47. Человеку нужно первое,
    иначе по сообщению непонятно, попадает простой в рабочее время
    или нет.

    У выздоровления вместо бессмысленного «0 мин» стоят обе отметки
    и длительность: точка лежала от падения до подъёма, а не от
    срабатывания правила.
    """
    from datetime import datetime, timedelta, timezone

    from app import alerts
    from app.database import execute_changes, query_one, utcnow

    device_id = _add_device(client, router, "alert-clock")
    alerts.save_rule({
        "metric": "offline", "comparison": "above", "value": 30,
        "hold_minutes": 0, "scope_kind": "device", "scope_id": device_id,
    }, "admin")

    # Точка лежит сорок пять минут: это знает она сама, до всяких порогов
    fell = (datetime.now(timezone.utc) - timedelta(minutes=45)).strftime(
        "%Y-%m-%d %H:%M:%S")
    execute_changes(
        "UPDATE devices SET status = 'offline', status_changed_at = ? WHERE id = ?",
        (fell, device_id))

    assert alerts.evaluate()["fired"] == 1
    fired = query_one("SELECT * FROM alert_events WHERE kind = 'fired' AND device_id = ?"
                      " ORDER BY id DESC LIMIT 1", (device_id,))
    assert fired["started_at"] == fell, dict(fired)

    line = alerts.describe(dict(fired))
    assert line.startswith("alert-clock: Site not answering 45 min, since "), line
    assert alerts.clock(fell) in line

    # Точка поднялась: считаем от падения, а не от срабатывания правила
    execute_changes("UPDATE devices SET status = 'online', status_changed_at = ?"
                    " WHERE id = ?", (utcnow(), device_id))
    assert alerts.evaluate()["resolved"] == 1
    back = query_one("SELECT * FROM alert_events WHERE kind = 'resolved'"
                     " AND device_id = ? ORDER BY id DESC LIMIT 1", (device_id,))
    assert back["started_at"] == fell, dict(back)

    line = alerts.describe(dict(back))
    assert f"from {alerts.clock(fell)} to {alerts.clock(back['ts'])}" in line, line
    assert line.endswith("45 min"), line
    # Бессмысленного «0 мин» в строке выздоровления больше нет
    assert "not answering 0 min" not in line

    # Английская сводка получает то же самое своими словами
    english = alerts.describe(dict(back), "en")
    assert "from" in english and " to " in english, english


def test_alert_ignores_missing_values(client, router):
    """
    Нечитаемая метрика это не срабатывание и не выздоровление.

    У части плат нет датчика температуры, и правило «выше 60» не должно
    ни гореть на них, ни считаться проверенным.
    """
    from app import alerts
    from app.database import execute_changes

    device_id = _add_device(client, router, "alert-nodata")
    execute_changes("UPDATE devices SET temperature = '' WHERE id = ?", (device_id,))

    rule_id = alerts.save_rule({
        "metric": "temperature", "comparison": "above", "value": 60,
        "hold_minutes": 0, "scope_kind": "device", "scope_id": device_id,
    }, "admin")
    alerts.evaluate()
    assert [r for r in alerts.active() if r["rule_id"] == rule_id] == []

    # Появилось значение выше порога, выдержки нет: горит сразу
    execute_changes("UPDATE devices SET temperature = '75' WHERE id = ?", (device_id,))
    alerts.evaluate()
    assert len([r for r in alerts.active() if r["rule_id"] == rule_id]) == 1


def test_alert_scope_limits_devices(client, router):
    """Правило на группу не трогает точки из других групп."""
    from app import alerts
    from app.database import execute_changes, query_one as one

    first = _add_device(client, router, "alert-scope-1")
    second = _add_device(client, router, "alert-scope-2")
    client.post("/api/groups", data={"name": "порогов", "color": "blue"})
    group_id = one("SELECT id FROM groups WHERE name = 'порогов'")["id"]
    execute_changes("UPDATE devices SET group_id = ? WHERE id = ?", (group_id, first))
    execute_changes("UPDATE devices SET temperature = '80' WHERE id IN (?,?)",
                    (first, second))

    rule_id = alerts.save_rule({
        "metric": "temperature", "comparison": "above", "value": 60,
        "hold_minutes": 0, "scope_kind": "group", "scope_id": group_id,
    }, "admin")
    alerts.evaluate()

    hit = [r["device_id"] for r in alerts.active() if r["rule_id"] == rule_id]
    assert hit == [first], hit


def test_alert_scope_fallbacks_use_english_source_strings(monkeypatch):
    from app import i18n
    from app.routes import alerts as alert_routes

    i18n.load_catalogs()
    monkeypatch.setattr(alert_routes, "query_one", lambda *_args: None)
    assert alert_routes._scope_label({"scope_kind": "group", "scope_id": -1}) == "Group deleted"
    assert alert_routes._scope_label({"scope_kind": "device", "scope_id": -1}) == "Device deleted"
    assert alert_routes._scope_label({"scope_kind": "all", "scope_id": 0}) == "All devices"
    assert i18n.translate_text("Group deleted", "it") == "Gruppo eliminato"
    assert i18n.translate_text("Device deleted", "it") == "Dispositivo eliminato"
    assert i18n.translate_text("All devices", "it") == "Tutti i dispositivi"
    assert i18n.translate_text("Notification channel not found", "it") == (
        "Canale di notifica non trovato"
    )
    assert i18n.translate_text("Alert rule saved", "it") == "Regola di avviso salvata"
    assert i18n.translate_text(
        "Test message could not be sent: network timeout", "it"
    ) == "Invio del messaggio di test non riuscito: network timeout"


def test_alerts_page_and_rights(client, router):
    """
    Настройка порогов закрыта правом на просмотр, правка отдельным.

    Право осталось тем же, что было у отдельной страницы: раздел
    переехал на вкладку настроек, но доступ к нему по-прежнему даёт
    `alerts.view`, а не право видеть настройки целиком.
    """
    client.get("/lang/en", follow_redirects=False)
    page = client.get("/settings/alerts")
    assert page.status_code == 200
    assert "Rules" in page.text

    # Старый адрес уводит на мониторинг, где живёт горящее
    moved = client.get("/alerts", follow_redirects=False)
    assert moved.status_code == 303
    assert moved.headers["location"] == "/monitoring"

    _make_user(client, "alertblind", ["clients.view"])
    with _as("alertblind") as blind:
        assert blind.get("/alerts").status_code == 403
        assert blind.get("/settings/alerts").status_code == 403

    _make_user(client, "alertreader", ["alerts.view"])
    with _as("alertreader") as reader:
        assert reader.get("/settings/alerts").status_code == 200
        assert reader.post("/api/alerts/rules", json={
            "metric": "cpu", "comparison": "above", "value": 90, "hold_minutes": 5,
        }).status_code == 403

    # Негодная метрика отклоняется с понятным ответом, а не пятисоткой
    bad = client.post("/api/alerts/rules", json={"metric": "погода", "value": 1})
    assert bad.status_code == 400


# -------------------------------------------------------------- уведомления
@contextlib.contextmanager
def _fake_telegram():
    """
    Поддельный api.telegram.org на localhost.

    Заглушка, а не мок: панель делает настоящий HTTP-запрос, и ошибка
    в адресе или в теле сообщения видна здесь, а не в бою.
    """
    import json as json_lib
    import threading as th
    from http.server import BaseHTTPRequestHandler, HTTPServer

    received: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - имя задано библиотекой
            length = int(self.headers.get("Content-Length") or 0)
            body = json_lib.loads(self.rfile.read(length) or b"{}")
            received.append({"path": self.path, "body": body,
                             "headers": dict(self.headers)})
            answer = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(answer)))
            self.end_headers()
            self.wfile.write(answer)

        def log_message(self, *args):  # тишина в выводе тестов
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = th.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", received
    finally:
        server.shutdown()
        server.server_close()


def test_notify_sends_one_digest_to_telegram(client, router):
    """
    Пять событий уходят одним сообщением, а не пятью.

    Ради этого всё и затевалось: поток сообщений на дребезжащем парке
    перестают читать через неделю.
    """
    from app import alerts, notify
    from app.config import settings
    from app.database import execute, execute_changes, utcnow

    device_id = _add_device(client, router, "notify-digest")
    execute_changes("DELETE FROM alert_events")
    for index in range(5):
        execute(
            "INSERT INTO alert_events (rule_id, rule_name, device_id, device_name,"
            " metric, kind, value, ts, sent) VALUES (?,?,?,?,?,?,?,?,0)",
            (None, f"правило {index}", device_id, "notify-digest", "cpu",
             "fired", 90 + index, utcnow()),
        )

    with _fake_telegram() as (base, received):
        old_api, old_on = notify.TELEGRAM_API, settings.notify_enabled
        old_quiet = (settings.notify_quiet_from, settings.notify_quiet_to)
        try:
            notify.TELEGRAM_API = base
            settings.notify_enabled = True
            settings.notify_quiet_from = settings.notify_quiet_to = 0
            channel_id = notify.save_channel({
                "address": "-100500", "secret": "12345:secret",
            })

            result = notify.dispatch(force=True)
            assert result["sent"] == 5, result
            assert result["failed"] == 0
        finally:
            notify.TELEGRAM_API = old_api
            settings.notify_enabled = old_on
            settings.notify_quiet_from, settings.notify_quiet_to = old_quiet

    assert len(received) == 1, received
    assert received[0]["path"] == "/bot12345:secret/sendMessage"
    text = received[0]["body"]["text"]
    assert text.count("notify-digest") == 5, text
    assert received[0]["body"]["chat_id"] == "-100500"

    # События помечены отправленными и второй раз не уходят
    assert alerts.unsent() == []




def test_notify_is_silent_until_switched_on(client, router):
    """
    Пока уведомления выключены, панель наружу не ходит вовсе.

    Панель обещает работать в сети без интернета, и незапрошенный поход
    на api.telegram.org был бы нарушением обещания.
    """
    from app import notify
    from app.config import settings
    from app.database import execute, execute_changes, utcnow

    device_id = _add_device(client, router, "notify-off")
    execute_changes("DELETE FROM alert_events")
    execute("INSERT INTO alert_events (rule_name, device_id, device_name, metric,"
            " kind, value, ts, sent) VALUES (?,?,?,?,?,?,?,0)",
            ("тишина", device_id, "notify-off", "cpu", "fired", 99, utcnow()))

    with _fake_telegram() as (base, received):
        old_api, old_on = notify.TELEGRAM_API, settings.notify_enabled
        try:
            notify.TELEGRAM_API = base
            settings.notify_enabled = False
            notify.save_channel({"address": "-1", "secret": "1:2"})
            assert notify.dispatch(force=True) == {"sent": 0, "failed": 0,
                                                   "reason": "off"}
        finally:
            notify.TELEGRAM_API = old_api
            settings.notify_enabled = old_on

    assert received == []


def test_notify_quiet_hours_and_token_secrecy(client, router):
    """Тихие часы считаются через полночь, а токен наружу не отдаётся."""
    from datetime import datetime

    from app import notify
    from app.config import settings
    from app.database import query_one as one

    old = (settings.notify_quiet_from, settings.notify_quiet_to)
    try:
        settings.notify_quiet_from, settings.notify_quiet_to = 23, 7
        assert notify.quiet_now(datetime(2026, 8, 16, 2, 0)) is True
        assert notify.quiet_now(datetime(2026, 8, 16, 23, 30)) is True
        assert notify.quiet_now(datetime(2026, 8, 16, 12, 0)) is False

        # Совпадающие границы означают «тихих часов нет»
        settings.notify_quiet_from = settings.notify_quiet_to = 0
        assert notify.quiet_now(datetime(2026, 8, 16, 3, 0)) is False
    finally:
        settings.notify_quiet_from, settings.notify_quiet_to = old

    channel_id = notify.save_channel({
        "address": "-100777", "secret": "999:верь-мне",
    })
    # В базе токен зашифрован
    stored = one("SELECT secret_enc FROM notify_channels WHERE id = ?", (channel_id,))
    assert "верь-мне" not in str(stored["secret_enc"])

    # Наружу отдаётся только признак «задан»
    listed = [c for c in notify.channels() if c["id"] == channel_id][0]
    assert listed["has_secret"] is True
    assert "secret_enc" not in listed

    page = client.get("/alerts").text
    assert "верь-мне" not in page

    # Правка без токена не затирает прежний
    notify.save_channel({"id": channel_id, "address": "-100888", "secret": ""})
    again = [c for c in notify.channels() if c["id"] == channel_id][0]
    assert again["has_secret"] is True
    assert again["address"] == "-100888"


def test_notify_channels_need_permission(client, router):
    """Каналы заводит тот же, кто заводит пороги."""
    _make_user(client, "notifyreader", ["alerts.view"])
    with _as("notifyreader") as reader:
        assert reader.post("/api/notify/channels", json={
            "address": "-1", "secret": "1:2"}).status_code == 403
        assert reader.post("/api/notify/send").status_code == 403

    # Пустой чат отклоняется понятным ответом, а не пятисоткой
    bad = client.post("/api/notify/channels", json={"address": "", "secret": "1:2"})
    assert bad.status_code == 400


def test_heartbeat_pings_the_watchdog(client):
    """
    Панель регулярно дёргает внешний адрес.

    Сообщить о собственной смерти она не может: мёртвая программа ничего
    не отправляет. Поэтому тревогу поднимает тот, к кому сигнал перестал
    приходить.
    """
    import threading as th
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from app import notify
    from app.config import settings
    from app.database import execute_changes

    hits: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - имя задано библиотекой
            hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    th.Thread(target=server.serve_forever, daemon=True).start()

    old_url, old_minutes = settings.heartbeat_url, settings.heartbeat_minutes
    execute_changes("DELETE FROM notify_log WHERE kind = 'heartbeat'")
    try:
        settings.heartbeat_url = f"http://127.0.0.1:{server.server_port}/ping/abc"
        settings.heartbeat_minutes = 15
        assert notify.heartbeat() is True
        assert hits == ["/ping/abc"]

        # Второй раз подряд сигнал не идёт: интервал ещё не вышел
        assert notify.heartbeat() is False
        assert len(hits) == 1

        # Пустой адрес означает «выключено»
        settings.heartbeat_url = ""
        assert notify.heartbeat() is False
    finally:
        settings.heartbeat_url, settings.heartbeat_minutes = old_url, old_minutes
        server.shutdown()
        server.server_close()


def test_backup_age_metric_notices_a_missed_backup(client, router):
    """
    Несделанный бэкап это обычное правило по возрасту последней копии.

    Точка, у которой копий не было никогда, молчит: пустой список бэкапов
    виден и без порогов, а правило «старше суток» о ней ничего не знает.
    """
    from app import alerts
    from app.database import execute, execute_changes, utcnow

    device_id = _add_device(client, router, "alert-backup")
    rule_id = alerts.save_rule({
        "metric": "backup_age", "comparison": "above", "value": 24,
        "hold_minutes": 0, "scope_kind": "device", "scope_id": device_id,
    }, "admin")

    alerts.evaluate()
    assert [r for r in alerts.active() if r["rule_id"] == rule_id] == []

    execute("INSERT INTO backups (device_id, device_name, kind, filename, size,"
            " created_at) VALUES (?,?,?,?,?, datetime('now', '-30 hours'))",
            (device_id, "alert-backup", "binary", "old.backup", 1024))
    alerts.evaluate()
    assert len([r for r in alerts.active() if r["rule_id"] == rule_id]) == 1

    execute("INSERT INTO backups (device_id, device_name, kind, filename, size,"
            " created_at) VALUES (?,?,?,?,?,?)",
            (device_id, "alert-backup", "binary", "fresh.backup", 1024, utcnow()))
    alerts.evaluate()
    assert [r for r in alerts.active() if r["rule_id"] == rule_id] == []


def test_dialogs_use_the_house_markup():
    """
    Всё, что открывается через openModal, должно быть .modal-backdrop.

    Проверка появилась после того, как раздел порогов уехал с диалогом
    собственной разметки: без фона он не прятался, лежал блоком внизу
    страницы, а кнопка «Новое правило» выглядела сломанной. Стили и
    открытие модалок общие, отступать от них нельзя.
    """
    import re
    from pathlib import Path

    from app.config import BASE_DIR

    templates = sorted((BASE_DIR / "templates").rglob("*.html"))
    texts = {path: path.read_text(encoding="utf-8") for path in templates}
    everything = "\n".join(texts.values())

    broken = []
    for match in re.finditer(r"openModal\('([^']+)'\)", everything):
        target = match.group(1)
        for path, text in texts.items():
            found = re.search(r'<div class="([^"]*)" id="%s"' % re.escape(target), text)
            if found and "modal-backdrop" not in found.group(1):
                broken.append(f"{path.name}: #{target} = {found.group(1)}")

    assert not broken, broken


def test_alerts_dialog_opens_with_the_shared_helper(client):
    """Кнопка «Новое правило» зовёт общий openModal, а не свой код."""
    page = client.get("/settings/alerts").text
    assert 'class="modal-backdrop" id="rule-modal"' in page
    assert "openModal('rule-modal')" in page


def test_offline_value_is_shown_as_duration():
    """
    «1705.41» это правда, но человек читает «1 д 4 ч 25 мин».

    Минуты недоступности единственная метрика, где сырое число хуже
    пересчёта: почти двое суток в уме никто не переводит.
    """
    from app import alerts

    assert alerts.format_value("offline", 1705.41) == "1 d 4 h 25 min"
    assert alerts.format_value("offline", 30) == "30 min"
    assert alerts.format_value("cpu", 94.0) == "94 %"
    assert alerts.format_value("cpu", None) == "—"


def test_traffic_chart_switches_to_kilobits(client, router):
    """
    На аплинке в десятки килобит шкала должна быть в килобитах.

    Иначе ось подписана тремя одинаковыми «0.0 Мбит/с»: у парка на LTE
    мегабит это слишком крупная единица, и график превращается
    в прямую линию без масштаба.
    """
    from app import i18n, traffic
    from app.database import execute, utcnow
    from app.routes.devices import _traffic_panel

    device_id = _add_device(client, router, "traf-units")
    device = dict(query_one("SELECT * FROM devices WHERE id = ?", (device_id,)))
    for shift in (10, 5):
        execute(
            "INSERT INTO traffic_samples (device_id, interface, ts, rx_bps, tx_bps, span)"
            " VALUES (?,?, datetime('now', ?), ?,?,?)",
            (device_id, "lte1", f"-{shift} minutes", 85_000, 16_900, 60),
        )

    panel = _traffic_panel(device, 24, "en")
    assert "Kbit/s" in panel["rx"], panel["rx"][:200]
    assert "Mbit/s" not in panel["rx"]
    assert i18n.translate_text(traffic.human_rate(85_000), "it") == "85,0 Kbit/s"

    # Появился мегабитный интерфейс: шкала переключается обратно
    execute(
        "INSERT INTO traffic_samples (device_id, interface, ts, rx_bps, tx_bps, span)"
        " VALUES (?,?,?,?,?,?)",
        (device_id, "ether1", utcnow(), 12_000_000, 3_000_000, 60),
    )
    panel = _traffic_panel(device, 24, "en")
    assert "Mbit/s" in panel["rx"]


def test_traffic_volume_is_the_sum_of_samples(client, router):
    """
    Объём за период считается из тех же замеров, без второй таблицы.

    Замер это средняя скорость за известное число секунд, то есть ровно
    та разница счётчиков, из которой он получен. Значит сумма
    произведений обязана вернуть исходные байты: проверяем именно
    арифметику, а не красивое число.

    Заодно проверяем покрытие: пока точка лежала, замеров нет, и
    выдавать неполную сумму за полные сутки нельзя.
    """
    from app import traffic
    from app.database import execute
    from app.routes.devices import _traffic_panel

    client.get("/lang/en", follow_redirects=False)
    device_id = _add_device(client, router, "traf-volume")
    device = dict(query_one("SELECT * FROM devices WHERE id = ?", (device_id,)))

    # Четыре замера по 900 секунд: час покрытия из суток
    for shift in (30, 45, 60, 75):
        execute(
            "INSERT INTO traffic_samples (device_id, interface, ts, rx_bps, tx_bps, span)"
            " VALUES (?,?, datetime('now', ?), ?,?,?)",
            (device_id, "ether1", f"-{shift} minutes", 8_000_000, 800_000, 900),
        )

    amount = traffic.volume(device_id, "ether1", hours=24)
    # 8 Мбит/с × 900 с × 4 = 28 800 000 000 бит = 3 600 000 000 байт
    assert amount["rx"] == 3_600_000_000
    assert amount["tx"] == 360_000_000
    assert amount["covered"] == 3600

    # Замер старше периода в сумму не попадает
    execute(
        "INSERT INTO traffic_samples (device_id, interface, ts, rx_bps, tx_bps, span)"
        " VALUES (?,?, datetime('now', '-30 hours'), ?,?,?)",
        (device_id, "ether1", 100_000_000, 100_000_000, 900),
    )
    assert traffic.volume(device_id, "ether1", hours=24)["rx"] == 3_600_000_000

    # По интерфейсу без замеров сумма нулевая, а не отсутствующая
    assert traffic.volume(device_id, "ether9", hours=24) == {
        "rx": 0.0, "tx": 0.0, "covered": 0.0}

    assert traffic.human_volume(3_600_000_000) == "3.4 GiB"
    assert traffic.human_volume(0) == "0 B"
    from app import i18n

    i18n.load_catalogs()
    assert i18n.translate_text("3.4 GiB", "it") == "3,4 GiB"
    assert i18n.translate_text("2.5 Mbit/s", "it") == "2,5 Mbit/s"

    panel = _traffic_panel(device, 24, "en")
    row = next(t for t in panel["totals"] if t["name"] == "ether1")
    assert row["rx"] == "3.4 GiB"
    assert row["tx"] == "343.3 MiB"
    assert row["all"] == "3.7 GiB"
    italian_panel = _traffic_panel(device, 24, "it")
    italian_row = next(t for t in italian_panel["totals"] if t["name"] == "ether1")
    assert italian_row["rx"] == "3,4 GiB"
    assert italian_row["tx"] == "343,3 MiB"
    assert italian_row["all"] == "3,7 GiB"
    # Час замеров из суток: строка обязана об этом сказать
    assert row["share"] == 4, row["share"]
    assert panel["period"] == "Volume over the day"

    page = client.get(f"/devices/{device_id}").text
    assert "Volume over the day" in page
    assert "3.4 GiB" in page
    assert "Samples do not cover the entire period" in page


def test_traffic_list_puts_the_uplink_first_and_hides_service_interfaces(client, router):
    """
    Аплинк первым, служебное под спойлером.

    Четырнадцать галочек в три ряда, где lte1 десятый по алфавиту, это
    не список, а стена. Петля и клиентские туннели прячутся, но не
    исчезают: за ними тоже можно следить, если попросить.
    """
    from app import traffic
    from app.routes.devices import _traffic_panel

    device_id = _add_device(client, router, "traf-order")
    traffic.remember_uplink(device_id, "wlan1")
    device = dict(query_one("SELECT * FROM devices WHERE id = ?", (device_id,)))
    client.post(f"/api/devices/{device_id}/inventory")

    panel = _traffic_panel(device, 24, "en")
    names = [row["name"] for row in panel["interfaces"]]
    assert names[0] == "wlan1", names

    minor = {row["name"] for row in panel["interfaces"] if row["minor"]}
    assert "lo" not in names or "lo" in minor

    # Отмеченный служебный интерфейс перестаёт быть второстепенным
    traffic.set_watch(device_id, "lo", True)
    panel = _traffic_panel(device, 24, "en")
    row = [r for r in panel["interfaces"] if r["name"] == "lo"]
    if row:
        assert row[0]["minor"] is False


def test_sort_has_a_third_click_that_resets_it():
    """
    Третий клик по заголовку возвращает порядок сервера.

    Без него сортировка, выбранная однажды, живёт в браузере вечно:
    журнал действий, отсортированный по «подробностям», выглядит кашей,
    и вернуть хронологию нечем.
    """
    from app.config import BASE_DIR

    code = (BASE_DIR / "static" / "sort.js").read_text(encoding="utf-8")
    assert "function resetSort" in code
    assert "sortDir === 'desc'" in code
    assert "localStorage.removeItem" in code


def test_dispatch_says_why_it_stayed_silent(client, router):
    """
    Молчание объясняется причиной, а не ответом «отправлено: 0».

    Именно на этом обожглись в бою: отправка была выключена в настройках,
    кнопка отвечала нулём, проверочное сообщение при этом уходило, и
    понять, что происходит, было нельзя.
    """
    from app import notify
    from app.config import settings
    from app.database import execute, execute_changes, utcnow

    device_id = _add_device(client, router, "notify-why")
    execute_changes("DELETE FROM alert_events")
    execute_changes("DELETE FROM notify_channels")

    old = (settings.notify_enabled, settings.notify_quiet_from, settings.notify_quiet_to)
    try:
        settings.notify_quiet_from = settings.notify_quiet_to = 0

        # Выключено: это первая и главная причина
        settings.notify_enabled = False
        assert notify.dispatch(force=True)["reason"] == "off"
        assert notify.why_silent() == "off"

        # Включили, но чата нет
        settings.notify_enabled = True
        assert notify.dispatch(force=True)["reason"] == "no_channels"
        assert notify.why_silent() == "no_channels"

        # Чат есть, событий нет
        notify.save_channel({"address": "-100", "secret": "1:2"})
        assert notify.dispatch(force=True)["reason"] == "nothing"
        assert notify.why_silent() == "nothing"

        # Событие есть: причина молчания исчезает
        execute("INSERT INTO alert_events (rule_name, device_id, device_name, metric,"
                " kind, value, ts, sent) VALUES (?,?,?,?,?,?,?,0)",
                ("почему", device_id, "notify-why", "cpu", "fired", 99, utcnow()))
        assert notify.why_silent() == ""
    finally:
        (settings.notify_enabled, settings.notify_quiet_from,
         settings.notify_quiet_to) = old


def test_send_now_answers_with_a_human_reason(client, router):
    """Кнопка «отправить сейчас» возвращает текст причины, а не пустоту."""
    from app.config import settings

    old = settings.notify_enabled
    try:
        settings.notify_enabled = False
        answer = client.post("/api/notify/send").json()
        assert answer["sent"] == 0
        assert answer["reason"] == "off"
        assert answer["message"] == "Sending is switched off in the panel settings"
    finally:
        settings.notify_enabled = old


def test_webhook_is_gone(client):
    """
    Вебхука больше нет: канал только один, Телеграм.

    Проверяем не только код, но и страницу: половина удалённой функции,
    оставшаяся в интерфейсе, хуже, чем её отсутствие.
    """
    from app import notify

    assert "webhook" not in notify.__doc__.lower()
    assert "X-Tikpilot-Token" not in (notify.send.__doc__ or "")

    page = client.get("/alerts").text
    assert "X-Tikpilot-Token" not in page

    # Вид канала больше не выбирается: что бы ни прислали, это Телеграм
    channel_id = notify.save_channel({"kind": "webhook", "address": "-42",
                                      "secret": "1:2"})
    saved = [c for c in notify.channels() if c["id"] == channel_id][0]
    assert saved["kind"] == "telegram"


def test_deleting_a_device_clears_its_thresholds_and_traffic(client, router):
    """
    Удалённая точка не остаётся гореть в счётчике меню.

    Паспорт и клиенты уходят каскадом, у порогов и трафика внешнего ключа
    нет, и добавить его задним числом SQLite не даёт. Пока строки не
    убирали, страница показывала одну сработку, а счётчик в меню два:
    список соединяется с устройствами, счётчик считал строки состояния.
    """
    from app import alerts, traffic
    from app.database import execute_changes, query_one as one

    device_id = _add_device(client, router, "alert-gone")
    execute_changes("UPDATE devices SET temperature = '90' WHERE id = ?", (device_id,))
    rule_id = alerts.save_rule({
        "metric": "temperature", "comparison": "above", "value": 60,
        "hold_minutes": 0, "scope_kind": "device", "scope_id": device_id,
    }, "admin")
    traffic.set_watch(device_id, "ether2", True)
    alerts.evaluate()
    assert len([r for r in alerts.active() if r["rule_id"] == rule_id]) == 1

    client.post(f"/api/devices/{device_id}/delete")

    left = one("SELECT COUNT(*) AS c FROM alert_state WHERE device_id = ?", (device_id,))
    assert left["c"] == 0
    assert traffic.watched(device_id) == set()

    # Ни в «сейчас за порогом», ни в счётчике меню её больше нет.
    # В ленте срабатываний имя остаётся: это история, там оно записано
    # отдельным полем и после удаления точки не врёт
    assert [r for r in alerts.active() if r["device_id"] == device_id] == []
    counted = one("SELECT COUNT(*) AS c FROM alert_state s"
                  " JOIN devices d ON d.id = s.device_id WHERE s.firing = 1")
    assert counted["c"] == len(alerts.active())


def test_housekeeping_sweeps_orphan_rows(client, router):
    """Строки от точек, удалённых мимо панели, подчищает ночная уборка."""
    from app.database import cleanup_orphan_rows, execute, utcnow

    execute("INSERT INTO alert_state (rule_id, device_id, since, firing,"
            " last_value, updated_at) VALUES (?,?,?,?,?,?)",
            (999999, 999999, utcnow(), 1, 1.0, utcnow()))
    execute("INSERT INTO traffic_counters (device_id, interface, ts, rx_bytes,"
            " tx_bytes) VALUES (?,?,?,?,?)", (999999, "ether1", utcnow(), 1, 1))

    assert cleanup_orphan_rows() >= 2
    assert cleanup_orphan_rows() == 0


def test_public_page_hides_the_operator_by_default(client, router):
    """
    Публичный лист показывает имя точки и состояние, и ничего сверх.

    Оператор появляется только по галочке группы, и только имя: адрес
    и уровень сигнала из operator_detail это уже сведения о сети,
    которым на странице для подрядчика не место.
    """
    from app.database import execute, execute_changes, query_one as one

    device_id = _add_device(client, router, "public-op")
    client.post("/api/groups", data={"name": "public-group", "color": "green"})
    group_id = one("SELECT id FROM groups WHERE name = 'public-group'")["id"]
    execute_changes(
        "UPDATE devices SET group_id = ?, operator = 'MegaCarrier',"
        " operator_detail = '178.178.200.108 · LTE -71 dBm' WHERE id = ?",
        (group_id, device_id))

    r = client.post(f"/api/groups/{group_id}/public-link", json={"enabled": True})
    token = one("SELECT public_token FROM groups WHERE id = ?", (group_id,))["public_token"]

    with _anon() as anon:
        page = anon.get(f"/status/{token}").text
        assert "public-op" in page
        assert "MegaCarrier" not in page
        assert "178.178.200.108" not in page

    # Включаем показ оператора
    r = client.post(f"/api/groups/{group_id}/public-operator")
    assert r.json()["enabled"] is True

    with _anon() as anon:
        page = anon.get(f"/status/{token}").text
        assert "MegaCarrier" in page
        # Подробности не показываются никогда
        assert "178.178.200.108" not in page
        assert "dBm" not in page

    # И выключается обратно
    assert client.post(f"/api/groups/{group_id}/public-operator").json()["enabled"] is False
    with _anon() as anon:
        assert "MegaCarrier" not in anon.get(f"/status/{token}").text


def test_public_operator_toggle_needs_permission(client, router):
    """Галочку переключает тот, кто управляет группами."""
    from app.database import query_one as one

    client.post("/api/groups", data={"name": "operator-permission", "color": "blue"})
    group_id = one("SELECT id FROM groups WHERE name = 'operator-permission'")["id"]

    _make_user(client, "groupless", ["clients.view"])
    with _as("groupless") as limited:
        assert limited.post(f"/api/groups/{group_id}/public-operator").status_code == 403


def test_chart_marks_time_and_the_peak(client, router):
    """
    На графике видно, когда было больше всего.

    Двух подписей по краям для этого мало: на суточном графике всплеск
    можно только угадать. Проверяем, что появились промежуточные отметки
    времени, вертикальная сетка и подписанный максимум.
    """
    from app import charts

    points = [(f"2026-08-16 {hour:02d}:00:00", float(hour)) for hour in range(24)]
    svg = charts.line_chart([charts.Series("ether1", points, charts.COLORS[0])],
                            unit=" Mbit/s", fill=True, peak=True)

    # Подписей времени больше двух, и они не только по краям
    assert svg.count('<text') >= 6, svg[:400]
    # Пик подписан значением
    assert "23" in svg
    # Заливка под линией
    assert 'fill-opacity="0.14"' in svg
    # Пропорции не ломаются: подписи больше не растягивает по ширине
    assert 'preserveAspectRatio="none"' not in svg

    # При наведении браузер показывает время и значение: над каждой точкой
    # стоит прозрачный столбец с <title>, скрипты для этого не нужны
    assert svg.count('class="chart-hit"') == len(points)
    assert "<title>" in svg
    assert "16.08 12:00" in svg or "16.08 05:00" in svg


def test_traffic_samples_are_averaged_into_even_buckets(client, router):
    """
    Пила на графике это разная длина интервалов, а не трафик.

    Обходы идут не строго по часам, поэтому соседние замеры считаются
    за разные промежутки. Корзины одинаковой длины убирают пилу, а
    пустые остаются пустыми: линия должна рваться, а не соединять два
    далёких значения прямой.
    """
    from app import traffic

    now = _dt.datetime.now(_dt.timezone.utc)
    rows = []
    for minutes, rx in ((5, 1_000_000), (7, 3_000_000), (100, 500_000)):
        moment = now - _dt.timedelta(minutes=minutes)
        rows.append({"ts": moment.strftime("%Y-%m-%d %H:%M:%S"),
                     "rx_bps": rx, "tx_bps": 0})

    buckets = traffic.bucketed(rows, hours=6, target=36)
    assert len(buckets) >= 30

    filled = [b for b in buckets if b["rx_bps"] is not None]
    # Два свежих замера попали в одну корзину и усреднились
    assert any(abs(b["rx_bps"] - 2_000_000) < 1 for b in filled), filled
    # Старый замер остался отдельно, а между ними дыра
    assert any(abs(b["rx_bps"] - 500_000) < 1 for b in filled), filled
    assert any(b["rx_bps"] is None for b in buckets)


def test_axis_labels_do_not_collide_or_get_clipped():
    """
    Подписи оси помещаются целиком и не налезают друг на друга.

    Дважды подряд ловили это глазами на живой панели: сначала «1.4 Мбит/с»
    уезжало за левый край и оставалось «4Мбит/с», потом подпись единицы
    легла на верхнее значение и вышло «Мбит/49.2». Проверка дешёвая,
    а ошибка каждый раз выглядит как враньё в цифрах.
    """
    import re

    from app import charts

    points = [(f"2026-08-16 {h:02d}:00:00", 49.2 if h % 3 else 0.4) for h in range(24)]
    svg = charts.line_chart([charts.Series("ether1", points, charts.COLORS[0])],
                            unit=" Мбит/с", y_min=0, fill=True, peak=True)

    labels = re.findall(r'<text x="([\d.]+)" y="([\d.]+)"[^>]*>([^<]+)</text>', svg)
    unit = [(float(x), float(y)) for x, y, text in labels if text == "Мбит/с"]
    assert unit, labels

    # Ничего не уехало за левый край
    assert all(float(x) >= 0 for x, _, _ in labels), labels

    # Между подписью единицы и верхним значением оси есть просвет
    unit_y = unit[0][1]
    numbers = [float(y) for _, y, text in labels
               if re.fullmatch(r"[\d.]+", text)]
    assert min(numbers) - unit_y >= 8, (unit_y, sorted(numbers)[:3])


# ------------------------------------------------------- тест скорости
def test_speedtest_measures_between_two_sites(client, router):
    """
    Замер полосы от одной точки до другой, обеими сторонами сразу.

    Смысл действия в том, что панель знает пароли от обеих сторон:
    человеку пришлось бы включить btest на цели, вспомнить её логин,
    сходить на первую точку, померить и не забыть выключить сервер.
    Здесь проверяется вся цепочка, включая последний шаг.
    """
    with FakeRouter(username="tikpilot", password="s3cret") as target_fake:
        source = _add_device(client, router, "speed-source")
        target = _add_device(client, target_fake, "speed-target")

        job = _run_and_wait(client, "speedtest", [source], {
            "target_id": str(target), "duration": "5",
            "direction": "receive", "protocol": "tcp",
        })
        assert job["ok_count"] == 1, job

        # Мерили именно тем, что просили
        assert router.btest_runs, "тест на исходной точке не запускался"
        run = router.btest_runs[-1]
        assert run["duration"] == "5s"
        assert run["direction"] == "receive"
        assert run["user"] == "tikpilot"

        # Сервер на цели включили и вернули как было
        assert target_fake.btest_switches == [True, False], target_fake.btest_switches
        assert target_fake.btest_server is False

        text = client.get(f"/jobs/{job['id']}").text
        # Имя цели, а не её номер, и общие для всех строк единицы:
        # столбик из полусотни строк должен читаться без пересчёта в уме
        assert "speed-target" in text
        assert "Mbit/s" in text
        assert "bit/s," not in text.replace("Mbit/s,", "")

        # В строке только то, что мерили. Просили приём, значит про
        # передачу речи нет: RouterOS встречное направление не сообщает,
        # и «передача -» читалось бы как поломка теста
        assert "rx " in text
        assert "tx " not in text, "в отчёт попало направление, которое не мерили"


def test_speedtest_line_matches_the_direction(client, router):
    """
    Строка результата меняется вместе с направлением.

    Нашлось глазами на живом парке: при направлении «приём» в отчёте
    стояло «передача -», и это выглядело так, будто тест наполовину
    не отработал. Тест отрабатывал, просто в строке печаталось поле,
    которого при таком направлении быть не может.
    """
    with FakeRouter(username="tikpilot", password="s3cret") as target_fake:
        source = _add_device(client, router, "speed-dir-source")
        target = _add_device(client, target_fake, "speed-dir-target")

        def run(direction):
            job = _run_and_wait(client, "speedtest", [source], {
                "target_id": str(target), "duration": "5",
                "direction": direction, "protocol": "tcp",
            })
            assert job["ok_count"] == 1, job
            return client.get(f"/jobs/{job['id']}").text

        transmit = run("transmit")
        assert "tx " in transmit
        assert "rx " not in transmit

        both = run("both")
        assert "rx " in both and "tx " in both


def test_speedtest_closes_the_door_after_a_failure(client, router):
    """
    Сервер btest выключается и тогда, когда сам тест не удался.

    Это важнее удачного случая: включённый сервер на удалённой точке
    остаётся открытой дверью, а ошибку человек увидит и повторит,
    и после третьей попытки дверей будет три.
    """
    with FakeRouter(username="tikpilot", password="s3cret") as target_fake:
        source = _add_device(client, router, "speed-source-bad")
        target = _add_device(client, target_fake, "speed-target-bad")
        router.btest_fails = True
        try:
            job = _run_and_wait(client, "speedtest", [source],
                                {"target_id": str(target), "duration": "5"})
        finally:
            router.btest_fails = False

        assert job["fail_count"] == 1, job
        assert target_fake.btest_switches == [True, False], target_fake.btest_switches


def test_speedtest_refuses_to_measure_to_itself(client, router):
    """Точка не может мерить скорость сама до себя: это не измерение."""
    device_id = _add_device(client, router, "speed-self")
    job = _run_and_wait(client, "speedtest", [device_id],
                        {"target_id": str(device_id), "duration": "5"})
    assert job["fail_count"] == 1, job


def test_device_list_for_forms_respects_scope(client):
    """Короткий список точек не показывает то, чего человеку не видно."""
    data = client.get("/api/devices/brief").json()
    assert "devices" in data
    assert all({"id", "name", "host"} <= set(row) for row in data["devices"])


# ------------------------------------------------------ требует внимания
def test_attention_shows_offline_sites(client, router):
    """Недоступная точка попадает в сводку и на дашборд."""
    from app import attention
    from app.database import execute

    device_id = _add_device(client, router, "attn-offline")
    execute("UPDATE devices SET status = 'offline',"
            " status_changed_at = datetime('now', '-2 hours') WHERE id = ?",
            (device_id,))

    items = {item.key: item for item in attention.collect()}
    assert "offline" in items
    assert items["offline"].level == "bad"
    # Имена в пояснении обрезаются на третьем: полный список берём из
    # самого пункта, иначе тест ломается от порядка прогона соседей
    assert device_id in [row["id"] for row in items["offline"].devices]

    page = client.get("/").text
    assert "Offline" in page


def test_attention_notices_flapping(client, router):
    """
    Мигающая точка отличается от упавшей.

    Карточка показывает состояние на момент опроса, и точка, которая
    падает и встаёт каждые полчаса, половину времени выглядит здоровой.
    В сводке она должна называться своим именем.
    """
    from app import attention
    from app.database import execute

    device_id = _add_device(client, router, "attn-flap")
    for index in range(attention.FLAP_CHANGES):
        execute(
            "INSERT INTO status_events (device_id, device_name, status, ts)"
            " VALUES (?,?,?, datetime('now', '-1 hour'))",
            (device_id, "attn-flap", "offline" if index % 2 else "online"),
        )

    items = {item.key: item for item in attention.collect()}
    assert "flapping" in items, items
    assert device_id in [row["id"] for row in items["flapping"].devices]


def test_attention_respects_visibility_scope():
    """Оператору с пустой областью сводка не рассказывает про чужие точки."""
    from app import attention

    keys = {item.key for item in attention.collect((" AND 0=1", []))}
    assert "offline" not in keys
    assert "flapping" not in keys


def test_attention_survives_a_broken_check(monkeypatch):
    """
    Упавшая проверка не уносит с собой весь дашборд.

    Сводка это первое, что видит человек. Одна опечатка в одном запросе
    не должна превращать главную страницу в ошибку пятьсот.
    """
    from app import attention

    def boom(_scope):
        raise RuntimeError("проверка сломалась")

    monkeypatch.setattr(attention, "CHECKS", (boom, attention._check_updates))
    attention.collect()  # не должно бросить


def test_attention_sorts_the_worst_first():
    """Красное выше жёлтого: список читают сверху и не всегда дочитывают."""
    from app import attention

    items = [
        attention.Item(key="a", level="info", group="security", title="и"),
        attention.Item(key="b", level="warn", group="hygiene", title="п"),
        attention.Item(key="c", level="bad", group="availability", title="б"),
    ]
    items.sort(key=lambda i: attention.LEVEL_ORDER[i.level])
    assert [i.key for i in items] == ["c", "b", "a"]
    assert attention.worst_level(items) == "bad"


def test_speedtest_runs_sites_one_at_a_time(client, router):
    """
    Замеры не идут параллельно.

    Двенадцать точек, которые одновременно меряют полосу до одной цели,
    делят её канал между собой. Панель получает двенадцать заниженных
    чисел, и каждое выглядит как измерение. Проверяется по заглушке:
    одновременных тестов на ней быть не должно.
    """
    from app.actions import get_action

    assert get_action("speedtest").serial is True

    with FakeRouter(username="tikpilot", password="s3cret") as target_fake:
        first = _add_device(client, router, "speed-serial-1")
        second = _add_device(client, router, "speed-serial-2")
        target = _add_device(client, target_fake, "speed-serial-target")

        job = _run_and_wait(client, "speedtest", [first, second],
                            {"target_id": str(target), "duration": "5"})
        assert job["ok_count"] == 2, job
        # Сервер на цели включали и гасили дважды, а не один раз на двоих:
        # вторая точка начала после того, как первая закончила
        assert target_fake.btest_switches == [True, False, True, False], \
            target_fake.btest_switches


def test_job_params_show_the_target_name(client, router):
    """В параметрах задачи стоит имя точки, а не её номер в базе."""
    from app.actions import describe_params, get_action

    target = _add_device(client, router, "speed-named-target")
    text = describe_params(get_action("speedtest"), {"target_id": str(target)})
    assert "speed-named-target" in text
    assert str(target) not in text


def test_attention_judges_memory_as_a_share_of_the_board(client, router):
    """
    Мало памяти это доля, а не мегабайты.

    Обидный случай с живого парка: hAP lite с 32 МиБ на борту и 11 МиБ
    свободных попадал в список каждый день. Памяти на нём больше
    не станет, а список, где вечно висит одно и то же, перестают читать
    целиком. На той же плате три мегабайта свободных это уже беда,
    и разница между двумя случаями видна только в долях.
    """
    from app import attention
    from app.database import execute

    small = _add_device(client, router, "attn-mem-small")
    tight = _add_device(client, router, "attn-mem-tight")

    # Обе платы на 32 МиБ: у одной свободна треть, у другой почти ничего
    for device_id, free in ((small, 11 * 1048576), (tight, 2 * 1048576)):
        execute("UPDATE devices SET total_memory = ? WHERE id = ?",
                (32 * 1048576, device_id))
        execute("INSERT INTO device_metrics (device_id, ts, cpu_load, free_memory)"
                " VALUES (?, datetime('now', '-1 minute'), NULL, ?)",
                (device_id, free))

    items = {item.key: item for item in attention.collect()}
    flagged = [row["id"] for row in items["memory"].devices] if "memory" in items else []
    assert tight in flagged, "плата с двумя мегабайтами свободных должна попасть"
    assert small not in flagged, "треть свободной памяти это не повод"


def test_attention_falls_back_when_the_board_size_is_unknown(client, router):
    """Пока плата не сказала свой объём, судим по-старому, абсолютным запасом."""
    from app import attention
    from app.database import execute

    device_id = _add_device(client, router, "attn-mem-unknown")
    execute("UPDATE devices SET total_memory = 0 WHERE id = ?", (device_id,))
    execute("INSERT INTO device_metrics (device_id, ts, cpu_load, free_memory)"
            " VALUES (?, datetime('now', '-1 minute'), NULL, ?)",
            (device_id, 3 * 1048576))

    items = {item.key: item for item in attention.collect()}
    assert device_id in [row["id"] for row in items["memory"].devices]


def test_board_memory_is_remembered_from_the_poll(client, router):
    """Объём памяти платы записывается при обычном опросе."""
    from app.database import query_one

    device_id = _add_device(client, router, "attn-mem-poll")
    job = _run_and_wait(client, "check", [device_id], {})
    assert job["ok_count"] == 1, job

    row = query_one("SELECT total_memory FROM devices WHERE id = ?", (device_id,))
    assert row["total_memory"] == 2147483648


# ------------------------------------------------------------------ /healthz
def test_healthz_answers_without_login(client):
    """Проверка здоровья отвечает без входа в систему."""
    with _anon() as outside:
        r = outside.get("/healthz")
        assert r.status_code == 200
        assert r.json() == {"status": "ok"}


def test_healthz_is_open_from_untrusted_networks():
    """
    Проверка здоровья доступна и при включённом ограничении по сетям.

    Спрашивает её обычно не человек, а установщик, systemd или внешний
    наблюдатель, и приходят они с адреса, которого в доверенных сетях
    нет. Из-за этого установщик пугал сообщением «интерфейс не отвечает»
    на совершенно здоровой панели: страница входа честно отвечала 403.
    """
    from app.config import settings
    from app.netguard import parse_networks

    saved = settings.admin_networks
    settings.admin_networks = parse_networks("10.0.0.0/8")
    try:
        with _anon() as outside:
            assert outside.get("/login").status_code == 403
            assert outside.get("/healthz").status_code == 200
    finally:
        settings.admin_networks = saved


def test_healthz_reports_a_dead_database(client, monkeypatch):
    """
    База не читается - здоровье не «ok».

    Процесс, который поднялся, но не может прочитать SQLite, для
    наблюдателя ничем не лучше упавшего. Ровно это и случилось, когда
    кончилось место на диске: служба работала, панель не открывалась.
    """
    from app.routes import pages

    def boom(*_args, **_kwargs):
        raise RuntimeError("disk I/O error")

    monkeypatch.setattr("app.database.query_one", boom)
    r = client.get("/healthz")
    assert r.status_code == 503
    assert r.json()["status"] == "error"


# --------------------------------------------------------- отчёт по точке
def test_device_report_renders_for_one_site(client, router):
    """
    Отчёт по площадке: свои цифры, свой журнал падений, свой трафик.

    Отдельный документ от отчёта по парку: там точка это строка из
    полусотни, здесь вопрос «как работала эта площадка», и спрашивает
    его обычно не технарь, а арендатор канала или начальник.
    """
    from app.database import execute

    device_id = _add_device(client, router, "Отчётная точка")
    # Одно падение внутри периода, чтобы в журнале была строка
    execute("INSERT INTO status_events (device_id, device_name, status, ts, downtime)"
            " VALUES (?,?,?, datetime('now','-3 hours'), NULL)",
            (device_id, "Отчётная точка", "offline"))
    execute("INSERT INTO status_events (device_id, device_name, status, ts, downtime)"
            " VALUES (?,?,?, datetime('now','-2 hours'), 3600)",
            (device_id, "Отчётная точка", "online"))

    page = client.get(f"/devices/{device_id}/report?hours=720")
    assert page.status_code == 200
    text = page.text
    assert "Отчётная точка" in text
    assert "Outage log" in text
    assert "Equipment at the site" in text
    # Документ печатается сам по себе: панельного меню в нём быть не должно
    assert "<style>" in text
    assert 'class="sidebar"' not in text


def test_device_report_hides_sites_out_of_scope(client, router):
    """
    Чужая точка не подтверждает даже своё существование.

    Ограниченный оператор, подставивший в адрес чужой номер, должен
    получить то же самое, что и на несуществующем номере.
    """
    device_id = _add_device(client, router, "чужая-для-отчёта")
    _make_user(client, "scoped-report", ["devices.view"],
               scope_all=False, groups=(), devices=())

    with _as("scoped-report") as limited:
        r = limited.get(f"/devices/{device_id}/report", follow_redirects=False)
        assert r.status_code == 303
        missing = limited.get("/devices/999999/report", follow_redirects=False)
        assert missing.status_code == r.status_code


def test_device_report_counts_traffic_for_the_period(client, router):
    """Объём за период считается по тем же замерам, что и в карточке."""
    from app.database import execute

    device_id = _add_device(client, router, "трафик-в-отчёте")
    for minutes in (10, 20, 30):
        execute(
            "INSERT INTO traffic_samples (device_id, interface, ts, rx_bps, tx_bps, span)"
            " VALUES (?,?, datetime('now', ?), ?, ?, ?)",
            (device_id, "ether1", f"-{minutes} minutes", 8_000_000, 4_000_000, 600),
        )

    page = client.get(f"/devices/{device_id}/report?hours=24")
    assert page.status_code == 200
    assert "Traffic over the period" in page.text
    assert "ether1" in page.text


def test_report_scale_does_not_exaggerate_a_bad_day():
    """
    Шкала обрезается только когда все дни хорошие.

    Было так: один день на 79,7% опускал нижнюю границу до 79,5, его
    столбик ложился на самую ось и читался как «площадка не работала
    вовсе». Разница между «плохо» и «совсем мертво» в документе, который
    несут начальству, стоит дорого.
    """
    from app.routes.pages import _report_floor

    # Плохой день: шкала полная, провал виден таким, какой он есть
    assert _report_floor([100.0, 100.0, 79.7]) == 0.0
    assert _report_floor([88.0, 100.0]) == 0.0

    # Обычный день с одной упавшей точкой из полусотни это 98%. Обрезать
    # шкалу ради него нельзя: столбик уехал бы к середине поля, и спокойный
    # день читался бы как «лежала половина парка»
    assert _report_floor([97.6, 100.0]) == 0.0
    assert _report_floor([98.9, 100.0]) == 0.0

    # Всё окно между 99 и 100: вот теперь обрезка и нужна, иначе разницы
    # не видно вовсе. Граница круглая
    assert _report_floor([99.98, 99.91]) == 99.5
    assert _report_floor([99.4, 100.0]) == 99.0

    # Идеальный период тоже не должен схлопывать шкалу в точку
    assert _report_floor([100.0, 100.0]) == 99.5
    assert _report_floor([]) == 99.5


def test_report_explains_only_a_cut_scale(client, router):
    """
    Подпись под графиком есть только у обрезанной шкалы.

    Обрезанной она нужна: без неё столбик в 99,2 процента читается как
    провал. У обычной шкалы подпись сообщала, что всё в порядке, а такие
    строки человек перестаёт читать через неделю.
    """
    from app.database import execute

    device_id = _add_device(client, router, "шкала-в-отчёте")
    execute("INSERT INTO status_events (device_id, device_name, status, ts, downtime)"
            " VALUES (?,?,?, datetime('now','-30 hours'), NULL)",
            (device_id, "шкала-в-отчёте", "offline"))
    execute("INSERT INTO status_events (device_id, device_name, status, ts, downtime)"
            " VALUES (?,?,?, datetime('now','-24 hours'), 21600)",
            (device_id, "шкала-в-отчёте", "online"))

    # Полсуток простоя за неделю: шкала обычная, объяснять нечего
    text = client.get(f"/devices/{device_id}/report?hours=168").text
    assert "The scale starts" not in text
    assert "Full scale" not in text

    # А у ровного месяца шкала обрезана, и подпись обязана быть
    calm_id = _add_device(client, router, "ровная-шкала")
    assert "The scale starts" in client.get(
        f"/devices/{calm_id}/report?hours=720").text


def test_chart_bars_are_not_a_traffic_light(client, router):
    """
    Столбик красный только при настоящем провале.

    Пороги таблицы (99,5 и 98) годятся для точки за период, но не для
    столбика: при парке в полсотни одна лежащая точка это ровно 98%,
    то есть «плохо» по таблице и обычный день по жизни. Красили по тем
    же порогам, и сутки покрывались сплошной красной стеной, на которой
    не видно ни беды, ни спокойного дня.
    """
    from app.routes.pages import _chart_color

    assert _chart_color(100.0) == "var(--accent)"
    assert _chart_color(98.0) == "var(--accent)"
    assert _chart_color(90.0) == "var(--accent)"
    assert _chart_color(89.9) == "var(--err)"
    assert _chart_color(12.0) == "var(--err)"


def test_short_window_is_not_two_bars_in_an_empty_field():
    """
    Шаг столбика подбирается под окно.

    Часовой отчёт с часовым шагом рисовал два столбика на всё поле,
    и это выглядело поломкой, а не измерением.
    """
    from app import monitor

    assert monitor.bucket_step(1) == 300
    assert monitor.bucket_step(3) == 300
    assert monitor.bucket_step(24) == 3600
    assert monitor.bucket_step(48) == 3600
    assert monitor.bucket_step(168) == 86400
    assert monitor.bucket_step(720) == 86400


def test_hour_report_has_enough_bars(client, router):
    """За час столбиков должно быть больше двух: иначе это не график."""
    from app import monitor

    _add_device(client, router, "часовой-график")
    buckets = monitor.availability_buckets(1)
    assert len(buckets) >= 10, len(buckets)
    # Подписи выровнены по пятиминуткам, а не по случайным числам.
    # Кроме первой: она обрезана левым краем окна и честно показывает
    # его начало, а не круглое время, которого в окне не было
    assert all(b["label"].endswith(("0", "5")) for b in buckets[1:]), \
        [b["label"] for b in buckets[:5]]


def test_availability_counts_only_the_watched_time(client, router):
    """
    Точке не засчитывается время до её появления в панели.

    Нашлось глазами: точку завели вчера, а месячный отчёт показал по ней
    безупречные сто процентов. Падений за прошлый месяц у неё правда нет,
    но не потому, что их не было, а потому, что панель туда не смотрела.
    """
    from app import monitor

    device_id = _add_device(client, router, "вчерашняя", known_for_days=0)
    from app.database import execute
    execute("UPDATE devices SET created_at = datetime('now', '-1 day') WHERE id = ?",
            (device_id,))

    row = next(r for r in monitor.availability(720) if r["id"] == device_id)
    # Сутки из тридцати: около трёх процентов периода
    assert 2 <= row["covered"] <= 5, row["covered"]
    assert row["observed_seconds"] <= 25 * 3600

    # А у давно заведённой точки в том же отчёте оговорки нет
    old_id = _add_device(client, router, "давняя")
    old = next(r for r in monitor.availability(720) if r["id"] == old_id)
    assert old["covered"] == 100


def test_report_says_since_when_the_site_is_watched(client, router):
    """Отчёт по новой точке оговаривает, что период покрыт не весь."""
    from app.database import execute

    device_id = _add_device(client, router, "новая-в-отчёте", known_for_days=0)
    execute("UPDATE devices SET created_at = datetime('now', '-1 day') WHERE id = ?",
            (device_id,))

    text = client.get(f"/devices/{device_id}/report?hours=720").text
    assert "watched since" in text
    assert "of the watched time online" in text

    # У давно заведённой точки оговорки быть не должно: она только мешает
    old_id = _add_device(client, router, "давняя-в-отчёте")
    assert "watched since" not in client.get(
        f"/devices/{old_id}/report?hours=720").text


def test_report_for_a_period_before_the_site_existed_says_no_data(client, router):
    """
    За период до заведения точки отчёт не показывает процент вовсе.

    Ноль наблюдения это не сто процентов доступности, и большая зелёная
    цифра здесь была бы худшим из возможных ответов.
    """
    device_id = _add_device(client, router, "поздняя", known_for_days=0)

    text = client.get(
        f"/devices/{device_id}/report?since=2020-01-01&until=2020-01-05").text
    assert "no data" in text
    assert "after the end of the period" in text


def test_fleet_chart_leaves_out_days_with_nobody_to_watch(client, router):
    """
    Столбик рисуется только там, где было за чем наблюдать.

    Иначе точка, заведённая сегодня, задним числом рисует идеальный месяц:
    секунды в знаменателе она даёт, а падений за то время у неё быть не
    могло. Пустой день должен отсутствовать, а не выглядеть стопроцентным.
    """
    from app import monitor
    from app.database import execute

    device_id = _add_device(client, router, "график-новой", known_for_days=0)
    execute("UPDATE devices SET created_at = datetime('now', '-2 days') WHERE id = ?",
            (device_id,))

    # Только эта точка: в базе теста живут и другие, заведённые давно
    buckets = monitor.availability_buckets(720, (" AND d.id = ?", [device_id]))
    # Месяц по дням это около тридцати столбиков, а наблюдения всего три дня
    assert 1 <= len(buckets) <= 4, [b["label"] for b in buckets]


def test_screenshot_mode_hides_short_names(client, router):
    """
    Короткое имя тоже прячется: витрина пропускала «NSK» и «URS».

    Нашлось глазами на живом парке: точки с трёхбуквенными названиями
    и группа «УРС» ехали в снимок как есть, потому что подмена
    отбрасывала всё короче четырёх символов. Запрет был не про длину
    как таковую, а про строчную латиницу в разметке: `rx` подменился бы
    внутри `rx_bps`, и страница бы поехала.
    """
    from app import demo
    from app.database import execute, utcnow

    demo.forget()
    _add_device(client, router, "NSK")
    _add_device(client, router, "URS")
    execute("INSERT INTO groups (name, created_at) VALUES (?, ?)", ("УРС", utcnow()))
    _add_device(client, router, "rx")

    table = demo.build()
    assert "NSK" in table, "трёхбуквенное имя должно подменяться"
    assert "URS" in table
    assert "УРС" in table, "короткое имя группы тоже"
    assert "rx" not in table, "строчная латиница ломает разметку, её не трогаем"

    # И проверка на готовой строке: имя ушло, а поле в разметке цело
    assert "NSK" not in demo.mask("Точка NSK не отвечает")
    assert demo.mask('{"rx_bps": 1200}') == '{"rx_bps": 1200}'
    demo.forget()


def test_screenshot_mode_keeps_numbers_and_tech_words(client, router):
    """
    Номера и технические сокращения остаются как есть.

    Точка с именем «12» переписала бы все двенадцатки на странице,
    включая счётчики, а «DNS» встречается в списке сервисов роутера.
    """
    from app import demo

    demo.forget()
    _add_device(client, router, "12")
    _add_device(client, router, "DNS")

    table = demo.build()
    assert "12" not in table
    assert "DNS" not in table
    demo.forget()


def test_screenshot_mode_is_fast_enough_to_use(client, router):
    """
    Подмена не должна стоить секунду на страницу.

    Было именно так: шаблон собирался перечислением, каждый ключ со
    своими границами слова, и на парке в полсотни точек движок примерял
    двести с лишним веток на каждом символе. Список устройств в 240 КБ
    обрабатывался 1,3 секунды, и панель в режиме витрины заметно
    тормозила. Теперь границы вынесены наружу, а ключи сложены
    в префиксное дерево.

    Порог с большим запасом: тест меряет время, а машина под тестами
    бывает занята. Если он падает, значит сломали не скорость на
    проценты, а способ сборки шаблона.
    """
    import time

    from app import demo

    demo.forget()
    table = {}
    for i in range(200):
        demo._add(table, f"Магазин Огонёк {i:03d}", f"Site {i}")
    page = ("<tr><td>Магазин Огонёк 007</td><td>ничего интересного</td></tr>\n" * 3000)

    pattern = demo._pattern(table, "en")
    started = time.perf_counter()
    pattern.sub(lambda m: table.get(m.group(0), m.group(0)), page)
    spent = time.perf_counter() - started

    assert spent < 0.5, f"подмена заняла {spent:.2f} с на {len(page) // 1024} КБ"
    demo.forget()


def test_screenshot_mode_prefers_the_longer_name(client, router):
    """
    Длинное имя выигрывает у короткого, начинающегося так же.

    «Магазин» не должен подменяться внутри «Магазин Пекарня»: от
    длинного имени остался бы настоящий хвост. Раньше это держалось
    на сортировке ключей по длине, теперь на жадности дерева, и
    проверить это надо явно.
    """
    from app import demo

    demo.forget()
    table = {"Магазин Пекарня": "ДЛИННОЕ", "Магазин": "КОРОТКОЕ"}
    pattern = demo._pattern(table, "en")
    out = pattern.sub(lambda m: table.get(m.group(0), m.group(0)),
                      "тут Магазин Пекарня, а тут просто Магазин")
    assert out == "тут ДЛИННОЕ, а тут просто КОРОТКОЕ"
    demo.forget()


def test_untrusted_network_page_says_what_to_do():
    """
    Отказ по сетям объясняет себя.

    Прежний текст был «панель доступна только из доверенной сети» и всё.
    Человек, запустивший панель у себя с рабочим `.env`, получал его на
    своей же машине и искал поломку где угодно, кроме настройки, которую
    сам когда-то и задал. Теперь страница называет адрес гостя и саму
    настройку, но не перечисляет сети: её видит кто угодно.
    """
    from app.config import settings
    from app.netguard import parse_networks

    saved = settings.admin_networks
    settings.admin_networks = parse_networks("10.0.0.0/8")
    try:
        with _anon() as outside:
            r = outside.get("/login")
            assert r.status_code == 403
            assert "ADMIN_NETWORKS" in r.text
            assert "The panel is only accessible from a trusted network." in r.text
            assert "Your address: testclient" in r.text
            assert "Add your network to ADMIN_NETWORKS in .env" in r.text
            assert "10.0.0.0/8" not in r.text, "список сетей показывать нельзя"

            outside.cookies.set("tikpilot_lang", "it")
            italian = outside.get("/login")
            assert italian.status_code == 403
            assert "Il pannello è accessibile solo da una rete attendibile." in italian.text
            assert "Il tuo indirizzo: testclient" in italian.text
            assert "Aggiungi la tua rete a ADMIN_NETWORKS in .env" in italian.text
    finally:
        settings.admin_networks = saved


def test_icons_carry_their_own_drawing_rules(client):
    """
    Каждый значок в наборе умеет рисоваться сам.

    Стиль к содержимому <use> применяется от места вставки, а не от
    набора. Пока признаки рисования жили только в правиле для бокового
    меню, нижние вкладки телефона остались без них: «Логи» и «Ещё»,
    нарисованные одними линиями, стали невидимыми, а «Устройства»
    из прямоугольников превратились в чёрный брусок.
    """
    import re

    page = client.get("/devices").text
    icons = re.findall(r'<g id="(i-[a-z]+)"([^>]*)>', page)
    assert icons, "набор значков не найден на странице"

    naked = [name for name, attrs in icons if 'stroke="currentColor"' not in attrs
             or 'fill="none"' not in attrs]
    assert not naked, f"значки без признаков рисования: {naked}"

    # Каждая ссылка ведёт на существующий значок: опечатка в имени
    # это пустое место в меню, которое легко не заметить
    known = {name for name, _ in icons}
    used = set(re.findall(r'<use href="#(i-[a-z]+)"', page))
    assert used <= known, f"ссылки на несуществующие значки: {sorted(used - known)}"


def test_every_way_to_install_raises_the_file_limit():
    """
    Все три способа установки поднимают предел на открытые файлы.

    Панель держит полсотни постоянных сессий к роутерам, приём журнала,
    бэкапы и веб, и на каждый поток ещё соединение с базой, а в режиме WAL
    это три дескриптора. Юнит systemd это учитывал с самого начала, а plist
    для launchd писался руками, и строку туда не перенесли: launchd даёт
    демону 256 файлов, они кончались на проходе монитора, и SQLite отвечал
    «unable to open database file». Панель при этом жива и слушает порт,
    поэтому на дескрипторы не думаешь и ищешь двое суток.

    Тест сторожит именно перенос: способов установки три, и предел легко
    поднять в одном, забыв про остальные.
    """
    import pathlib
    import plistlib

    root = pathlib.Path(__file__).resolve().parent.parent

    unit = (root / "install-ubuntu.sh").read_text(encoding="utf-8")
    assert "LimitNOFILE=8192" in unit, "в юните systemd нет предела на файлы"

    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    assert "nofile:" in compose, "в docker-compose нет предела на файлы"

    plist_path = root / "ru.tikpilot.panel.plist"
    assert plist_path.exists(), "нет шаблона plist для launchd"
    with open(plist_path, "rb") as fh:
        plist = plistlib.load(fh)
    limit = plist.get("SoftResourceLimits", {}).get("NumberOfFiles")
    assert limit and limit >= 4096, f"в plist предел на файлы {limit!r}"
