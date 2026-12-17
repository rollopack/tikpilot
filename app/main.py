"""Tikpilot² application entry point.

Run with:
    uvicorn app.main:app --no-proxy-headers --host 0.0.0.0 --port 8080
or:
    python -m app.main
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles

from . import __version__, demo, i18n, monitor, operator, prefs, snippets, syslog, worker
from .auth import Forbidden, RedirectException, read_session, redirect_exception_handler
from .config import BASE_DIR, settings
from . import activity
from .database import init_db
from .wireguard_api_tokens import ensure_schema as ensure_wireguard_api_schema
from .netguard import TrustedProxyScheme
from .routes.deps import LANG_COOKIE, resolve_lang
from .routes import (
    alerts as alert_routes,
    auth_routes, backups, clients, devices, groups, jobs, pages, public,
    snippets as snippet_routes, syslog as syslog_routes,
    terminal as terminal_routes, visits, wireguard, wireguard_peers,
    wireguard_api,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-7s %(name)s: %(message)s",
)
log = logging.getLogger("tikpilot")


def _self_check() -> None:
    """
    Confirm that application modules are compatible with each other.

    If several project copies sit side by side and the server starts from an
    older one, some actions fail halfway through a bulk job with an unclear
    error. Report this clearly as soon as the application starts.
    """
    from .mikrotik import MikroTik

    required = ("update_info", "wait_until_back", "routerboard_info")
    missing = [name for name in required if not hasattr(MikroTik, name)]
    if missing:
        log.error("=" * 70)
        log.error("WARNING: stale code loaded (missing methods: %s)", ", ".join(missing))
        log.error("Application directory: %s", BASE_DIR)
        log.error("The server may be running from the wrong directory. "
                  "RouterOS upgrades will not work.")
        log.error("=" * 70)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize the database and background workers; stop them on shutdown."""
    init_db()
    ensure_wireguard_api_schema()
    _self_check()
    # Suggested log rules are installed disabled and only once: people decide
    # whether to hide log entries. Install them before the receiver starts so
    # the first incoming line is checked against the complete rule set.
    syslog.install_builtin_rules()
    # Backfill library entry markers: older entries use one name for both a
    # script and its schedule. This pass is effectively one-time and inexpensive.
    # Apply saved panel settings before starting the monitor; otherwise its first
    # cycle would use the intervals from .env.
    tuned = prefs.apply()
    if tuned:
        log.info("Applied panel settings: %s", tuned)

    filled = snippets.backfill_markers()
    if filled:
        log.info("Updated markers for library entries: %s", filled)
    # Operator mappings are updated more often than the fleet is polled, so
    # apply new mappings to everything already discovered.
    renamed = operator.rename_known()
    if renamed:
        log.info("Updated known operator names: %s", renamed)
    # Install the live console buffer before background threads start, so the
    # first lines, often the most useful when debugging startup, are retained.
    activity.install()
    worker.start()
    monitor.start()
    syslog.start()
    log.info("Tikpilot² %s ready: http://%s:%s", __version__, settings.host, settings.port)
    log.info("Application directory: %s | database: %s", BASE_DIR, settings.db_path)

    # Network restrictions can lock out someone who has just started the panel.
    # For example, a working .env may be copied to another machine, where the
    # panel then refuses access because it only trusts the old network. Warn at
    # startup, rather than making the operator search everywhere except for the
    # setting they configured earlier.
    if settings.admin_networks:
        from .netguard import allowed

        if not allowed("127.0.0.1", "", settings.admin_networks, ()):
            log.warning(
                "ADMIN_NETWORKS=%s: the panel will reject connections from this machine "
                "(127.0.0.1). Add 127.0.0.1 to the list or clear the setting in .env.",
                settings.admin_networks_raw,
            )
    yield
    syslog.stop()
    monitor.stop()
    worker.stop()


app = FastAPI(
    title="Tikpilot²",
    description="Web interface for managing a MikroTik fleet",
    version=__version__,
    lifespan=lifespan,
    docs_url=None,       # Built-in documentation is unnecessary and exposes the API.
    redoc_url=None,
    openapi_url=None,
)

app.add_middleware(TrustedProxyScheme)

app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")

@app.middleware("http")
async def restrict_to_admin_networks(request: Request, call_next):
    """
    Allow access to the panel only from trusted networks.

    The public status page and its stylesheet stay open: they are why the port
    may be exposed. Everything else, including the sign-in form, returns 403.

    The setting is empty by default, so upgrading does not revoke anyone's access.
    """
    from .netguard import allowed, is_public_path, real_client_ip

    if settings.admin_networks and not is_public_path(request.url.path):
        peer = request.client.host if request.client else ""
        forwarded = request.headers.getlist("x-forwarded-for")
        if not allowed(peer, forwarded, settings.admin_networks, settings.trusted_proxies):
            log.warning("Blocked panel access from an untrusted address: %s %s",
                        peer, request.url.path)
            # The visitor already knows their own address. Explain that the
            # restriction is a setting, not a fault, but do not reveal the
            # trusted network list to anyone, including the person being blocked.
            shown = real_client_ip(peer, forwarded, settings.trusted_proxies) or "unknown"
            lang = resolve_lang(request, read_session(request))
            return PlainTextResponse(
                "\n".join((
                    i18n.translate(
                        "The panel is only accessible from a trusted network.", lang),
                    i18n.translate("Your address: %(p0)s", lang, p0=shown),
                    i18n.translate(
                        "Add your network to ADMIN_NETWORKS in .env, or remove the restriction.",
                        lang,
                    ),
                )),
                status_code=403,
            )

    return await call_next(request)


@app.middleware("http")
async def screenshot_mode(request: Request, call_next):
    """
    Replace real data with fictional values when showcase mode is enabled.

    Mask the completed response on its way out. This cannot alter the database
    or miss a page, table fragment, or live-feed response: all pass through here.

    Only pages and JSON are masked. Downloads, backups, and images bypass this
    middleware because they are saved rather than displayed in the browser.
    """
    response = await call_next(request)
    if (not demo.enabled(request) or request.url.path.startswith("/static")
            or request.url.path == "/src/public-api.php"
            or (
                request.url.path == "/settings/wireguard-api-tokens"
                and request.method == "POST"
            )):
        return response

    kind = response.headers.get("content-type", "")
    if not kind.startswith(("text/html", "application/json", "text/plain")):
        return response

    body = b"".join([chunk async for chunk in response.body_iterator])
    try:
        # Keep sample data in the page's language; Russian text in an English
        # table would look like an accidental leak.
        lang = request.cookies.get(LANG_COOKIE, "") or "en"
        masked = demo.mask(body.decode("utf-8"), lang).encode("utf-8")
    except UnicodeDecodeError:
        masked = body

    headers = dict(response.headers)
    headers.pop("content-length", None)
    return Response(content=masked, status_code=response.status_code,
                    headers=headers, media_type=kind)


# Register the nested API-token settings page before the generic settings tab route.
app.include_router(wireguard_api.router)
app.include_router(auth_routes.router)
app.include_router(pages.router)
app.include_router(devices.router)
app.include_router(groups.router)
app.include_router(jobs.router)
app.include_router(backups.router)
app.include_router(wireguard.router)
app.include_router(wireguard_peers.router)
# Public status pages are the only routes that do not require authentication.
app.include_router(clients.router)
app.include_router(syslog_routes.router)
app.include_router(terminal_routes.router)
app.include_router(visits.router)
app.include_router(alert_routes.router)
app.include_router(snippet_routes.router)
app.include_router(public.router)

# Redirect unauthenticated users from regular pages to the sign-in form.
app.add_exception_handler(RedirectException, redirect_exception_handler)


@app.exception_handler(Forbidden)
async def forbidden(request: Request, exc: Forbidden):
    """
    Handle an authorization failure.

    Return 403 for API requests and show a clear explanation on pages, so the
    operator knows the issue is permissions rather than a broken application.
    """
    from .routes.deps import render

    if request.url.path.startswith("/api/"):
        return JSONResponse({"error": exc.detail}, status_code=403)

    user = read_session(request)
    if user is None:
        return RedirectResponse("/login", status_code=303)
    return render("forbidden.html", request, user, status_code=403)


@app.exception_handler(404)
async def not_found(request: Request, _exc):
    """Handle requests for unknown routes."""
    if request.url.path.startswith("/api/"):
        return JSONResponse(
            {"error": i18n.translate("Not found", resolve_lang(
                request, read_session(request)))},
            status_code=404,
        )
    return RedirectResponse("/", status_code=303)


def main() -> None:
    """Start the application with `python -m app.main`."""
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host=settings.host,
        port=settings.port,
        log_level="info",
        proxy_headers=False,
    )


if __name__ == "__main__":
    main()
