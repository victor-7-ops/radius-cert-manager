"""FastAPI app: router mounting, exception handlers, startup reconciliation.

Handoff §5.6: a catch-all exception handler returns a generic error plus
a correlation ID. Raw tracebacks must never reach a client.
"""

from __future__ import annotations

import contextvars
import hashlib
import json
import logging
import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from urllib.parse import urlparse

from fastapi import FastAPI, Request, Response, status
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session, scoped_session

import datetime
import urllib.request

from app import auth, cert_service, crl_health, crl_push, db, expiry_alerts, fleet_health, fleet_watch, health_findings, pki, reconcile, root_key_check, site_auth, site_service
from app import timer_audit
from app.config import Settings, load_settings
from app.db import backfill_stale_crl_validity_days, init_db, make_engine, make_session_factory, run_once
from app.routes.certs import get_router as get_certs_router
from app.routes.health import get_router as get_health_router
from app.routes.web import get_router as get_web_router
from app.routes.web_account import get_router as get_web_account_router
from app.routes.web_admins import get_router as get_web_admins_router
from app.routes.web_certs import get_router as get_web_certs_router
from app.routes.web_auth import get_router as get_web_auth_router
from app.routes.bulk import get_router as get_bulk_router
from app.routes.bulk_network import get_router as get_bulk_network_router
from app.routes.site import get_router as get_site_router
from app.routes.sites_admin import get_router as get_sites_admin_router
from app.routes.web_sites import get_router as get_web_sites_router
from app.routes.web_subsidiaries import get_router as get_web_subsidiaries_router
from app.routes.web_employees import get_router as get_web_employees_router
from app.routes.web_renewals import get_router as get_web_renewals_router
from app.routes.liveness import get_router as get_liveness_router
from app.routes.slack import get_router as get_slack_router
from app.routes.metrics import get_router as get_metrics_router
from app.routes.network_policy import get_router as get_network_policy_router
from app.routes.employees import get_router as get_employees_router
from app.routes.enroll import get_router as get_enroll_router
from app.routes.web_enroll import get_router as get_web_enroll_router

BASE_DIR = Path(__file__).resolve().parent

logger = logging.getLogger("certmanager")

# Never log key material, .p12 bytes, or export passwords (§5.6) — this
# logger must only ever receive the fields explicitly passed below.


def _avatar_hue(name: str) -> int:
    """Deterministic 0-359 hue from a name, for a per-user avatar color
    that's stable across sessions without needing to store one."""
    return sum(ord(c) for c in (name or "?")) * 37 % 360


def _load_root_cert(pki_path):
    """root.crt is the real self-signed Root CA. ca-chain.pem was kept as a
    fallback for older layouts, but on the live hub it was found to
    actually hold the intermediate cert under a misleading name (root.crt
    existed alongside it) -- load_cert_pem only reads the first cert in
    a file, so a wrongly-named/ordered ca-chain.pem silently produces
    the intermediate's own thumbprint instead of the root's wherever
    root_cert is used (TrustedRootCA pinning, .mobileconfig anchors,
    app/root_key_check.py's absence check), defeating the whole point of
    having it. Prefer root.crt explicitly. Single source of truth so the
    startup check and the periodic check_health_findings job can't
    independently disagree on which file to read (confirmed live, 18 Dec
    2026: a duplicated, ca-chain.pem-only copy of this logic produced a
    false "root key found" alert matching intermediate.key against the
    intermediate cert it had loaded by mistake)."""
    root_crt_path = pki_path / "root.crt"
    ca_chain_path = pki_path / "ca-chain.pem"
    if root_crt_path.exists():
        return pki.load_cert_pem(root_crt_path)
    elif ca_chain_path.exists():
        return pki.load_cert_pem(ca_chain_path)
    return None


@dataclass
class RouteDeps:
    require_admin: callable
    require_super_admin: callable
    require_write: callable
    require_site: callable
    get_db_session: callable
    pki_path: Path
    db_path: Path
    radius_adapter_path: Path
    inter_cert: object
    inter_key: object
    client_cert_days: int
    server_cert_days: int
    site_renewal_stagger_window_days: int
    liveness_token: str | None
    store_pending_bundle: callable
    take_pending_bundle: callable
    peek_pending_bundle: callable
    take_android_p12: callable
    store_pending_password: callable
    peek_pending_password: callable
    regenerate_and_push_crl: callable
    check_expiry_alerts: callable
    expiry_alert_days: int
    alert_webhook_url: str | None
    secret_key: str
    root_cert: object | None
    store_pending_preview: callable
    take_pending_preview: callable
    peek_pending_preview: callable
    store_pending_batch: callable
    take_pending_batch: callable
    peek_pending_batch: callable
    settings: Settings
    git_sha: str
    agent_source_dir: Path
    root_key_check_result: object | None
    slack_signing_secret: str | None


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()

    from app.logging_conf import setup_logging
    setup_logging(log_format=getattr(settings, "log_format", "text"))

    # P2 built version telemetry for the site agents only -- the hub itself
    # had none, and it's the component that has gone stale the most (Q4,
    # 26 Nov 2026: a rebuild was skipped and 124 employees got NULL
    # legal_entity before anyone noticed). GIT_SHA is baked into the image
    # at build time (Dockerfile ARG); "unknown" means a build that forgot
    # --build-arg GIT_SHA, which is exactly the failure this exists to catch.
    git_sha = os.environ.get("GIT_SHA", "unknown")
    if git_sha == "unknown":
        logger.warning("GIT_SHA is unknown -- this image was built without --build-arg GIT_SHA=<sha>")
    else:
        logger.info("starting certmanager, GIT_SHA=%s", git_sha)

    # U1, 27 Nov 2026: same reasoning as GIT_SHA above -- a fact that's
    # easy to mean to fix and then just never see again. Every cert issued
    # under a test root has to be re-issued at rotation, so the cost of
    # missing this grows every day it's not front-of-mind.
    if settings.root_ca_is_test:
        logger.warning(
            "root_ca_is_test is True -- the current root CA has no offline "
            "ceremony behind it (deploy/ROOT-CA-ROTATION-PLAN.md). Every "
            "cert issued now must be re-issued at rotation."
        )

    engine = make_engine(str(settings.db_path))
    session_factory = make_session_factory(engine)
    init_db(engine)
    run_once(
        engine,
        "crl_validity_days_stale_default_backfill",
        lambda: backfill_stale_crl_validity_days(engine, settings.crl_validity_days),
    )

    # Every route just called session_factory() straight, once per
    # deps.get_db_session() call, and nothing ever closed the result —
    # each request quietly leaked a connection back to nothing but GC
    # timing, and under any real concurrency (or a slow synchronous
    # regenerate_and_push_crl() holding one open through a CRL-push
    # retry/backoff) the pool exhausts. scoped_session ties one session
    # per request: the registry key is a ContextVar set once by the
    # middleware below, before FastAPI forks dependency/handler
    # resolution into separate threadpool calls — those calls each get
    # their own COPY of the context, but a copy still reads the value
    # set before the copy, so every get_db_session() call within one
    # request resolves to the same session, and request_scoped_db.remove()
    # after the response closes it and evicts it from the registry.
    _request_db_key: contextvars.ContextVar[object | None] = contextvars.ContextVar(
        "_request_db_key", default=None
    )
    request_scoped_db = scoped_session(session_factory, scopefunc=_request_db_key.get)

    inter_cert = pki.load_cert_pem(settings.pki_path / "intermediate.crt")
    inter_key = pki.load_key_pem(settings.pki_path / "private" / "intermediate.key")
    root_cert = _load_root_cert(settings.pki_path)

    # A (Round 13): the root CA key must never be on the same host as the
    # issuing key it signed -- see app/root_key_check.py. Never refuses to
    # start; an operator mid-migration must not be locked out.
    if root_cert is not None:
        root_key_check_result = root_key_check.check_root_key_absence(settings.pki_path, root_cert)
        root_key_check.log_startup_result(root_key_check_result)
    else:
        root_key_check_result = None

    # X3 (Round 10): the delta must be computed and reported BEFORE
    # import, not after -- import creates a DB row for every orphaned
    # file it finds, so a post-import scan always finds zero orphans by
    # construction, no matter how much real drift exists. The 26->30
    # cert-count drift found 2026-12-08 was absorbed silently by import
    # instead of being flagged, which is exactly this bug.
    bootstrap_session = session_factory()
    issued_dir = settings.pki_path / "issued"
    issued_dir.mkdir(parents=True, exist_ok=True)
    reconciliation_drift = reconcile.reconcile_issued_dir(bootstrap_session, issued_dir)
    if reconciliation_drift:
        logger.warning(
            "startup reconciliation: %d cert file(s) in issued/ have no matching "
            "DB row: %s", len(reconciliation_drift), reconciliation_drift,
        )

    # X2 (Round 10): import is for genuine first-run bootstrap only, now
    # gated via run_once so a file appearing in issued/ on a LATER boot
    # (DB restore from an older backup, a cert placed on disk by hand)
    # shows up as reconciliation_drift above instead of being silently
    # absorbed as a fresh active row forever. When it does import, cross
    # -checks the current CRL so a revoked cert's file surviving a hard
    # delete comes back revoked, not active (the 2026-12-08 incident);
    # if the CRL isn't readable yet at this point in startup, imports as
    # suspended (certificateHold -- blocks auth once the CRL is pushed)
    # rather than guessing active.
    run_once(
        engine,
        "first_run_cert_import",
        lambda: reconcile.import_existing_certs(
            bootstrap_session, issued_dir, crl_path=settings.pki_path / "crl.pem"
        ),
    )

    # Seed one site row from the existing RADIUS_HOST env value so the
    # working push-based test rig keeps functioning while pull is proven
    # (HANDOFF-FLEET.md §4.1) — do not break the existing push path here.
    from sqlalchemy import select as _select

    if bootstrap_session.scalar(_select(db.Site)) is None:
        site_service.create_site(
            bootstrap_session,
            name=settings.radius_host,
            radius_cn=settings.radius_host,
            actor="system",
            crl_validity_days=settings.crl_validity_days,
            crl_push_host=settings.radius_host,
        )
    bootstrap_session.close()

    require_admin, require_super_admin, require_write = auth.get_current_admin_factory(
        get_db_session=request_scoped_db,
        get_secret_key=lambda: settings.secret_key,
    )
    require_site = site_auth.get_current_site_factory(get_db_session=request_scoped_db)

    # These four stores hold secret material (private keys, p12 export
    # passwords) purely in RAM, consumed-once by design — but "consumed
    # once" only fires if the admin actually completes the flow. An
    # abandoned delivery page or bulk-preview leaves its entry sitting in
    # memory indefinitely: unbounded growth, and a private key or
    # password outliving the request that should have been its only
    # consumer. Each store is opportunistically swept for stale entries
    # (by insertion time, not last access) on every write, bounding both
    # how long secrets linger and how large these dicts can grow.
    # Round 13 E2: was 15 min, shorter than ANDROID_PAGE_TOKEN_MAX_AGE_SECONDS
    # (30 min, app/auth.py) -- a slow Android employee could reach a
    # live-looking page whose p12 had already evaporated. Raised to match.
    # Safe for every other flow too: a longer TTL only means an abandoned
    # secret lingers a bit longer before the sweep, still bounded by the
    # same mechanism -- not worth a second constant for one platform.
    _PENDING_TTL_SECONDS = 30 * 60

    def _sweep_stale(store: dict[str, tuple[float, object]], now: float, ttl: float) -> None:
        for stale_key in [k for k, (ts, _) in store.items() if now - ts > ttl]:
            del store[stale_key]

    # One-time bundle store: serial -> Pkcs12Bundle, consumed on first read
    # (handoff §6.4 — a second request for the same bundle returns 410).
    pending_bundles: dict[str, tuple[float, object]] = {}

    def store_pending_bundle(serial: str, bundle) -> None:
        now = time.monotonic()
        _sweep_stale(pending_bundles, now, _PENDING_TTL_SECONDS)
        if bundle is not None:
            pending_bundles[serial] = (now, bundle)

    def peek_pending_bundle(serial: str) -> bool:
        return serial in pending_bundles

    def take_pending_bundle(serial: str):
        entry = pending_bundles.pop(serial, None)
        # The password is only ever truly "delivered" once the bundle
        # itself is downloaded -- drop it in lockstep so a page view
        # (which may happen more than once: the admin reloading, a
        # since-expired QR link, a retry) never burns the one real
        # delivery on its own.
        pending_passwords.pop(serial, None)
        return entry[1] if entry is not None else None

    # Round 13 E3: a fumbled download on a phone (browser killed mid-
    # transfer, "Install a certificate" dismissed, switched apps) is
    # normal and must not immediately 410 the employee out. Allow a few
    # reads of the SAME bundle before it's actually consumed -- counted
    # per serial, swept on the same schedule as the bundle itself so an
    # abandoned attempt count doesn't outlive the bundle it was counting.
    ANDROID_P12_MAX_ATTEMPTS = 3
    _android_p12_attempts: dict[str, tuple[float, int]] = {}

    def take_android_p12(serial: str):
        now = time.monotonic()
        _sweep_stale(_android_p12_attempts, now, _PENDING_TTL_SECONDS)
        _, used = _android_p12_attempts.get(serial, (now, 0))
        used += 1
        if used >= ANDROID_P12_MAX_ATTEMPTS:
            _android_p12_attempts.pop(serial, None)
            return take_pending_bundle(serial)
        _android_p12_attempts[serial] = (now, used)
        entry = pending_bundles.get(serial)
        return entry[1] if entry is not None else None

    # Export password shown on the delivery screen (handoff §6.4) —
    # never persisted, never logged. Survives repeat page views (see
    # take_pending_bundle above); only actually consumed alongside the
    # bundle once a credential download happens.
    pending_passwords: dict[str, tuple[float, str]] = {}

    def store_pending_password(serial: str, password: str) -> None:
        now = time.monotonic()
        _sweep_stale(pending_passwords, now, _PENDING_TTL_SECONDS)
        pending_passwords[serial] = (now, password)

    def peek_pending_password(serial: str):
        entry = pending_passwords.get(serial)
        return entry[1] if entry is not None else None

    # Bulk issue (handoff §6.5): a preview token maps to the classified
    # valid-identifier list, consumed on confirm so a resubmitted preview
    # can't reissue the same batch twice. A batch entry (result + zip)
    # is kept until its ZIP is downloaded once (410 after).
    pending_previews: dict[str, tuple[float, list[str]]] = {}
    pending_batches: dict[str, tuple[float, tuple[object, bytes]]] = {}

    def store_pending_preview(token: str, identifiers: list[str]) -> None:
        now = time.monotonic()
        _sweep_stale(pending_previews, now, _PENDING_TTL_SECONDS)
        pending_previews[token] = (now, identifiers)

    def take_pending_preview(token: str):
        entry = pending_previews.pop(token, None)
        return entry[1] if entry is not None else None

    def peek_pending_preview(token: str):
        # Non-consuming — the "fix a malformed row" flow mutates the
        # list in place (same object, no re-store needed) while the
        # batch is still under review; only /confirm consumes it.
        entry = pending_previews.get(token)
        return entry[1] if entry is not None else None

    def store_pending_batch(batch_id: str, result, zip_bytes: bytes) -> None:
        now = time.monotonic()
        _sweep_stale(pending_batches, now, _PENDING_TTL_SECONDS)
        pending_batches[batch_id] = (now, (result, zip_bytes))

    def peek_pending_batch(batch_id: str):
        entry = pending_batches.get(batch_id)
        return entry[1] if entry is not None else None

    def take_pending_batch(batch_id: str):
        entry = pending_batches.pop(batch_id, None)
        return entry[1] if entry is not None else None

    def _alert(message: str, level: int = logging.ERROR) -> None:
        logger.log(level, "ALERT: %s", message)
        if not settings.alert_webhook_url:
            return
        try:
            # Slack incoming webhooks require a JSON body shaped
            # {"text": ...} — a plain-text POST is silently accepted
            # (200) but never posts anything, so this would have looked
            # "on standby and working" right up until someone actually
            # pointed it at Slack and nothing showed up.
            req = urllib.request.Request(
                settings.alert_webhook_url,
                data=json.dumps({"text": message}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=10)
        except Exception:
            logger.exception("failed to deliver alert webhook")

    def check_expiry_alerts() -> list:
        session = request_scoped_db()
        return expiry_alerts.check_and_alert(session, _alert, warning_days=settings.expiry_alert_days)

    def run_fleet_watch() -> list:
        session = request_scoped_db()
        return fleet_watch.check_and_alert(session, _alert)

    def check_health_findings() -> list:
        # Mirrors exactly what app/routes/web.py's /health page computes
        # (root key presence, timer install audit) so this can never
        # disagree with what a human reading the page sees -- recomputed
        # fresh here (not read from the startup-time root_key_check_result)
        # since this runs as its own periodic check, not per-request.
        #
        session = request_scoped_db()
        root_cert = _load_root_cert(settings.pki_path)
        rk_check = root_key_check.check_root_key_absence(settings.pki_path, root_cert) if root_cert else None
        t_status = timer_audit.read_timer_audit(settings.pki_path.parent)
        return health_findings.check_and_alert(session, rk_check, t_status, _alert)

    def send_daily_digest() -> None:
        # Deliberately NOT edge-triggered (handoff task O2's "also worth
        # adding" list) -- fleet_watch only alerts on a status
        # transition, which is correct for noise but means a site broken
        # Monday goes silent by Tuesday. One summary a day closes that
        # gap without reintroducing per-run spam: it always fires,
        # regardless of whether anything changed.
        session = request_scoped_db()
        results = fleet_health.evaluate_fleet(session)
        not_ok = [h for h in results if h.status != fleet_health.SiteStatus.ok]
        sha_note = " [hub build unknown]" if git_sha == "unknown" else ""
        root_note = " [TEST ROOT CA -- rotation required before production]" if settings.root_ca_is_test else ""
        lines = [f"Daily fleet digest: {len(results)} site(s), {len(not_ok)} not OK.{sha_note}{root_note}"]
        for h in not_ok:
            suffix = f" [agent {h.agent_version} behind]" if h.agent_behind else ""
            lines.append(f"  {h.name} ({h.radius_cn}): {h.status.value}{suffix}")
        # Unlike fleet_watch/expiry_alerts, this always fires by design
        # (handoff O2 above) -- an all-OK day isn't an error, so don't log
        # it as one. Still sent to Slack either way; only the log level
        # changes.
        digest_level = logging.ERROR if not_ok else logging.INFO
        _alert("\n".join(lines), level=digest_level)

    def send_heartbeat() -> None:
        # Deliberately independent of _alert's webhook (handoff §8.2): if
        # the hub itself is down, it can't tell you over its own path —
        # this is meant to feed an external dead-man's-switch instead.
        if not settings.heartbeat_url:
            return
        try:
            req = urllib.request.Request(settings.heartbeat_url, method="GET")
            urllib.request.urlopen(req, timeout=10)
        except Exception:
            logger.exception("failed to send heartbeat")

    def regenerate_and_push_crl(background: bool = True) -> None:
        session = request_scoped_db()
        pem = cert_service.regenerate_crl(
            session, settings.pki_path, inter_cert, inter_key, settings.crl_validity_days
        )
        next_update = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(
            days=settings.crl_validity_days
        )
        crl_health.record_generation(session, next_update, sha256=hashlib.sha256(pem).hexdigest())

        def _do_push():
            with session_factory() as push_session:
                targets = {settings.radius_host}
                for site in push_session.scalars(
                    _select(db.Site).where(db.Site.is_active.is_(True))
                ):
                    if site.crl_push_host:
                        targets.add(site.crl_push_host)

                # H1: push sequentially, one host at a time, with a health
                # gate between them. The push restarts FreeRADIUS (reload
                # doesn't rebuild the X509/CRL store, 19 Nov), and pushing
                # to every host back-to-back took both the primary and
                # secondary down within seconds of each other. If a host
                # doesn't come back healthy, abort rather than continuing
                # to the next one: a half-pushed CRL across the failover
                # pair is worse than a stale one on both.
                for host in sorted(targets):
                    def _push(host=host):
                        return crl_push.push_crl(
                            settings.pki_path / "crl.pem",
                            host,
                            settings.radius_ssh_user,
                            settings.radius_ssh_key,
                        )

                    result = crl_health.push_with_retry(
                        push_session, _push, alert_fn=_alert, host=host
                    )
                    if not result.ok:
                        # push_with_retry already audited and alerted.
                        break

                    health = crl_push.check_host_health(
                        host, settings.radius_ssh_user, settings.radius_ssh_key
                    )
                    if not health.ok:
                        db.audit(
                            push_session,
                            actor="system",
                            action="crl_push_health_gate_failed",
                            target=host,
                            detail=health.detail,
                        )
                        push_session.commit()
                        _alert(
                            f"CRL push: {host} did not come back healthy after restart "
                            f"({health.detail}) — aborting push to remaining hosts"
                        )
                        break

        if background:
            import threading
            t = threading.Thread(target=_do_push, daemon=True, name="crl-push-bg")
            t.start()
        else:
            _do_push()

    deps = RouteDeps(
        require_admin=require_admin,
        require_super_admin=require_super_admin,
        require_write=require_write,
        require_site=require_site,
        get_db_session=request_scoped_db,
        pki_path=settings.pki_path,
        db_path=settings.db_path,
        radius_adapter_path=BASE_DIR.parent / "deploy" / "radius" / "authorize_policy.py",
        inter_cert=inter_cert,
        inter_key=inter_key,
        client_cert_days=settings.client_cert_days,
        server_cert_days=settings.server_cert_days,
        site_renewal_stagger_window_days=settings.site_renewal_stagger_window_days,
        liveness_token=settings.liveness_token,
        store_pending_bundle=store_pending_bundle,
        take_pending_bundle=take_pending_bundle,
        take_android_p12=take_android_p12,
        peek_pending_bundle=peek_pending_bundle,
        store_pending_password=store_pending_password,
        peek_pending_password=peek_pending_password,
        regenerate_and_push_crl=regenerate_and_push_crl,
        check_expiry_alerts=check_expiry_alerts,
        expiry_alert_days=settings.expiry_alert_days,
        alert_webhook_url=settings.alert_webhook_url,
        secret_key=settings.secret_key,
        root_cert=root_cert,
        store_pending_preview=store_pending_preview,
        take_pending_preview=take_pending_preview,
        peek_pending_preview=peek_pending_preview,
        store_pending_batch=store_pending_batch,
        take_pending_batch=take_pending_batch,
        peek_pending_batch=peek_pending_batch,
        settings=settings,
        git_sha=git_sha,
        agent_source_dir=BASE_DIR.parent,
        root_key_check_result=root_key_check_result,
        slack_signing_secret=settings.slack_signing_secret,
    )

    templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
    templates.env.filters["avatar_hue"] = _avatar_hue
    templates.env.filters["subsidiary_color"] = db.subsidiary_color

    app = FastAPI(title="RADIUS Certificate Manager")

    @app.middleware("http")
    async def _scope_db_session_to_request(request: Request, call_next):
        token = _request_db_key.set(id(request))
        try:
            return await call_next(request)
        finally:
            request_scoped_db.remove()
            _request_db_key.reset(token)

    _CSRF_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

    @app.middleware("http")
    async def _check_csrf_origin(request: Request, call_next):
        # Cross-site request forgery defense-in-depth for the admin UI.
        # The session cookie is already SameSite=Strict (app/auth.py),
        # which blocks the vast majority of CSRF vectors on its own — this
        # is a second, independent check in case that ever regresses (a
        # future samesite=lax change, a browser quirk, a subdomain
        # sharing the cookie). It only ever looks at requests carrying the
        # admin session cookie; require_site's Authorization-header auth
        # (app/site_auth.py) and the unauthenticated /auth/login route are
        # untouched.
        #
        # Checked only when Origin/Referer is present: every mainstream
        # browser attaches Origin to same-origin and cross-origin
        # state-changing requests alike, so a genuine forged
        # cross-origin POST always carries a (mismatching) Origin header.
        # Absence just means a non-browser client or a test client with
        # no session cookie in play, which this check doesn't apply to.
        if (
            request.method not in _CSRF_SAFE_METHODS
            and auth.SESSION_COOKIE in request.cookies
        ):
            origin = request.headers.get("origin") or request.headers.get("referer")
            if origin is not None:
                origin_host = urlparse(origin).netloc
                if origin_host and origin_host != request.headers.get("host", ""):
                    return JSONResponse(
                        {"detail": "Cross-origin request rejected"}, status_code=status.HTTP_403_FORBIDDEN
                    )
        return await call_next(request)

    @app.middleware("http")
    async def _htmx_redirect(request: Request, call_next):
        # Every write route (suspend/unsuspend/revoke/reissue, same
        # pattern under Employees/Devices) returns a plain 303
        # RedirectResponse with flash-message query params. htmx's own
        # fetch follows that redirect itself and swaps the *resulting
        # page's* HTML into whatever element triggered the request —
        # with no hx-target set, that's the button, so the entire next
        # page (header, sidebar, everything) gets nested inside it
        # instead of the browser navigating there. htmx's documented
        # fix is an HX-Redirect response header instead of a body
        # redirect, which it treats as "do a real navigation" rather
        # than "swap this content in" — translate server-side so no
        # individual route has to special-case HX-Request.
        response = await call_next(request)
        if (
            request.headers.get("HX-Request") == "true"
            and response.status_code in (301, 302, 303, 307, 308)
            and "location" in response.headers
        ):
            return Response(status_code=200, headers={"HX-Redirect": response.headers["location"]})
        return response

    app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
    app.include_router(get_certs_router(deps))
    app.include_router(get_health_router(deps))
    app.include_router(get_web_auth_router(deps, templates))
    app.include_router(get_bulk_router(deps, templates))
    app.include_router(get_bulk_network_router(deps, templates))
    app.include_router(get_site_router(deps))
    app.include_router(get_sites_admin_router(deps))
    app.include_router(get_web_sites_router(deps, templates))
    app.include_router(get_web_subsidiaries_router(deps, templates))
    # Registered before get_web_employees_router: that router has
    # GET /employees/{employee_key}, which would otherwise shadow
    # /employees/enroll-batch (FastAPI matches in registration order).
    app.include_router(get_web_enroll_router(deps, templates))
    app.include_router(get_web_employees_router(deps, templates))
    app.include_router(get_web_renewals_router(deps, templates))
    app.include_router(get_liveness_router(deps))
    app.include_router(get_slack_router(deps))
    app.include_router(get_metrics_router(deps))
    app.include_router(get_network_policy_router(deps))
    app.include_router(get_employees_router(deps))
    app.include_router(get_enroll_router(deps))
    app.include_router(get_web_certs_router(deps, templates))
    app.include_router(get_web_account_router(deps, templates))
    app.include_router(get_web_admins_router(deps, templates))
    app.include_router(get_web_router(deps, templates))
    app.state.reconciliation_drift = reconciliation_drift
    app.state.regenerate_and_push_crl = regenerate_and_push_crl
    app.state.run_fleet_watch = run_fleet_watch
    app.state.check_expiry_alerts = check_expiry_alerts
    app.state.check_health_findings = check_health_findings
    app.state.send_daily_digest = send_daily_digest
    app.state.send_heartbeat = send_heartbeat
    app.state.alert = _alert
    app.state.settings = settings
    app.state.get_db_session = request_scoped_db
    app.state.git_sha = git_sha

    from fastapi import HTTPException
    from fastapi.responses import RedirectResponse

    ERROR_TITLES = {
        403: "You don't have access to this",
        404: "Not found",
        409: "Conflict",
        410: "No longer available",
        429: "Slow down",
        500: "Something went wrong",
    }

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException):
        is_web_route = not request.url.path.startswith("/api")
        if exc.status_code == 401 and is_web_route:
            return RedirectResponse("/login", status_code=303)
        if exc.status_code == auth.PASSWORD_CHANGE_REQUIRED_STATUS and is_web_route:
            return RedirectResponse(auth.PASSWORD_CHANGE_PATH, status_code=303)
        if is_web_route and request.method == "GET":
            # A raw JSON error body is a "raw error text" failure mode for
            # a page a human is looking at (handoff §6.1) — render the
            # same designed error state instead.
            return templates.TemplateResponse(
                request,
                "error.html",
                {
                    "status_code": exc.status_code,
                    "title": ERROR_TITLES.get(exc.status_code, "Error"),
                    "message": str(exc.detail),
                },
                status_code=exc.status_code,
            )
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": {"code": "error", "message": str(exc.detail), "correlation_id": None}},
        )

    @app.exception_handler(Exception)
    async def catch_all(request: Request, exc: Exception):
        correlation_id = str(uuid.uuid4())
        logger.exception("unhandled error [correlation_id=%s]", correlation_id)
        if not request.url.path.startswith("/api") and request.method == "GET":
            return templates.TemplateResponse(
                request,
                "error.html",
                {
                    "status_code": 500,
                    "title": ERROR_TITLES[500],
                    "message": f"An unexpected error occurred. Reference: {correlation_id}",
                },
                status_code=500,
            )
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "internal_error",
                    "message": "An unexpected error occurred.",
                    "correlation_id": correlation_id,
                }
            },
        )

    return app
