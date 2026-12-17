"""W3 self-service enrollment distribution (Round 16) — a single-use,
time-limited email link in front of the existing QR/install flow
(app/routes/web_certs.py). See deploy/W3-SELF-SERVICE-ENROLLMENT-DESIGN.md.

Public, unauthenticated by design — Cloudflare Access carve-out for
exactly this prefix (see the design doc's "Access carve-out" section).
The enrollment token IS the authorization boundary on this path.

IDENTITY ASSURANCE, stated not hidden: a clicked link here proves control
of the recipient's mailbox and NOTHING else. There is no MDM behind this
— a phished Topline mailbox can self-enroll a device on the corporate CA
the same as a legitimate employee would. This is a real, accepted limit
of this design, not an oversight.
"""

from __future__ import annotations

import base64

from fastapi import APIRouter, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from sqlalchemy import select

from app import auth, db, rate_limit
from app.routes import web_helpers as h


def get_router(deps) -> APIRouter:
    router = APIRouter(tags=["enroll"])

    @router.get("/enroll/{token}")
    def enroll(request: Request, token: str):
        ip = request.client.host if request.client else "unknown"
        if rate_limit.is_rate_limited(f"enroll:{ip}", max_requests=20, window_seconds=60):
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many attempts — wait a minute and try again.")

        session = deps.get_db_session()
        ua = request.headers.get("user-agent")

        row = db.find_enrollment_token(session, token)
        if row is None:
            db.record_enrollment_attempt(session, token, "not_found", ip, ua)
            raise HTTPException(status.HTTP_404_NOT_FOUND, "invalid link")

        now = db._now()
        if row.revoked_at is not None:
            db.record_enrollment_attempt(session, token, "revoked", ip, ua)
            raise HTTPException(status.HTTP_410_GONE, "this link has been revoked")
        if row.consumed_at is not None:
            db.record_enrollment_attempt(session, token, "consumed", ip, ua)
            raise HTTPException(status.HTTP_410_GONE, "this link has already been used")
        if db._aware(row.expires_at) <= now:
            db.record_enrollment_attempt(session, token, "expired", ip, ua)
            raise HTTPException(status.HTTP_410_GONE, "this link has expired")

        cert = session.scalar(select(db.Certificate).where(db.Certificate.serial == row.cert_serial))
        if cert is None or cert.status != db.CertStatus.active:
            db.record_enrollment_attempt(session, token, "cert_revoked", ip, ua)
            raise HTTPException(status.HTTP_410_GONE, "this certificate is no longer active")

        if not db.try_consume_enrollment_token(session, row.id):
            # Lost a race to a concurrent request for the same token.
            db.record_enrollment_attempt(session, token, "consumed", ip, ua)
            raise HTTPException(status.HTTP_410_GONE, "this link has already been used")

        db.mark_enrollment_token_opened(session, row.id)
        db.record_enrollment_attempt(session, token, "ok", ip, ua)

        qr_token = auth.make_bundle_qr_token(deps.secret_key, row.cert_serial)
        return RedirectResponse(f"/certs/{row.cert_serial}/install?token={qr_token}", status_code=303)

    @router.get("/.well-known/assetlinks.json")
    def assetlinks():
        """Android App Links verification (Round 19) -- unauthenticated,
        static, carries the Topline Connect release signing cert's
        SHA-256 fingerprint. Needs its own Cloudflare Access bypass
        (certmanager-assetlinks), same as /connect/* above: without it,
        this 302s to the Access login page instead of serving JSON, and
        the OS silently treats that as "not verified" -- no error, the
        link just opens a browser instead of the app."""
        return [
            {
                "relation": ["delegate_permission/common.handle_all_urls"],
                "target": {
                    "namespace": "android_app",
                    "package_name": "com.topline.connect",
                    "sha256_cert_fingerprints": [
                        "09:FD:91:40:29:1C:18:82:20:7A:DE:74:5C:ED:8B:2A:FD:D6:6D:92:1B:0C:39:6A:1E:A7:BC:37:B2:29:5D:64",
                    ],
                },
            }
        ]

    @router.get("/connect/{token}")
    def connect_app_link(token: str):
        """Topline Connect's own App Link path (Round 19). When the app is
        installed and its App Link is verified, Android intercepts this
        URL before it ever reaches a browser. This handler exists for
        everyone else: no app installed, verification not yet accepted,
        or a desktop browser. It just hands off to the normal browser
        enrollment flow at GET /enroll/{token} -- same token, no double
        validation here, nothing consumed by this redirect itself."""
        return RedirectResponse(f"/enroll/{token}", status_code=303)

    def _load_valid_token_row(session, token: str, ip: str, ua: str | None, outcome_prefix: str) -> db.EnrollmentToken:
        """Shared validation for the app's own path -- same checks as the
        browser flow above, but the caller decides whether to consume."""
        row = db.find_enrollment_token(session, token)
        if row is None:
            db.record_enrollment_attempt(session, token, f"{outcome_prefix}_not_found", ip, ua)
            raise HTTPException(status.HTTP_404_NOT_FOUND, "invalid link")
        now = db._now()
        if row.revoked_at is not None:
            db.record_enrollment_attempt(session, token, f"{outcome_prefix}_revoked", ip, ua)
            raise HTTPException(status.HTTP_410_GONE, "this link has been revoked")
        if row.consumed_at is not None:
            db.record_enrollment_attempt(session, token, f"{outcome_prefix}_consumed", ip, ua)
            raise HTTPException(status.HTTP_410_GONE, "this link has already been used")
        if db._aware(row.expires_at) <= now:
            db.record_enrollment_attempt(session, token, f"{outcome_prefix}_expired", ip, ua)
            raise HTTPException(status.HTTP_410_GONE, "this link has expired")
        return row

    @router.get("/enroll/app/{token}")
    def enroll_app_peek(request: Request, token: str):
        """Topline Connect's own path (Round 19) -- deliberately separate
        from GET /enroll/{token} above so installing the app never
        hijacks the normal browser enrollment flow (not registered as an
        App Link target; reached only from the guided Android page's
        fallback block).

        Unlike the browser flow, this does NOT consume the enrollment
        token: the app still has to parse the bundle, build the Wi-Fi
        config, and get the user through the system "Add network?" sheet
        after this call returns. Burning the token here would mean a
        cancelled sheet or a parse failure costs the employee their only
        link, for no reason. POST .../confirm below is what actually
        consumes it, once the network is confirmed added."""
        ip = request.client.host if request.client else "unknown"
        if rate_limit.is_rate_limited(f"enroll-app:{ip}", max_requests=20, window_seconds=60):
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many attempts — wait a minute and try again.")

        session = deps.get_db_session()
        ua = request.headers.get("user-agent")
        row = _load_valid_token_row(session, token, ip, ua, "app_peek")

        cert = session.scalar(select(db.Certificate).where(db.Certificate.serial == row.cert_serial))
        if cert is None or cert.status != db.CertStatus.active:
            db.record_enrollment_attempt(session, token, "app_peek_cert_revoked", ip, ua)
            raise HTTPException(status.HTTP_410_GONE, "this certificate is no longer active")

        bundle = deps.take_android_p12(row.cert_serial)
        if bundle is None:
            db.record_enrollment_attempt(session, token, "app_peek_bundle_gone", ip, ua)
            raise HTTPException(status.HTTP_410_GONE, "bundle already consumed or not found")

        db.mark_enrollment_token_opened(session, row.id)
        db.record_enrollment_attempt(session, token, "app_peek_ok", ip, ua)

        # Always the AES/modern variant, explicitly -- the app parses this
        # itself, it is not a browser, so there is no User-Agent to sniff.
        return {
            "p12_base64": base64.b64encode(bundle.data).decode("ascii"),
            "password": bundle.password,
            "ssids": h.ssids_for_cert(deps, session, cert),
            "domain_suffix": deps.settings.server_name_suffix,
            "identity": cert.cn,
        }

    @router.post("/enroll/app/{token}/confirm")
    def enroll_app_confirm(request: Request, token: str):
        """Called by the app only after ACTION_WIFI_ADD_NETWORKS returns
        RESULT_OK -- this is the single point that actually consumes the
        token. A cancelled sheet never reaches here, so the link stays
        usable for a retry."""
        ip = request.client.host if request.client else "unknown"
        if rate_limit.is_rate_limited(f"enroll-app-confirm:{ip}", max_requests=20, window_seconds=60):
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many attempts — wait a minute and try again.")

        session = deps.get_db_session()
        ua = request.headers.get("user-agent")
        row = _load_valid_token_row(session, token, ip, ua, "app_confirm")

        if not db.try_consume_enrollment_token(session, row.id):
            # Lost a race to a concurrent confirm for the same token.
            db.record_enrollment_attempt(session, token, "app_confirm_consumed", ip, ua)
            raise HTTPException(status.HTTP_410_GONE, "this link has already been used")

        db.record_enrollment_attempt(session, token, "app_confirm_ok", ip, ua)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    return router
