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

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy import select

from app import auth, db, rate_limit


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

    return router
