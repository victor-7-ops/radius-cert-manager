"""W3 self-service enrollment distribution — admin side (Round 16).

Batch send is preview-then-confirm, same shape as the existing bulk
import flows (app/routes/bulk_network.py). Per-employee resend/revoke
live on the person_detail page.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import bulk_network_service as bns
from app import db, mailer
from app.routes import web_helpers as h


def _eligible_employees(session: Session) -> list[tuple[db.Employee, db.Certificate]]:
    """An employee with an email on file and at least one active
    certificate -- the most recently issued one is what gets enrolled."""
    out = []
    employees = session.scalars(
        select(db.Employee).where(db.Employee.email.is_not(None), db.Employee.status == "active")
    ).all()
    for emp in employees:
        cert = session.scalar(
            select(db.Certificate)
            .where(db.Certificate.employee_id == emp.id, db.Certificate.status == db.CertStatus.active)
            .order_by(db.Certificate.issued_at.desc())
        )
        if cert is not None:
            out.append((emp, cert))
    return out


def get_router(deps, templates: Jinja2Templates) -> APIRouter:
    router = APIRouter(tags=["web-enroll"])

    @router.get("/employees/enroll-batch")
    def enroll_batch_preview(request: Request, admin: db.Admin = Depends(deps.require_write)):
        session = deps.get_db_session()
        pairs = _eligible_employees(session)
        batch_token = str(uuid.uuid4())
        deps.store_pending_preview(batch_token, [emp.id for emp, _cert in pairs])
        return templates.TemplateResponse(
            request,
            "enroll_batch_preview.html",
            {
                "admin": admin,
                "pairs": pairs,
                "batch_token": batch_token,
                "count": len(pairs),
            },
        )

    @router.post("/employees/enroll-batch")
    def enroll_batch_confirm(
        request: Request, batch_token: str = Form(...),
        admin: db.Admin = Depends(deps.require_write),
    ):
        employee_ids = deps.take_pending_preview(batch_token)
        if employee_ids is None:
            raise HTTPException(status.HTTP_410_GONE, "preview expired or already confirmed")

        session = deps.get_db_session()
        base = str(request.base_url).rstrip("/")
        sent, skipped = 0, 0
        for emp_id in employee_ids:
            emp = session.get(db.Employee, emp_id)
            cert = session.scalar(
                select(db.Certificate)
                .where(db.Certificate.employee_id == emp_id, db.Certificate.status == db.CertStatus.active)
                .order_by(db.Certificate.issued_at.desc())
            )
            if emp is None or not emp.email or cert is None:
                skipped += 1
                continue
            db.revoke_active_enrollment_tokens_for_employee(session, emp_id)
            token = db.create_enrollment_token(session, emp_id, cert.serial)
            enroll_url = f"{base}/enroll/{token}"
            expires_at = db._now() + db.datetime.timedelta(days=db.ENROLLMENT_TOKEN_EXPIRES_DAYS)
            if mailer.send_enrollment_email(deps.settings, emp.email, emp.display_name, enroll_url, expires_at):
                row = session.scalar(
                    select(db.EnrollmentToken)
                    .where(db.EnrollmentToken.employee_id == emp_id, db.EnrollmentToken.consumed_at.is_(None))
                    .order_by(db.EnrollmentToken.created_at.desc())
                )
                if row is not None:
                    row.sent_at = db._now()
                    session.commit()
                sent += 1
            else:
                skipped += 1

        db.audit(session, actor=admin.username, action="enrollment.batch_sent", target="employees", detail=f"sent={sent} skipped={skipped}")
        return RedirectResponse(h.flash("/employees", f"Enrollment links: {sent} sent, {skipped} skipped.", "success"), status_code=303)

    @router.post("/people/{employee_id}/email")
    def set_employee_email(
        employee_id: str, email: str = Form(...),
        admin: db.Admin = Depends(deps.require_write),
    ):
        session = deps.get_db_session()
        emp = session.get(db.Employee, employee_id)
        if emp is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "employee not found")
        cleaned = email.strip()
        if not bns._EMAIL_RE.match(cleaned):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "doesn't look like an email address")
        emp.email = cleaned
        session.commit()
        db.audit(session, actor=admin.username, action="employee.email_set", target=employee_id, detail=emp.email)
        return RedirectResponse(h.flash(f"/people/{employee_id}", "Email saved.", "success"), status_code=303)

    @router.post("/people/{employee_id}/enroll-resend", dependencies=[Depends(deps.require_write)])
    def enroll_resend(request: Request, employee_id: str, admin: db.Admin = Depends(deps.require_write)):
        session = deps.get_db_session()
        emp = session.get(db.Employee, employee_id)
        if emp is None or not emp.email:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "employee has no email on file")
        cert = session.scalar(
            select(db.Certificate)
            .where(db.Certificate.employee_id == employee_id, db.Certificate.status == db.CertStatus.active)
            .order_by(db.Certificate.issued_at.desc())
        )
        if cert is None:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "employee has no active certificate")

        db.revoke_active_enrollment_tokens_for_employee(session, employee_id)
        token = db.create_enrollment_token(session, employee_id, cert.serial)
        base = str(request.base_url).rstrip("/")
        expires_at = db._now() + db.datetime.timedelta(days=db.ENROLLMENT_TOKEN_EXPIRES_DAYS)
        sent = mailer.send_enrollment_email(deps.settings, emp.email, emp.display_name, f"{base}/enroll/{token}", expires_at)
        if sent:
            row = session.scalar(
                select(db.EnrollmentToken)
                .where(db.EnrollmentToken.employee_id == employee_id, db.EnrollmentToken.consumed_at.is_(None))
                .order_by(db.EnrollmentToken.created_at.desc())
            )
            if row is not None:
                row.sent_at = db._now()
                session.commit()
        db.audit(session, actor=admin.username, action="enrollment.resent", target=employee_id, detail=f"sent={sent}")
        return RedirectResponse(h.flash(f"/people/{employee_id}", "Enrollment link resent." if sent else "Token issued, but SMTP is not configured — hand the link out manually.", "success" if sent else "warn"), status_code=303)

    @router.post("/people/{employee_id}/enroll-revoke", dependencies=[Depends(deps.require_write)])
    def enroll_revoke(employee_id: str, admin: db.Admin = Depends(deps.require_write)):
        session = deps.get_db_session()
        db.revoke_active_enrollment_tokens_for_employee(session, employee_id)
        db.audit(session, actor=admin.username, action="enrollment.revoked", target=employee_id)
        return RedirectResponse(h.flash(f"/people/{employee_id}", "Enrollment link revoked.", "success"), status_code=303)

    return router
