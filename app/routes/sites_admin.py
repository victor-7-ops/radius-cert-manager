"""Admin-facing site registry management — create a site, rotate its
token, deactivate it. Super Admin only. JSON API; no template UI in this
pass (HANDOFF-FLEET.md doesn't require one — the fleet view in §5 is the
UI surface for sites, this is just CRUD to stand a site up)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select

from app import db, site_service
from app.validation import CN_RE


def get_router(deps) -> APIRouter:
    router = APIRouter(prefix="/api/admin/sites", tags=["sites-admin"])

    @router.get("")
    def list_sites(admin: db.Admin = Depends(deps.require_super_admin)):
        session = deps.get_db_session()
        sites = session.scalars(select(db.Site)).all()
        return [
            {
                "id": s.id, "name": s.name, "radius_cn": s.radius_cn,
                "subsidiary": s.subsidiary, "is_active": s.is_active,
                "last_seen_at": s.last_seen_at.isoformat() if s.last_seen_at else None,
                "agent_version": s.agent_version,
            }
            for s in sites
        ]

    @router.post("")
    def create_site(payload: dict, admin: db.Admin = Depends(deps.require_super_admin)):
        session = deps.get_db_session()
        name = payload.get("name")
        radius_cn = payload.get("radius_cn")
        if not name or not radius_cn:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "name and radius_cn are required")
        if not CN_RE.match(radius_cn):
            # radius_cn ends up unvalidated in a filesystem path at
            # server-cert issuance/renewal time (app/routes/site.py:
            # pki_path/"issued"/f"{site.radius_cn}.{serial}.crt") — same
            # charset restriction cert CNs already get, for the same
            # reason (no slashes, no traversal, no surprises on disk).
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid radius_cn format")
        subsidiary = payload.get("subsidiary")
        if subsidiary is not None and subsidiary not in db.active_subsidiary_names(session):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid subsidiary")

        try:
            result = site_service.create_site(
                session, name=name, radius_cn=radius_cn, actor=admin.username,
                subsidiary=subsidiary, address=payload.get("address"),
                # X4: default to the settings value that actually drives
                # CRL generation, not a literal that can drift from it.
                crl_validity_days=payload.get("crl_validity_days", deps.settings.crl_validity_days),
                checkin_interval_seconds=payload.get("checkin_interval_seconds", 3600),
                notes=payload.get("notes"),
            )
        except site_service.SiteCNConflictError as e:
            raise HTTPException(status.HTTP_409_CONFLICT, str(e))

        return {
            "id": result.site.id,
            "name": result.site.name,
            "radius_cn": result.site.radius_cn,
            "token": result.token,  # shown once — caller must capture it now
        }

    @router.post("/{site_id}/rotate-token")
    def rotate_token(site_id: str, admin: db.Admin = Depends(deps.require_super_admin)):
        session = deps.get_db_session()
        site = session.get(db.Site, site_id)
        if site is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Site not found")
        token = site_service.rotate_token(session, site, actor=admin.username)
        return {"id": site.id, "token": token}

    @router.post("/{site_id}/deactivate")
    def deactivate_site(site_id: str, admin: db.Admin = Depends(deps.require_super_admin)):
        session = deps.get_db_session()
        site = session.get(db.Site, site_id)
        if site is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Site not found")
        site_service.deactivate(session, site, actor=admin.username)
        return {"id": site.id, "is_active": site.is_active}

    @router.post("/{site_id}/reactivate")
    def reactivate_site(site_id: str, admin: db.Admin = Depends(deps.require_super_admin)):
        session = deps.get_db_session()
        site = session.get(db.Site, site_id)
        if site is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Site not found")
        site_service.reactivate(session, site, actor=admin.username)
        return {"id": site.id, "is_active": site.is_active}

    return router
