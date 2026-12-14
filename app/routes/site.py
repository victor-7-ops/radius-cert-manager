"""Agent-facing site check-in/pull API (HANDOFF-FLEET.md §4.3). Token-
authenticated via app.site_auth.require_site — never the admin session
cookie, and not reachable by one either, since this router has no
Depends(deps.require_admin) anywhere in it."""

from __future__ import annotations

import datetime
import gzip
import hashlib
import io
import json
import tarfile

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select

from app import ap_secrets, cert_service, db, rate_limit, site_policy

# Files a site agent needs to run itself (deploy/agent/README.md's Install
# section) -- (source path relative to repo root, path inside the tarball).
# Keep in sync with that README if the agent ever needs another app module.
AGENT_BUNDLE_FILES = [
    ("deploy/agent/site_agent.py", "site_agent.py"),
    ("app/db.py", "app/db.py"),
    ("app/site_policy.py", "app/site_policy.py"),
]


def _deterministic_tarinfo(info: tarfile.TarInfo) -> tarfile.TarInfo:
    # Zero out everything that varies between identical requests but
    # isn't actual content -- mtime especially, since a source file's
    # on-disk mtime can shift across container rebuilds/checkouts even
    # when its bytes don't. Without this, the tarball's sha256 (and so
    # the agent's "unchanged, do nothing" check) never actually settles,
    # which makes every single pass reinstall forever (confirmed live,
    # 1 Dec 2026 -- two runs, zero source changes, two different hashes).
    info.mtime = 0
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info


def _build_agent_bundle_tarball(source_dir) -> bytes:
    buf = io.BytesIO()
    # gzip's own header embeds a wall-clock timestamp by default (same
    # entropy source as the TarInfo mtime above, one level further
    # down) -- mtime=0 here is what actually makes two builds of
    # identical content byte-for-byte identical, not just the tar
    # metadata around them.
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w|") as tar:
            for src_rel, arcname in AGENT_BUNDLE_FILES:
                tar.add(str(source_dir / src_rel), arcname=arcname, filter=_deterministic_tarinfo)
    return buf.getvalue()


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


CHECKIN_RATE_LIMIT = (30, 60.0)  # max requests, window seconds
CRL_RATE_LIMIT = (30, 60.0)
RENEW_RATE_LIMIT = (10, 60.0)


def _enforce_rate_limit(site: db.Site, bucket: str, limit: tuple[int, float]) -> None:
    max_requests, window = limit
    if rate_limit.is_rate_limited(f"site:{bucket}:{site.id}", max_requests, window):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many requests")


def get_router(deps) -> APIRouter:
    router = APIRouter(prefix="/api/site", tags=["site"])

    @router.post("/checkin")
    def checkin(
        payload: dict,
        site: db.Site = Depends(deps.require_site),
    ):
        _enforce_rate_limit(site, "checkin", CHECKIN_RATE_LIMIT)
        session = deps.get_db_session()

        agent_version = payload.get("agent_version")
        freeradius_ok = payload.get("freeradius_ok")
        reported_crl_sha256 = payload.get("crl_sha256")
        server_cert_serial = payload.get("server_cert_serial")
        restore_check_result = payload.get("restore_check_result")

        site.last_seen_at = _now()
        site.agent_version = agent_version
        site.last_reported_freeradius_ok = freeradius_ok
        site.last_reported_crl_sha256 = reported_crl_sha256

        crl_path = deps.pki_path / "crl.pem"
        current_crl_sha256 = (
            hashlib.sha256(crl_path.read_bytes()).hexdigest() if crl_path.exists() else None
        )
        newer_crl_available = (
            current_crl_sha256 is not None and current_crl_sha256 != reported_crl_sha256
        )

        renewal_due = server_cert_serial is None
        if server_cert_serial is not None:
            cert = session.scalar(
                select(db.Certificate).where(db.Certificate.serial == str(server_cert_serial))
            )
            if cert is not None:
                offset_days = cert_service.renewal_offset(site.id, deps.site_renewal_stagger_window_days)
                renewal_due = cert_service.renewal_due(cert, offset_days=offset_days)

        db.audit(
            session, actor=f"site:{site.radius_cn}", action="checkin", target=site.radius_cn,
            detail=f"freeradius_ok={freeradius_ok} agent_version={agent_version}",
            subsidiary=site.subsidiary, site_id=site.id,
        )

        # Round 12 Z1 bridge: scripts/restore_check.py runs on this
        # site's own box, a different host from this DB -- it can't
        # call db.record_job_run itself, so the agent forwards its last
        # result here instead. Any site's check-in can carry this; the
        # job itself isn't per-site, just whichever CM4 happens to
        # report it first each run.
        if isinstance(restore_check_result, dict) and "success" in restore_check_result:
            try:
                checked_at = datetime.datetime.fromisoformat(restore_check_result["checked_at"])
            except (KeyError, ValueError):
                checked_at = None
            db.record_job_run(
                session, "restore_check",
                success=bool(restore_check_result["success"]),
                now=checked_at,
            )

        # Round 15 B1/B3: same forwarding bridge as restore_check_result
        # above -- scripts/release_deploy.py and scripts/check_release_drift.py
        # run on this site's own box and can't reach this DB directly.
        release_info = payload.get("release_info")
        if isinstance(release_info, dict) and release_info.get("tag"):
            site.release_tag = release_info.get("tag")
            site.release_commit = release_info.get("commit")
            try:
                site.release_deployed_at = datetime.datetime.fromisoformat(release_info["deployed_at"])
            except (KeyError, ValueError, TypeError):
                pass

        drift_result = payload.get("release_drift_result")
        if isinstance(drift_result, dict) and "clean" in drift_result:
            site.release_drift_clean = bool(drift_result["clean"])
            site.release_drift_files = json.dumps(drift_result.get("drifted_files", []))
            try:
                site.release_drift_checked_at = datetime.datetime.fromisoformat(drift_result["checked_at"])
            except (KeyError, ValueError, TypeError):
                pass

        session.commit()

        return {
            "newer_crl_available": newer_crl_available,
            "renewal_due": renewal_due,
            "next_checkin_interval_seconds": site.checkin_interval_seconds,
        }

    @router.get("/crl")
    def get_crl(
        request: Request,
        site: db.Site = Depends(deps.require_site),
    ):
        _enforce_rate_limit(site, "crl", CRL_RATE_LIMIT)
        session = deps.get_db_session()
        crl_path = deps.pki_path / "crl.pem"
        if not crl_path.exists():
            raise HTTPException(status.HTTP_404_NOT_FOUND, "No CRL generated yet")

        data = crl_path.read_bytes()
        etag = hashlib.sha256(data).hexdigest()

        db.audit(
            session, actor=f"site:{site.radius_cn}", action="crl_pull", target=site.radius_cn,
            detail=f"etag={etag}", subsidiary=site.subsidiary, site_id=site.id,
        )
        session.commit()

        if request.headers.get("if-none-match") == etag:
            return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag})

        return Response(content=data, media_type="application/x-pem-file", headers={"ETag": etag})

    @router.post("/server-cert/renew")
    def renew_server_cert(
        payload: dict,
        site: db.Site = Depends(deps.require_site),
    ):
        _enforce_rate_limit(site, "renew", RENEW_RATE_LIMIT)
        session = deps.get_db_session()

        csr_pem = payload.get("csr_pem")
        request_id = payload.get("request_id")
        if not csr_pem or not request_id:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "csr_pem and request_id are required")

        try:
            result = cert_service.issue_server_cert(
                session, deps.pki_path, deps.inter_cert, deps.inter_key,
                csr_pem=csr_pem.encode() if isinstance(csr_pem, str) else csr_pem,
                site_id=site.id,
                site_cn=site.radius_cn,
                request_id=request_id,
                days=deps.server_cert_days,
                issued_by=f"site:{site.radius_cn}",
            )
        except cert_service.CSRCNMismatchError:
            # No CSR/CN detail in the response body — a mismatch is exactly
            # the "one site tried to get another site's identity" case,
            # and the error shouldn't help an attacker calibrate a retry.
            raise HTTPException(status.HTTP_403_FORBIDDEN, "CSR rejected")
        except ValueError as e:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e))

        site.server_cert_id = result.certificate.id
        session.commit()

        cert_pem = (deps.pki_path / "issued" / f"{site.radius_cn}.{result.certificate.serial}.crt").read_bytes()
        ca_chain_path = deps.pki_path / "ca-chain.pem"
        ca_chain_pem = ca_chain_path.read_bytes() if ca_chain_path.exists() else b""

        return {
            "cert_pem": cert_pem.decode(),
            "ca_chain_pem": ca_chain_pem.decode(),
            "serial": result.certificate.serial,
            "not_after": result.certificate.expires_at.isoformat(),
        }

    @router.get("/network-policy")
    def get_network_policy(
        request: Request,
        site: db.Site = Depends(deps.require_site),
    ):
        _enforce_rate_limit(site, "network_policy", (30, 60.0))
        session = deps.get_db_session()

        latest = session.scalar(
            select(db.SitePolicyRevision)
            .where(db.SitePolicyRevision.site_id == site.id)
            .order_by(db.SitePolicyRevision.revision.desc())
            .limit(1)
        )

        now = _now()
        def _as_utc(dt):
            return dt.replace(tzinfo=datetime.timezone.utc) if dt.tzinfo is None else dt

        # If no policy exists or current policy lease has expired, publish fresh revision
        if latest is None or (latest.expires_at and _as_utc(latest.expires_at) < now):
            priv_key, _ = site_policy.get_or_create_policy_signing_key(deps.pki_path)
            latest = site_policy.publish_site_policy(
                site_id=site.id,
                actor_username=f"site:{site.radius_cn}",
                session=session,
                private_key=priv_key,
            )
            session.commit()

        etag = latest.payload_hash

        db.audit(
            session,
            actor=f"site:{site.radius_cn}",
            action="site_policy.pull",
            target=site.radius_cn,
            detail=f"rev={latest.revision} etag={etag[:16]}",
            subsidiary=site.subsidiary,
            site_id=site.id,
        )
        session.commit()

        if request.headers.get("if-none-match") == etag:
            return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag})

        return Response(content=latest.payload_json, media_type="application/json", headers={"ETag": etag})

    @router.get("/radius-adapter")
    def get_radius_adapter(
        request: Request,
        site: db.Site = Depends(deps.require_site),
    ):
        """Serves the hub's currently deployed FreeRADIUS adapter source
        (deploy/radius/authorize_policy.py), signed with the same Ed25519
        key sites already pin for policy — a code update ships by deploying
        the hub (git pull + restart), then each site picks it up on its next
        poll, same pull-only trust model as the CRL and policy routes."""
        _enforce_rate_limit(site, "radius_adapter", (30, 60.0))
        session = deps.get_db_session()

        if not deps.radius_adapter_path.is_file():
            raise HTTPException(status.HTTP_404_NOT_FOUND, "No radius adapter bundle available")

        content = deps.radius_adapter_path.read_bytes()
        content_sha256 = hashlib.sha256(content).hexdigest()
        etag = content_sha256

        db.audit(
            session, actor=f"site:{site.radius_cn}", action="radius_adapter.pull", target=site.radius_cn,
            detail=f"sha256={etag[:16]}", subsidiary=site.subsidiary, site_id=site.id,
        )
        session.commit()

        if request.headers.get("if-none-match") == etag:
            return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag})

        priv_key, _ = site_policy.get_or_create_policy_signing_key(deps.pki_path)
        envelope = site_policy.sign_code_bundle(content, version=content_sha256[:12], private_key=priv_key)

        return Response(content=json.dumps(envelope).encode("utf-8"), media_type="application/json", headers={"ETag": etag})

    @router.get("/agent-bundle")
    def get_agent_bundle(
        request: Request,
        site: db.Site = Depends(deps.require_site),
    ):
        """Serves the hub's own currently-deployed site_agent.py + the two
        app modules it imports (W2, HANDOFF-FLEET.md's hand-copy agent
        deploy problem), tarred and signed the same way as the radius
        adapter above -- one key, one trust model, for every pull-only
        code path a site agent has. version is the hub's own GIT_SHA, so
        app/fleet_health.py's staleness check and this route always agree
        on what 'current' means without a second hand-bumped constant."""
        _enforce_rate_limit(site, "agent_bundle", (30, 60.0))
        session = deps.get_db_session()

        content = _build_agent_bundle_tarball(deps.agent_source_dir)
        content_sha256 = hashlib.sha256(content).hexdigest()
        etag = content_sha256

        db.audit(
            session, actor=f"site:{site.radius_cn}", action="agent_bundle.pull", target=site.radius_cn,
            detail=f"sha256={etag[:16]} git_sha={deps.git_sha}", subsidiary=site.subsidiary, site_id=site.id,
        )
        session.commit()

        if request.headers.get("if-none-match") == etag:
            return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag})

        priv_key, _ = site_policy.get_or_create_policy_signing_key(deps.pki_path)
        envelope = site_policy.sign_code_bundle(
            content, version=deps.git_sha, private_key=priv_key, bundle_type="agent_bundle"
        )

        return Response(content=json.dumps(envelope).encode("utf-8"), media_type="application/json", headers={"ETag": etag})

    @router.get("/clients-conf")
    def get_clients_conf(
        request: Request,
        site: db.Site = Depends(deps.require_site),
    ):
        """Renders this site's AccessPoint rows as FreeRADIUS clients.conf
        client blocks (handoff task M). ETag-cached like the CRL/policy/
        adapter pulls -- the site-agent must install this with
        restart=True, since a reload does not pick up a secret change
        (confirmed live, 23 Nov 2026)."""
        _enforce_rate_limit(site, "clients_conf", (30, 60.0))
        session = deps.get_db_session()

        aps = session.scalars(
            select(db.AccessPoint)
            .where(db.AccessPoint.site_id == site.id, db.AccessPoint.is_active.is_(True))
            .order_by(db.AccessPoint.name)
        ).all()

        blocks = []
        for ap in aps:
            secret = ap_secrets.decrypt_secret(ap.secret_ciphertext, deps.pki_path)
            blocks.append(
                f"client {ap.name} {{\n"
                f"    ipaddr = {ap.ip_address}\n"
                f"    secret = {secret}\n"
                f"    shortname = {ap.name}\n"
                f"}}\n"
            )
        content = "\n".join(blocks).encode("utf-8")
        etag = hashlib.sha256(content).hexdigest()

        db.audit(
            session, actor=f"site:{site.radius_cn}", action="clients_conf.pull", target=site.radius_cn,
            detail=f"ap_count={len(aps)} etag={etag[:16]}", subsidiary=site.subsidiary, site_id=site.id,
        )
        session.commit()

        if request.headers.get("if-none-match") == etag:
            return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag})

        return Response(content=content, media_type="text/plain", headers={"ETag": etag})

    @router.post("/network-policy/ack")
    def ack_network_policy(
        payload: dict,
        site: db.Site = Depends(deps.require_site),
    ):
        _enforce_rate_limit(site, "network_policy_ack", (30, 60.0))
        session = deps.get_db_session()

        rev = payload.get("revision")
        payload_hash = payload.get("payload_hash")
        success = payload.get("success", True)
        detail = payload.get("detail", "")
        agent_version = payload.get("agent_version")

        ack = db.SitePolicyAck(
            site_id=site.id,
            revision=int(rev) if rev is not None else 0,
            payload_hash=str(payload_hash) if payload_hash else None,
            installed_at=_now(),
            success=bool(success),
            detail=f"{detail} agent={agent_version}" if agent_version else detail,
        )
        session.add(ack)
        session.commit()

        db.audit(
            session,
            actor=f"site:{site.radius_cn}",
            action="site_policy.ack",
            target=site.radius_cn,
            detail=f"rev={rev} success={success} detail={detail}",
            subsidiary=site.subsidiary,
            site_id=site.id,
        )
        session.commit()
        return {"ok": True, "revision": ack.revision}

    return router
