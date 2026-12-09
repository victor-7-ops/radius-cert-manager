"""X7 (Round 10, 2026-12-09): audited replacements for the two raw DB
writes from 2026-12-08 that had no write path otherwise -- clearing a
site's canary_cert_id for reissue, and fixing an orphaned
SiteRoleBinding.network_role_id. Both must write an AuditLog row; the
previous raw-SQL approach did not."""

import datetime
import importlib.util
import uuid
from pathlib import Path

from sqlalchemy import select, text

from app import auth, db, pki
from app.main import create_app

REISSUE_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "reissue_canary_cert.py"
FIX_BINDING_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "fix_orphaned_binding.py"


def _load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _base_setup(app_settings, throwaway_pki):
    inter_dir = app_settings.pki_path
    (inter_dir / "intermediate.crt").write_bytes(pki.cert_to_pem(throwaway_pki["inter_cert"]))
    (inter_dir / "private" / "intermediate.key").write_bytes(
        pki.private_key_to_pem(throwaway_pki["inter_key"])
    )
    engine = db.make_engine(str(app_settings.db_path))
    db.init_db(engine)
    session = db.make_session_factory(engine)()
    sub = session.scalar(select(db.Subsidiary).where(db.Subsidiary.code == "lezzgo_boracay"))
    role = db.NetworkRole(subsidiary_id=sub.id, code="staff", display_name="Staff", is_active=True)
    session.add(role)
    session.flush()
    return session, sub, role


def test_reissue_canary_cert_revokes_old_and_clears_field(app_settings, throwaway_pki, monkeypatch):
    session, sub, role = _base_setup(app_settings, throwaway_pki)

    now = datetime.datetime.now(datetime.timezone.utc)
    old_cert = db.Certificate(
        cn="old-canary.example.local", serial=str(uuid.uuid4().int)[:12],
        issued_at=now - datetime.timedelta(days=10), expires_at=now + datetime.timedelta(days=355),
        status=db.CertStatus.active, issued_by="test", request_id=str(uuid.uuid4()),
        subsidiary_id=sub.id, network_role_id=role.id, identity_schema_version=2,
        cert_type="client", is_canary=True,
    )
    session.add(old_cert)
    session.flush()

    site = db.Site(
        name="Canary Site", radius_cn="canary-site.example.local",
        auth_token_hash=auth.hash_password("x"), canary_cert_id=old_cert.id,
    )
    session.add(site)
    session.commit()

    import app.crl_push as crl_push
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))

    module = _load_module(REISSUE_SCRIPT, "reissue_canary_cert")
    monkeypatch.setattr(
        "sys.argv",
        ["reissue_canary_cert.py", site.radius_cn, "--actor", "victor", "--reason", "orphaned canary role"],
    )
    rc = module.main()
    assert rc == 0

    session.refresh(site)
    session.refresh(old_cert)
    assert site.canary_cert_id is None
    assert old_cert.status == db.CertStatus.revoked

    audit_row = session.scalars(
        select(db.AuditLog).where(db.AuditLog.action == "canary.clear_for_reissue")
    ).one()
    assert audit_row.actor == "victor"
    assert "orphaned canary role" in audit_row.detail


def test_reissue_canary_cert_noop_when_already_clear(app_settings, throwaway_pki, monkeypatch):
    session, sub, role = _base_setup(app_settings, throwaway_pki)
    site = db.Site(name="Clear Site", radius_cn="clear-site.example.local", auth_token_hash=auth.hash_password("x"))
    session.add(site)
    session.commit()

    module = _load_module(REISSUE_SCRIPT, "reissue_canary_cert")
    monkeypatch.setattr(
        "sys.argv",
        ["reissue_canary_cert.py", site.radius_cn, "--actor", "victor", "--reason", "test"],
    )
    rc = module.main()
    assert rc == 0

    audit_rows = session.scalars(select(db.AuditLog).where(db.AuditLog.action == "canary.clear_for_reissue")).all()
    assert audit_rows == []


def test_fix_orphaned_binding_repoints_to_new_role(app_settings, throwaway_pki, monkeypatch):
    session, sub, role = _base_setup(app_settings, throwaway_pki)

    new_role = db.NetworkRole(subsidiary_id=sub.id, code="topline_standard_fixed", display_name="Fixed", is_active=True)
    session.add(new_role)
    session.flush()

    site = db.Site(name="Binding Site", radius_cn="binding-site.example.local", auth_token_hash=auth.hash_password("x"))
    session.add(site)
    session.flush()
    binding = db.SiteRoleBinding(
        site_id=site.id, subsidiary_id=sub.id, network_role_id=role.id,
        vlan_id=100, platform_enabled=True, tenant_enabled=True, config_revision=1,
    )
    session.add(binding)
    session.commit()

    orphan_role_id = role.id
    session.execute(text("PRAGMA foreign_keys=OFF"))
    session.execute(text("DELETE FROM network_roles WHERE id = :rid"), {"rid": orphan_role_id})
    session.commit()
    session.expire_all()

    module = _load_module(FIX_BINDING_SCRIPT, "fix_orphaned_binding")
    monkeypatch.setattr(
        "sys.argv",
        [
            "fix_orphaned_binding.py", site.radius_cn, orphan_role_id,
            "--new-role-code", "topline_standard_fixed", "--actor", "victor", "--reason", "orphaned role",
        ],
    )
    rc = module.main()
    assert rc == 0

    session.expire_all()
    fixed = session.scalar(select(db.SiteRoleBinding).where(db.SiteRoleBinding.site_id == site.id))
    assert fixed.network_role_id == new_role.id

    audit_row = session.scalars(
        select(db.AuditLog).where(db.AuditLog.action == "site_role_binding.repoint_orphaned")
    ).one()
    assert "orphaned role" in audit_row.detail


def test_fix_orphaned_binding_delete_mode(app_settings, throwaway_pki, monkeypatch):
    session, sub, role = _base_setup(app_settings, throwaway_pki)
    site = db.Site(name="Delete Site", radius_cn="delete-site.example.local", auth_token_hash=auth.hash_password("x"))
    session.add(site)
    session.flush()
    binding = db.SiteRoleBinding(
        site_id=site.id, subsidiary_id=sub.id, network_role_id=role.id,
        vlan_id=100, platform_enabled=True, tenant_enabled=True, config_revision=1,
    )
    session.add(binding)
    session.commit()

    orphan_role_id = role.id
    session.execute(text("PRAGMA foreign_keys=OFF"))
    session.execute(text("DELETE FROM network_roles WHERE id = :rid"), {"rid": orphan_role_id})
    session.commit()
    session.expire_all()

    module = _load_module(FIX_BINDING_SCRIPT, "fix_orphaned_binding")
    monkeypatch.setattr(
        "sys.argv",
        ["fix_orphaned_binding.py", site.radius_cn, orphan_role_id, "--delete", "--actor", "victor", "--reason", "cleanup"],
    )
    rc = module.main()
    assert rc == 0

    remaining = session.scalars(select(db.SiteRoleBinding).where(db.SiteRoleBinding.site_id == site.id)).all()
    assert remaining == []


def test_fix_orphaned_binding_refuses_when_role_actually_exists(app_settings, throwaway_pki, monkeypatch):
    session, sub, role = _base_setup(app_settings, throwaway_pki)
    site = db.Site(name="Healthy Site", radius_cn="healthy-site.example.local", auth_token_hash=auth.hash_password("x"))
    session.add(site)
    session.flush()
    binding = db.SiteRoleBinding(
        site_id=site.id, subsidiary_id=sub.id, network_role_id=role.id,
        vlan_id=100, platform_enabled=True, tenant_enabled=True, config_revision=1,
    )
    session.add(binding)
    session.commit()

    module = _load_module(FIX_BINDING_SCRIPT, "fix_orphaned_binding")
    monkeypatch.setattr(
        "sys.argv",
        ["fix_orphaned_binding.py", site.radius_cn, role.id, "--delete", "--actor", "victor", "--reason", "oops"],
    )
    rc = module.main()
    assert rc == 1

    remaining = session.scalars(select(db.SiteRoleBinding).where(db.SiteRoleBinding.site_id == site.id)).all()
    assert len(remaining) == 1
