"""X8 (Round 10, Session C): the "why was this certificate rejected?"
explainer. Must read the same code paths the live decision uses
(app.site_policy.compile_site_policy, deploy/radius/authorize_policy.py's
evaluate_authorization/parse_certificate_identity) rather than
reimplementing the decision tree -- these tests import the script module
directly and call explain(), not a reimplementation."""

import datetime
import importlib.util
import uuid
from pathlib import Path

import pytest
from sqlalchemy import select, text

from app import auth, db, pki, site_policy
from app.main import create_app

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "explain_cert_decision.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("explain_cert_decision", SCRIPT_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def explainer_setup(app_settings, throwaway_pki):
    inter_dir = app_settings.pki_path
    (inter_dir / "intermediate.crt").write_bytes(pki.cert_to_pem(throwaway_pki["inter_cert"]))
    (inter_dir / "private" / "intermediate.key").write_bytes(
        pki.private_key_to_pem(throwaway_pki["inter_key"])
    )

    engine = db.make_engine(str(app_settings.db_path))
    db.init_db(engine)
    session = db.make_session_factory(engine)()

    sub = session.scalar(select(db.Subsidiary).where(db.Subsidiary.code == "lezzgo_boracay"))
    role = db.NetworkRole(subsidiary_id=sub.id, code="staff", display_name="Staff Network", is_active=True)
    session.add(role)
    session.flush()

    token = "site-secret-token-explainer"
    site = db.Site(
        id="site-explainer",
        name="Explainer Site",
        radius_cn="explainer.example.local",
        auth_token_hash=auth.hash_password(token),
    )
    session.add(site)
    session.flush()
    session.add(db.SiteSubsidiary(site_id=site.id, subsidiary_id=sub.id, is_active=True))
    binding = db.SiteRoleBinding(
        site_id=site.id, subsidiary_id=sub.id, network_role_id=role.id,
        vlan_id=100, platform_enabled=True, tenant_enabled=True, config_revision=1,
    )
    session.add(binding)

    now = datetime.datetime.now(datetime.timezone.utc)
    cert = db.Certificate(
        cn="explainer-device.example.local",
        serial=str(uuid.uuid4().int)[:12],
        issued_at=now - datetime.timedelta(days=1),
        expires_at=now + datetime.timedelta(days=365),
        status=db.CertStatus.active,
        issued_by="test",
        request_id=str(uuid.uuid4()),
        subsidiary_id=sub.id,
        network_role_id=role.id,
        identity_schema_version=2,
    )
    session.add(cert)
    session.commit()

    app = create_app(app_settings)  # exercises real startup path

    return {
        "session": session, "site": site, "sub": sub, "role": role,
        "cert": cert, "app_settings": app_settings,
    }


def test_explain_reports_every_gate_passing_for_a_healthy_cert(explainer_setup, capsys):
    s = explainer_setup
    module = _load_module()

    rc = module.explain(s["session"], s["app_settings"].pki_path, s["cert"].serial, s["site"].id)

    out = capsys.readouterr().out
    assert rc == 0
    assert "certificate exists in DB" in out
    assert "[FAIL]" not in out
    assert "outcome: ACCEPT" in out


def test_explain_names_orphaned_role_gate_as_the_failure(explainer_setup, capsys):
    s = explainer_setup

    # Reproduce the real incident (same technique as X1's tests): the
    # role row deleted out from under a binding/cert that still
    # reference it.
    s["session"].execute(text("PRAGMA foreign_keys=OFF"))
    s["session"].execute(text("DELETE FROM network_roles WHERE id = :rid"), {"rid": s["role"].id})
    s["session"].commit()
    s["session"].expire_all()

    module = _load_module()
    rc = module.explain(s["session"], s["app_settings"].pki_path, s["cert"].serial, s["site"].id)

    out = capsys.readouterr().out
    assert rc != 0
    assert "Gate 5: network role" in out
    assert "[FAIL] role exists" in out
    assert "ORPHANED BINDING" in out
    assert "outcome: REJECT" in out


def test_explain_reports_missing_site_role_binding(explainer_setup, capsys):
    s = explainer_setup
    s["session"].query(db.SiteRoleBinding).filter_by(site_id=s["site"].id).delete()
    s["session"].commit()

    module = _load_module()
    rc = module.explain(s["session"], s["app_settings"].pki_path, s["cert"].serial, s["site"].id)

    out = capsys.readouterr().out
    assert rc != 0
    assert "[FAIL] a SiteRoleBinding exists for (site, subsidiary, role)" in out
    assert "outcome: REJECT" in out
