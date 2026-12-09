"""X8: "Why was this certificate rejected?" explainer (Round 10, Session C).

The 2026-12 canary investigation took days because an Access-Reject
carries no reason, and the actual cause was one dropped binding. This
replays the real authorization decision for a given certificate at a
given site, gate by gate, printing each verdict -- so the next one of
these is a one-command answer instead of a multi-day investigation.

It imports and calls the SAME functions the live decision uses
(app.site_policy.compile_site_policy, the FreeRADIUS adapter's own
authorize_policy.evaluate_authorization/parse_certificate_identity) --
it does not reimplement the decision tree. If those functions change,
this explainer's verdict changes with them; it cannot drift into a
second, wrong, policy engine.

Usage:
    python -m scripts.explain_cert_decision <serial> <site_id_or_radius_cn>

Gates checked, in order:
    1. cert exists in DB, status, not expired
    2. serial present on the current CRL file (crl.pem), if one exists
    3. subject identity parses (same parser authorize_policy.py uses)
    4. subsidiary active, and in the site's allowlist (SiteSubsidiary)
    5. role exists, belongs to that subsidiary, is active
    6. a SiteRoleBinding exists for (site, subsidiary, role)
    7. platform_enabled / tenant_enabled, and final VLAN resolution --
       all read from the real evaluate_authorization() call against the
       site's actually-compiled policy, not reimplemented here.
"""

from __future__ import annotations

import datetime
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "deploy" / "radius"))

from sqlalchemy import select

from app import db, site_policy
from app.config import load_settings
from app.main import create_app

import authorize_policy  # deploy/radius/authorize_policy.py -- the real adapter code


def _gate(ok: bool, label: str, detail: str = "") -> bool:
    mark = "PASS" if ok else "FAIL"
    line = f"  [{mark}] {label}"
    if detail:
        line += f" -- {detail}"
    print(line)
    return ok


def explain(session, pki_path: Path, serial: str, site_ref: str) -> int:
    print(f"Explaining decision for serial={serial} at site={site_ref!r}\n")

    site = session.get(db.Site, site_ref) or session.scalar(
        select(db.Site).where(db.Site.radius_cn == site_ref)
    )
    if site is None:
        print(f"  [FAIL] no such site: {site_ref!r}")
        return 1
    print(f"Resolved site: {site.name} ({site.id}), radius_cn={site.radius_cn}\n")

    cert = session.scalar(select(db.Certificate).where(db.Certificate.serial == serial))
    print("Gate 1: certificate record")
    if not _gate(cert is not None, "certificate exists in DB", serial):
        return 1
    _gate(cert.status == db.CertStatus.active, "status is active", f"status={cert.status.value}")
    now = datetime.datetime.now(datetime.timezone.utc)
    expires_at = cert.expires_at if cert.expires_at.tzinfo else cert.expires_at.replace(tzinfo=datetime.timezone.utc)
    _gate(expires_at > now, "not expired", f"expires_at={expires_at.isoformat()}")

    print("\nGate 2: CRL")
    crl_path = pki_path / "crl.pem"
    if not crl_path.exists():
        print(f"  [SKIP] no crl.pem at {crl_path} -- cannot check")
    else:
        from cryptography import x509
        crl_obj = x509.load_pem_x509_crl(crl_path.read_bytes())
        on_crl = crl_obj.get_revoked_certificate_by_serial_number(int(serial)) is not None
        _gate(not on_crl, "serial not present on current CRL", f"crl.pem next_update={crl_obj.next_update_utc}")

    print("\nGate 3: subject identity")
    sub_id = cert.subsidiary_id
    role_id = cert.network_role_id
    if not sub_id or not role_id:
        print(f"  [FAIL] certificate has no signed subsidiary_id/network_role_id (schema v{cert.identity_schema_version})")
        return 1
    subject_str = f"/CN={cert.cn}/O={sub_id}/OU={role_id}"
    try:
        parsed_sub_id, parsed_role_id = authorize_policy.parse_certificate_identity(subject_str)
        _gate(True, "subject parses via authorize_policy.parse_certificate_identity", subject_str)
    except ValueError as e:
        _gate(False, "subject parses via authorize_policy.parse_certificate_identity", str(e))
        return 1

    print("\nGate 4: subsidiary + site allowlist")
    sub = session.get(db.Subsidiary, sub_id)
    _gate(sub is not None, "subsidiary exists", sub_id)
    if sub is not None:
        _gate(sub.is_active, "subsidiary is active", sub.display_name)
    site_sub = session.scalar(
        select(db.SiteSubsidiary).where(
            db.SiteSubsidiary.site_id == site.id, db.SiteSubsidiary.subsidiary_id == sub_id
        )
    )
    _gate(
        site_sub is not None and site_sub.is_active,
        "subsidiary is in this site's allowlist",
        "no SiteSubsidiary row" if site_sub is None else f"is_active={site_sub.is_active}",
    )

    print("\nGate 5: network role")
    role = session.get(db.NetworkRole, role_id)
    if not _gate(role is not None, "role exists", role_id):
        print("        -> ORPHANED BINDING class (X1/site_policy.py case 3): this is the"
              " canary bug's root cause shape. A binding referencing this role_id will"
              " be silently dropped at policy-compile time, not reported anywhere else.")
    else:
        _gate(role.is_active, "role is active", role.display_name)
        _gate(role.subsidiary_id == sub_id, "role belongs to this subsidiary",
              f"role.subsidiary_id={role.subsidiary_id} vs cert subsidiary_id={sub_id}")

    print("\nGate 6: SiteRoleBinding")
    binding = session.scalar(
        select(db.SiteRoleBinding).where(
            db.SiteRoleBinding.site_id == site.id,
            db.SiteRoleBinding.subsidiary_id == sub_id,
            db.SiteRoleBinding.network_role_id == role_id,
        )
    )
    _gate(binding is not None, "a SiteRoleBinding exists for (site, subsidiary, role)")

    print("\nGate 7: real authorization decision (compile_site_policy + evaluate_authorization)")
    payload = site_policy.compile_site_policy(site, session, revision=1)
    decision = authorize_policy.evaluate_authorization(subject_str, payload, expected_site_id=site.id)
    print(f"  outcome: {decision.outcome.upper()}")
    print(f"  reason:  {decision.reason}")
    if decision.outcome == "accept":
        print(f"  vlan:    {decision.vlan_id} ({decision.vlan_type})")

    print()
    return 0 if decision.outcome == "accept" else 2


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 1
    serial, site_ref = sys.argv[1], sys.argv[2]

    settings = load_settings()
    app = create_app(settings)
    session = app.state.get_db_session()
    return explain(session, settings.pki_path, serial, site_ref)


if __name__ == "__main__":
    sys.exit(main())
