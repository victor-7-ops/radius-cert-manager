"""X7 (Round 10, 2026-12-09): audited replacement for the raw DB write
used on 2026-12-08 to clear a site's canary_cert_id / revoked_canary_cert_id
before letting scripts/issue_canary_cert.py reissue it. That raw write
bypassed the audit trail this system exists to provide, and (because it
nulled the field directly instead of going through cert_service) left
the old canary cert un-revoked and un-superseded -- exactly the "old and
new coexist, revoking the old is a separate deliberate admin action"
gap that was found and cleaned up by hand that same session.

This script does both steps as one audited operation: revokes the
site's current canary cert (if any) via cert_service.revoke, regenerates
+ pushes the CRL so the revocation actually takes effect, clears the
site's canary_cert_id/revoked_canary_cert_id field, and writes an audit
log entry naming the old and new serials -- then scripts/issue_canary_cert.py
can issue the replacement normally (it refuses to run over a still-set
field, by design; this script is what makes the field legitimately
clearable again).

Usage:
    python -m scripts.reissue_canary_cert <site_radius_cn> [--revoked] --actor <name> --reason "<why>"
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import select

from app import cert_service, db
from app.config import load_settings
from app.main import create_app


def main() -> int:
    argv = sys.argv[1:]
    revoked = "--revoked" in argv
    argv = [a for a in argv if a != "--revoked"]

    actor = None
    reason = None
    positional = []
    i = 0
    while i < len(argv):
        if argv[i] == "--actor" and i + 1 < len(argv):
            actor = argv[i + 1]
            i += 2
        elif argv[i] == "--reason" and i + 1 < len(argv):
            reason = argv[i + 1]
            i += 2
        else:
            positional.append(argv[i])
            i += 1

    if len(positional) != 1 or not actor or not reason:
        print(__doc__)
        return 1
    radius_cn = positional[0]

    settings = load_settings()
    app = create_app(settings)
    session = app.state.get_db_session()

    site = session.scalar(select(db.Site).where(db.Site.radius_cn == radius_cn))
    if site is None:
        print(f"no site with radius_cn={radius_cn!r}")
        return 1

    field = "revoked_canary_cert_id" if revoked else "canary_cert_id"
    old_cert_id = getattr(site, field)
    if not old_cert_id:
        print(f"{radius_cn}.{field} is already unset -- nothing to clear. "
              f"Run scripts.issue_canary_cert directly.")
        return 0

    old_cert = session.get(db.Certificate, old_cert_id)
    if old_cert is None:
        print(f"WARNING: {field}={old_cert_id!r} points at no existing Certificate row "
              f"(orphaned reference) -- clearing the field without a revoke, nothing to revoke.")
    elif old_cert.status == db.CertStatus.active:
        cert_service.revoke(
            session, settings.pki_path, old_cert.serial,
            reason=f"superseded by canary reissue: {reason}", actor=actor,
        )
        app.state.regenerate_and_push_crl(background=False)
        print(f"revoked old canary cert serial={old_cert.serial} and pushed CRL")
    else:
        print(f"old canary cert serial={old_cert.serial} already status={old_cert.status.value} -- not re-revoking")

    setattr(site, field, None)
    db.audit(
        session, actor=actor, action="canary.clear_for_reissue",
        target=radius_cn, site_id=site.id,
        detail=f"cleared {field} (was certificate id {old_cert_id}); reason: {reason}",
    )
    session.commit()

    print(f"cleared {radius_cn}.{field}. Now run:")
    print(f"  python -m scripts.issue_canary_cert {radius_cn} <subsidiary_code> <network_role_code>"
          + (" --revoked" if revoked else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
