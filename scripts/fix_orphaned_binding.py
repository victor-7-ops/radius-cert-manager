"""X7 (Round 10, 2026-12-09): audited replacement for the raw DB UPDATE
used on 2026-12-08 to repoint a SiteRoleBinding away from a
network_role_id with no matching NetworkRole row (the canary bug's root
cause -- app/site_policy.py drops any such binding silently; see X1).
That raw write bypassed the audit trail.

Use scripts/explain_cert_decision.py or the Health page banner (X1) to
find the orphaned binding's (site_id, subsidiary_id, network_role_id)
first. This script repoints it to a real role under the same
subsidiary, or deletes it outright if --delete is given (an orphaned
binding dropped at policy-compile time anyway has no effect until
fixed, so deleting it is not a cert "delete route" -- X7 explicitly
keeps that one absent).

Usage:
    python -m scripts.fix_orphaned_binding <site_radius_cn> <old_role_id> \\
        --new-role-code <code> --actor <name> --reason "<why>"
    python -m scripts.fix_orphaned_binding <site_radius_cn> <old_role_id> \\
        --delete --actor <name> --reason "<why>"
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import select

from app import db
from app.config import load_settings
from app.main import create_app


def main() -> int:
    argv = sys.argv[1:]
    delete = "--delete" in argv
    argv = [a for a in argv if a != "--delete"]

    actor = reason = new_role_code = None
    positional = []
    i = 0
    while i < len(argv):
        if argv[i] == "--actor" and i + 1 < len(argv):
            actor = argv[i + 1]; i += 2
        elif argv[i] == "--reason" and i + 1 < len(argv):
            reason = argv[i + 1]; i += 2
        elif argv[i] == "--new-role-code" and i + 1 < len(argv):
            new_role_code = argv[i + 1]; i += 2
        else:
            positional.append(argv[i]); i += 1

    if len(positional) != 2 or not actor or not reason or (not delete and not new_role_code):
        print(__doc__)
        return 1
    radius_cn, old_role_id = positional

    settings = load_settings()
    app = create_app(settings)
    session = app.state.get_db_session()

    site = session.scalar(select(db.Site).where(db.Site.radius_cn == radius_cn))
    if site is None:
        print(f"no site with radius_cn={radius_cn!r}")
        return 1

    bindings = session.scalars(
        select(db.SiteRoleBinding).where(
            db.SiteRoleBinding.site_id == site.id,
            db.SiteRoleBinding.network_role_id == old_role_id,
        )
    ).all()
    if not bindings:
        print(f"no SiteRoleBinding on {radius_cn} references network_role_id={old_role_id!r} -- nothing to fix")
        return 0

    existing_role = session.get(db.NetworkRole, old_role_id)
    if existing_role is not None:
        print(f"WARNING: network_role_id={old_role_id!r} DOES exist "
              f"(role={existing_role.display_name!r}) -- this binding is not orphaned. "
              f"Refusing to touch a binding that isn't actually broken.")
        return 1

    if delete:
        for b in bindings:
            session.delete(b)
        db.audit(
            session, actor=actor, action="site_role_binding.delete_orphaned",
            target=radius_cn, site_id=site.id,
            detail=f"deleted {len(bindings)} binding(s) referencing nonexistent "
                    f"network_role_id={old_role_id}; reason: {reason}",
        )
        session.commit()
        print(f"deleted {len(bindings)} orphaned binding(s) from {radius_cn}")
        return 0

    for b in bindings:
        new_role = session.scalar(
            select(db.NetworkRole).where(
                db.NetworkRole.subsidiary_id == b.subsidiary_id,
                db.NetworkRole.code == new_role_code,
            )
        )
        if new_role is None:
            print(f"no network role with code={new_role_code!r} under subsidiary {b.subsidiary_id!r} "
                  f"(binding subsidiary_id={b.subsidiary_id}) -- aborting, no changes made")
            session.rollback()
            return 1
        b.network_role_id = new_role.id

    db.audit(
        session, actor=actor, action="site_role_binding.repoint_orphaned",
        target=radius_cn, site_id=site.id,
        detail=f"repointed {len(bindings)} binding(s) from nonexistent "
                f"network_role_id={old_role_id} to role code={new_role_code!r}; reason: {reason}",
    )
    session.commit()
    print(f"repointed {len(bindings)} binding(s) on {radius_cn} to role code={new_role_code!r}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
