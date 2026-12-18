"""SQLAlchemy models and queries.

SQLite is a queryable index over the PKI, not the source of truth for
certificate material (handoff §5.2). "Expired" is computed at query time
from expires_at, never stored as a status.
"""

from __future__ import annotations

import datetime
import enum
import hashlib
import threading
import uuid

from sqlalchemy import (
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
    create_engine,
    event,
    select,
    text,
    update,
)
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    mapped_column,
    relationship,
    sessionmaker,
)


class Base(DeclarativeBase):
    pass


class CertStatus(str, enum.Enum):
    active = "active"
    suspended = "suspended"
    revoked = "revoked"


class AdminRole(str, enum.Enum):
    admin = "admin"
    super_admin = "super_admin"
    viewer = "viewer"
    subsidiary_super_admin = "subsidiary_super_admin"
    # Read-only (HANDOFF-COMPLIANCE.md §3): can see the cert list, detail
    # pages, activity log and dashboard, same as `admin` — but every
    # mutating route, plus bundle download and export, rejects it with
    # 403 (auth.require_write). subsidiary_scope applies to it exactly
    # as it does to `admin`.


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _aware(dt: datetime.datetime) -> datetime.datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=datetime.timezone.utc)
    return dt


def _uuid() -> str:
    return str(uuid.uuid4())


class Certificate(Base):
    __tablename__ = "certificates"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    cn: Mapped[str] = mapped_column(String, index=True)
    serial: Mapped[str] = mapped_column(String, unique=True, index=True)
    issued_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True))
    status: Mapped[CertStatus] = mapped_column(
        Enum(CertStatus), default=CertStatus.active, index=True
    )
    reason: Mapped[str | None] = mapped_column(String, nullable=True)
    status_changed_at: Mapped[datetime.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    issued_by: Mapped[str] = mapped_column(String)
    status_changed_by: Mapped[str | None] = mapped_column(String, nullable=True)
    supersedes_id: Mapped[str | None] = mapped_column(
        String, ForeignKey("certificates.id"), nullable=True
    )
    request_id: Mapped[str] = mapped_column(String, unique=True, index=True)
    note: Mapped[str | None] = mapped_column(String, nullable=True)
    batch_id: Mapped[str | None] = mapped_column(String, nullable=True, index=True)

    # Device/owner tracking, so a cert maps back to a real device and
    # person, not just an opaque CN — the CN is often a hostname, which
    # doesn't tell you who to call when a laptop goes missing.
    employee_name: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    employee_key: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    # Normalized (casefold, collapsed whitespace) form of employee_name —
    # app.validation.normalize_employee_key() — derived on every write,
    # never entered directly (HANDOFF-LIFECYCLE.md §1.1). employee_name
    # is free text and the display value; this is what offboarding's
    # revoke-all groups on, so "Juan Dela Cruz" and "juan dela cruz"
    # don't silently split into two different employees.
    device_type: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    device_model: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    device_mac: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    device_serial: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    subsidiary: Mapped[str | None] = mapped_column(String, nullable=True, index=True)

    subsidiary_id: Mapped[str | None] = mapped_column(
        String, nullable=True, index=True
    )
    department_id: Mapped[str | None] = mapped_column(
        String, nullable=True, index=True
    )
    network_role_id: Mapped[str | None] = mapped_column(
        String, nullable=True, index=True
    )
    employee_id: Mapped[str | None] = mapped_column(
        String, nullable=True, index=True
    )
    device_id: Mapped[str | None] = mapped_column(
        String, nullable=True, index=True
    )
    identity_schema_version: Mapped[int] = mapped_column(Integer, default=1)
    issuance_policy_snapshot: Mapped[str | None] = mapped_column(String, nullable=True)
    request_fingerprint: Mapped[str | None] = mapped_column(String, nullable=True, index=True)

    expiry_alert_sent_at: Mapped[datetime.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # Set once expiry_alerts has notified about this cert nearing
    # expiry, so re-checking it on every timer run or health-page load
    # (see app/expiry_alerts.py) doesn't re-alert on it every time.

    cert_type: Mapped[str] = mapped_column(String, default="client", index=True)
    # "client" (device cert, the whole app until now) or "server" (a
    # site's FreeRADIUS server cert — infrastructure, not a device).
    # Excluded from client cert lists/counts/bulk ops by default; see
    # HANDOFF-FLEET.md §3.1.

    is_canary: Mapped[bool] = mapped_column(default=False, index=True)
    # Synthetic auth probe identity (app/canary.py, handoff task O2).
    # Still cert_type="client" -- it's issued through the same signing
    # path as a real device so it carries a real OU=network_role_id --
    # but must never get swept up in a bulk/offboarding revoke, hence
    # its own flag rather than relying on employee_name alone.

    site_id: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    # Set for cert_type="server" — which site's RADIUS box this cert
    # belongs to. No FK constraint (SQLite + this project's hand-rolled
    # migrations don't enforce them elsewhere either); site.py validates
    # the relationship at the application layer instead.

    retired_at: Mapped[datetime.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    # Set via POST /certs/{serial}/retire (HANDOFF-LIFECYCLE.md §2.2) —
    # "not renewing, device retired": leaves the renewal cohort without
    # pretending the device was re-enrolled. The reason is written to the
    # audit trail (db.audit), not stored here — it belongs there, not as
    # a second free-text field to keep in sync.

    minimised_at: Mapped[datetime.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    # Set by scripts/retention.py (HANDOFF-COMPLIANCE.md §1) once the
    # personal fields below have been cleared. serial/cn/issued_at/
    # expires_at/status/subsidiary are kept — the CRL and audit trail
    # still need them, and they aren't personal data once the identifiers
    # are gone. Never set while the cert is active or still CRL-relevant.

    supersedes: Mapped["Certificate | None"] = relationship(
        remote_side=[id], back_populates="superseded_by", uselist=False
    )
    superseded_by: Mapped[list["Certificate"]] = relationship(
        back_populates="supersedes"
    )

    def is_expired(self, now: datetime.datetime | None = None) -> bool:
        now = now or _now()
        expires_at = self.expires_at
        if expires_at.tzinfo is None:
            # SQLite drops tzinfo on round-trip; treat naive values as UTC.
            expires_at = expires_at.replace(tzinfo=datetime.timezone.utc)
        return expires_at < now


class Subsidiary(Base):
    __tablename__ = "subsidiaries"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    code: Mapped[str] = mapped_column(String, unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String)
    is_active: Mapped[bool] = mapped_column(default=True, index=True)
    created_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now
    )
    updated_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )

    departments: Mapped[list["Department"]] = relationship(
        back_populates="subsidiary", cascade="all, delete-orphan"
    )
    network_roles: Mapped[list["NetworkRole"]] = relationship(
        back_populates="subsidiary", cascade="all, delete-orphan"
    )


class Department(Base):
    __tablename__ = "departments"
    __table_args__ = (
        UniqueConstraint("subsidiary_id", "code", name="uq_department_subsidiary_code"),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    subsidiary_id: Mapped[str] = mapped_column(
        String, ForeignKey("subsidiaries.id"), index=True
    )
    code: Mapped[str] = mapped_column(String, index=True)
    display_name: Mapped[str] = mapped_column(String)
    description: Mapped[str | None] = mapped_column(String, nullable=True)
    is_active: Mapped[bool] = mapped_column(default=True, index=True)
    created_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now
    )
    updated_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )

    subsidiary: Mapped["Subsidiary"] = relationship(back_populates="departments")


class NetworkRole(Base):
    __tablename__ = "network_roles"
    __table_args__ = (
        UniqueConstraint("subsidiary_id", "code", name="uq_network_role_subsidiary_code"),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    subsidiary_id: Mapped[str] = mapped_column(
        String, ForeignKey("subsidiaries.id"), index=True
    )
    code: Mapped[str] = mapped_column(String, index=True)
    display_name: Mapped[str] = mapped_column(String)
    description: Mapped[str | None] = mapped_column(String, nullable=True)
    is_active: Mapped[bool] = mapped_column(default=True, index=True)
    is_privileged: Mapped[bool] = mapped_column(default=False)
    # Fallback role for a department with zero DepartmentRole mappings
    # (deploy/TENANT-AND-VLAN-PLAN.md §5) -- a new hire in a department
    # that doesn't exist yet otherwise gets no role, no OU, and
    # authorize_policy.py rejects the cert, which presents as a Wi-Fi
    # fault (lost a day to this shape of problem, 29 Oct 2026). At most
    # one role per subsidiary should carry this; nothing in the schema
    # enforces that today, it's an admin-UI convention.
    is_default_fallback: Mapped[bool] = mapped_column(default=False, index=True)
    # S2/R3: overrides config.client_cert_days for certs issued under this
    # role (e.g. a contractor role's shorter validity). None = use the
    # global default. Read at issuance; see app/routes/web_certs.py.
    default_cert_days: Mapped[int | None] = mapped_column(nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now
    )
    updated_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )

    subsidiary: Mapped["Subsidiary"] = relationship(back_populates="network_roles")


class DepartmentRole(Base):
    __tablename__ = "department_roles"
    __table_args__ = (
        UniqueConstraint("department_id", "network_role_id", name="uq_department_network_role"),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    department_id: Mapped[str] = mapped_column(
        String, ForeignKey("departments.id"), index=True
    )
    network_role_id: Mapped[str] = mapped_column(
        String, ForeignKey("network_roles.id"), index=True
    )
    created_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now
    )


class AdminRoleGrant(Base):
    __tablename__ = "admin_role_grants"
    __table_args__ = (
        UniqueConstraint("admin_id", "network_role_id", name="uq_admin_network_role_grant"),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    admin_id: Mapped[str] = mapped_column(
        String, ForeignKey("admins.id"), index=True
    )
    network_role_id: Mapped[str] = mapped_column(
        String, ForeignKey("network_roles.id"), index=True
    )
    granted_by: Mapped[str] = mapped_column(String)
    granted_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now
    )


class SiteSubsidiary(Base):
    __tablename__ = "site_subsidiaries"
    __table_args__ = (
        UniqueConstraint("site_id", "subsidiary_id", name="uq_site_subsidiary"),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    site_id: Mapped[str] = mapped_column(
        String, ForeignKey("sites.id"), index=True
    )
    subsidiary_id: Mapped[str] = mapped_column(
        String, ForeignKey("subsidiaries.id"), index=True
    )
    is_active: Mapped[bool] = mapped_column(default=True, index=True)
    created_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now
    )


class SiteRoleBinding(Base):
    __tablename__ = "site_role_bindings"
    __table_args__ = (
        UniqueConstraint("site_id", "subsidiary_id", "network_role_id", name="uq_site_role_binding"),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    site_id: Mapped[str] = mapped_column(
        String, ForeignKey("sites.id"), index=True
    )
    subsidiary_id: Mapped[str] = mapped_column(
        String, ForeignKey("subsidiaries.id"), index=True
    )
    network_role_id: Mapped[str] = mapped_column(
        String, ForeignKey("network_roles.id"), index=True
    )
    vlan_id: Mapped[int] = mapped_column(Integer)
    fallback_vlan_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    platform_enabled: Mapped[bool] = mapped_column(default=True, index=True)
    tenant_enabled: Mapped[bool] = mapped_column(default=True, index=True)
    config_revision: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now
    )
    updated_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )


class SitePolicyRevision(Base):
    __tablename__ = "site_policy_revisions"
    __table_args__ = (
        UniqueConstraint("site_id", "revision", name="uq_site_policy_revision"),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    site_id: Mapped[str] = mapped_column(
        String, ForeignKey("sites.id"), index=True
    )
    revision: Mapped[int] = mapped_column(Integer, index=True)
    payload_json: Mapped[str] = mapped_column(String)
    payload_hash: Mapped[str] = mapped_column(String)
    signature: Mapped[str] = mapped_column(String)
    signing_key_id: Mapped[str] = mapped_column(String, default="default")
    issued_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now
    )
    expires_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), index=True
    )
    actor: Mapped[str] = mapped_column(String)


class SitePolicyAck(Base):
    __tablename__ = "site_policy_acks"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    site_id: Mapped[str] = mapped_column(
        String, ForeignKey("sites.id"), index=True
    )
    revision: Mapped[int] = mapped_column(Integer, index=True)
    payload_hash: Mapped[str | None] = mapped_column(String, nullable=True)
    installed_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now
    )
    success: Mapped[bool] = mapped_column(default=True, index=True)
    detail: Mapped[str | None] = mapped_column(String, nullable=True)


class Employee(Base):
    __tablename__ = "employees"
    __table_args__ = (
        UniqueConstraint("subsidiary_id", "employee_number", name="uq_employee_subsidiary_number"),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    subsidiary_id: Mapped[str] = mapped_column(
        String, ForeignKey("subsidiaries.id"), index=True
    )
    employee_number: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    display_name: Mapped[str] = mapped_column(String, index=True)
    department_id: Mapped[str] = mapped_column(
        String, ForeignKey("departments.id"), index=True
    )
    # Payroll employer (Topline Business, Light Fuels, ...), separate from
    # subsidiary_id -- a Subsidiary here is a network tenant at an office,
    # not a legal entity, so 11 employers share one "topline" tenant
    # (deploy/TENANT-AND-VLAN-PLAN.md §1). Without this, "which Light
    # Fuels staff hold certificates?" is unanswerable once they're all
    # filed under one tenant.
    legal_entity: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    # W3 self-service enrollment (Round 16): nullable, not every employee has
    # one on file yet. enroll-batch skips anyone without it.
    email: Mapped[str | None] = mapped_column(String, nullable=True)
    status: Mapped[str] = mapped_column(String, default="active", index=True)  # active, offboarding, offboarded
    created_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now
    )
    updated_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )

    devices: Mapped[list["Device"]] = relationship(
        back_populates="employee", cascade="all, delete-orphan"
    )


class EnrollmentToken(Base):
    """W3 self-service enrollment (Round 16): a single-use, time-limited
    gate in front of the existing QR/install flow (app/routes/web_certs.py).
    A clicked link proves control of a mailbox and nothing more -- see
    deploy/W3-SELF-SERVICE-ENROLLMENT-DESIGN.md's identity-assurance note
    and GET /enroll/{token}'s own docstring. token_hash is a SHA-256
    digest, not Site.auth_token_hash's bcrypt -- see
    _enrollment_token_lookup_hash for why."""

    __tablename__ = "enrollment_tokens"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    token_hash: Mapped[str] = mapped_column(String, index=True)
    employee_id: Mapped[str] = mapped_column(String, ForeignKey("employees.id"), index=True)
    cert_serial: Mapped[str] = mapped_column(String, index=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    expires_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True))
    sent_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    opened_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    consumed_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class EnrollmentAttempt(Base):
    """Every GET /enroll/{token} hit, including reused/expired/revoked ones
    (W3 design: "every attempt...logged"). Kept separate from EnrollmentToken
    so a flood of reuse attempts against one token never mutates the token
    row itself."""

    __tablename__ = "enrollment_attempts"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    token_hash: Mapped[str] = mapped_column(String, index=True)
    outcome: Mapped[str] = mapped_column(String)  # ok, not_found, expired, revoked, consumed, cert_revoked
    ip_address: Mapped[str | None] = mapped_column(String, nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=_now)


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    subsidiary_id: Mapped[str] = mapped_column(
        String, ForeignKey("subsidiaries.id"), index=True
    )
    employee_id: Mapped[str] = mapped_column(
        String, ForeignKey("employees.id"), index=True
    )
    display_name: Mapped[str] = mapped_column(String, index=True)
    device_type: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    device_model: Mapped[str | None] = mapped_column(String, nullable=True)
    asset_tag: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    serial_number: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    mac_address: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    department_id: Mapped[str] = mapped_column(
        String, ForeignKey("departments.id"), index=True
    )
    network_role_id: Mapped[str] = mapped_column(
        String, ForeignKey("network_roles.id"), index=True
    )
    status: Mapped[str] = mapped_column(String, default="active", index=True)  # active, lost, retired
    created_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now
    )
    updated_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )

    employee: Mapped["Employee"] = relationship(back_populates="devices")


class OffboardingOperation(Base):
    __tablename__ = "offboarding_operations"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    subsidiary_id: Mapped[str] = mapped_column(
        String, ForeignKey("subsidiaries.id"), index=True
    )
    employee_id: Mapped[str] = mapped_column(
        String, ForeignKey("employees.id"), index=True
    )
    requested_by: Mapped[str] = mapped_column(String, index=True)
    reason: Mapped[str] = mapped_column(String)
    status: Mapped[str] = mapped_column(String, default="pending", index=True)  # pending, in_progress, completed, failed
    target_serials_json: Mapped[str] = mapped_column(String, default="[]")
    revoked_serials_json: Mapped[str] = mapped_column(String, default="[]")
    crl_published_at: Mapped[datetime.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    error_detail: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now
    )
    updated_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )


class Admin(Base):
    __tablename__ = "admins"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    username: Mapped[str] = mapped_column(String, unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String)
    role: Mapped[AdminRole] = mapped_column(Enum(AdminRole))
    is_active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now
    )
    created_by: Mapped[str | None] = mapped_column(String, nullable=True)
    token_version: Mapped[int] = mapped_column(Integer, default=0)
    must_change_password: Mapped[bool] = mapped_column(default=False)
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    subsidiary_scope: Mapped[str | None] = mapped_column(String, nullable=True)
    # None/blank = unrestricted (sees every subsidiary, same as today).
    # Set = this admin can only see/manage certs for that one company —
    # scoping is a role, so a super_admin should generally stay
    # unscoped; the UI doesn't prevent scoping one, but it isn't the
    # intended use.


class AdminSession(Base):
    """One row per issued session cookie — lets an admin see (and end)
    their own active sessions individually, rather than the previous
    all-or-nothing token_version bump. token_version is still checked
    too (belt and suspenders): bump_token_version revokes every row here
    for that admin, so a deactivation/reset/force-logout still can't be
    outrun by a session row that somehow survives."""

    __tablename__ = "admin_sessions"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    admin_id: Mapped[str] = mapped_column(String, index=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_seen_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    user_agent: Mapped[str | None] = mapped_column(String, nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String, nullable=True)
    revoked_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Site(Base):
    """A remote FreeRADIUS site (HANDOFF-FLEET.md §4.1). Pulls the CRL and
    renews its own server cert via app/routes/site.py; never pushed to,
    never trusted with the admin session cookie."""

    __tablename__ = "sites"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String, index=True)
    subsidiary: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    radius_cn: Mapped[str] = mapped_column(String, unique=True, index=True)
    address: Mapped[str | None] = mapped_column(String, nullable=True)
    auth_token_hash: Mapped[str] = mapped_column(String)
    # X4: every creation path now passes this explicitly (derived from
    # settings.crl_validity_days). This default is only a fallback for an
    # ORM-level insert that doesn't, and must stay equal to
    # Settings.crl_validity_days's own default (app/config.py) -- see
    # app/site_service.py's matching default and
    # tests/test_config_db_defaults_agree.py.
    crl_validity_days: Mapped[int] = mapped_column(Integer, default=7)
    checkin_interval_seconds: Mapped[int] = mapped_column(Integer, default=3600)
    last_seen_at: Mapped[datetime.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_reported_crl_sha256: Mapped[str | None] = mapped_column(String, nullable=True)
    last_reported_freeradius_ok: Mapped[bool | None] = mapped_column(nullable=True)
    server_cert_id: Mapped[str | None] = mapped_column(String, nullable=True)
    agent_version: Mapped[str | None] = mapped_column(String, nullable=True)
    is_active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now
    )
    notes: Mapped[str | None] = mapped_column(String, nullable=True)
    # Property of the site's physical network, not of any one
    # subsidiary/role binding: some sites are only router + FreeRADIUS +
    # AP, with no managed/L3 switch to honor an 802.1Q trunk. Default True
    # so existing sites keep behaving as they do today; flip off per-site
    # for authenticate-only deployments (deploy/radius/authorize_policy.py
    # skips VLAN assignment entirely when this is False, regardless of
    # what vlan_id a matched SiteRoleBinding carries).
    vlan_segmentation_enabled: Mapped[bool] = mapped_column(default=True)

    # The AP(s) at this physical site may broadcast under a name that
    # differs from other sites (multi-site production, not the single
    # test rig this started on -- see STAGING-READINESS.md). NULL falls
    # back to the global Settings.wifi_ssid default.
    wifi_ssid: Mapped[str | None] = mapped_column(String, nullable=True)

    last_alerted_status: Mapped[str | None] = mapped_column(String, nullable=True)
    # Edge-triggered dedup for app/fleet_watch.py (HANDOFF-FLEET.md §5.1
    # TRAP): a SILENT site must fire exactly one alert, not one per
    # scheduler run for as long as it stays SILENT. Set to the status
    # that was last alerted on; scripts/fleet_watch.py only alerts again
    # when the derived status changes.

    # Round 20 hysteresis: a status IMPROVEMENT must read clean for two
    # consecutive evaluations before it's announced (one noisy evaluation
    # mid-write must not look like a real recovery); a degradation still
    # alerts on the first observation. Counts consecutive improved-but-
    # not-yet-announced evaluations; reset to 0 on any non-improving read.
    pending_recovery_count: Mapped[int] = mapped_column(default=0)
    # JSON snapshot of the signal fields (app/fleet_watch.SIGNAL_FIELDS)
    # as of the last ANNOUNCED alert, so the next alert's message can name
    # which field(s) actually changed instead of just a status word.
    last_alerted_signals: Mapped[str | None] = mapped_column(String, nullable=True)

    # SSH push target for this site's crl.pem (app/crl_push.py), in
    # addition to the pull-based checkin loop every site already has.
    # NULL means "pull-only" -- the site waits up to
    # checkin_interval_seconds for a fresh CRL via /checkin instead of
    # getting it immediately after regeneration.
    crl_push_host: Mapped[str | None] = mapped_column(String, nullable=True)

    # Round 15 B1/B3 (W2 pull-based deploy + drift detection): what
    # scripts/release_deploy.py last installed on this box, and what
    # scripts/check_release_drift.py most recently found. release_drift_files
    # is a JSON-encoded list of repo paths, not a real list column -- this
    # mirrors how other forwarded-result fields in this model are stored.
    release_tag: Mapped[str | None] = mapped_column(String, nullable=True)
    release_commit: Mapped[str | None] = mapped_column(String, nullable=True)
    release_deployed_at: Mapped[datetime.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    release_drift_clean: Mapped[bool | None] = mapped_column(nullable=True)
    release_drift_files: Mapped[str | None] = mapped_column(String, nullable=True)
    release_drift_checked_at: Mapped[datetime.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Synthetic auth canary (app/canary.py, handoff task O2). Mirrors the
    # server_cert_id FK pattern above -- canary_cert_id is None until an
    # admin runs scripts/issue_canary_cert.py for this site, at which
    # point scripts/canary_probe.py's systemd timer starts probing it.
    # last_canary_ok is the RAW observed result (None = never probed, not
    # "critical"); fleet_health.evaluate_site folds it into SiteStatus,
    # and fleet_watch's existing last_alerted_status edge-trigger (above)
    # covers alerting a canary failure without any new dedup logic.
    canary_cert_id: Mapped[str | None] = mapped_column(String, nullable=True)
    last_canary_ok: Mapped[bool | None] = mapped_column(nullable=True)
    last_canary_checked_at: Mapped[datetime.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Revoked-cert canary (P1 acceptance test, 25 Nov 2026 -- check_crl was
    # silently broken on fr1 for an unknown period, caught only by a
    # manual test). Mirrors canary_cert_id/last_canary_ok above, but this
    # cert is revoked immediately at issuance and never meant to
    # authenticate: last_revoked_canary_ok=True means it correctly got
    # Access-Reject. True is the healthy state here, unlike the canary
    # above -- fleet_health inverts accordingly.
    revoked_canary_cert_id: Mapped[str | None] = mapped_column(String, nullable=True)
    last_revoked_canary_ok: Mapped[bool | None] = mapped_column(nullable=True)
    last_revoked_canary_checked_at: Mapped[datetime.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class AccessPoint(Base):
    """A NAS/AP client entry for one site's clients.conf (handoff task M,
    24 Nov 2026). secret_ciphertext is Fernet-encrypted via app.ap_secrets
    -- never stored or logged in plaintext. Rendered into clients.conf by
    GET /api/site/clients-conf and installed by the site-agent with the
    same restart-with-health-gate safety as the CRL/adapter installs,
    since a reload does not pick up a secret change (confirmed live on
    fr2, 23 Nov 2026 -- same failure class as the 19 Nov CRL/X509 bug)."""

    __tablename__ = "access_points"
    __table_args__ = (UniqueConstraint("site_id", "name", name="uq_access_points_site_name"),)

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    site_id: Mapped[str] = mapped_column(String, ForeignKey("sites.id"), index=True)
    name: Mapped[str] = mapped_column(String)
    ip_address: Mapped[str] = mapped_column(String)
    secret_ciphertext: Mapped[str] = mapped_column(String)
    is_active: Mapped[bool] = mapped_column(default=True)
    notes: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=_now)


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    timestamp: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, index=True
    )
    actor: Mapped[str] = mapped_column(String, index=True)
    action: Mapped[str] = mapped_column(String, index=True)
    target: Mapped[str] = mapped_column(String)
    detail: Mapped[str | None] = mapped_column(String, nullable=True)

    subsidiary: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    site_id: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    minimised_at: Mapped[datetime.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    # Set by scripts/retention.py once `detail` has been cleared under
    # audit_retention_days (HANDOFF-COMPLIANCE.md §1). `actor`, `action`,
    # `target`, `timestamp`, `subsidiary`, `site_id` are kept — they're
    # what the audit trail itself needs. The row recording a retention run
    # is never itself minimised by that same run.
    # HANDOFF-FLEET.md §8.3: populated on write where the calling code
    # already knows it (a cert's subsidiary, a site's id/subsidiary).
    # Rows written before this column existed are backfilled once at
    # startup — see backfill_audit_log_subsidiary() — by joining target
    # (a cert's CN for cert-related actions) back to certificates.subsidiary.
    # NULL stays NULL for actions with no subsidiary dimension at all
    # (admin management, global CRL push) or where the target CN no
    # longer matches any certificate (e.g. it was later overwritten by a
    # same-CN reissue chain with a different subsidiary — ambiguous,
    # left alone rather than guessed).


class ScheduledJobRun(Base):
    """Round 11 Y1 (2026-12-10): last-run telemetry for the systemd timer
    jobs in deploy/. One row per job, upserted -- this answers "when did
    this last run and did it succeed", not a history log. A job with NO
    row here is the failure this exists to catch: a timer that was never
    enabled looks identical to one that's never been checked, so the
    Health page must treat a missing row as "never run", not as blank.
    See record_job_run() and app/job_health.py's interval registry."""

    __tablename__ = "scheduled_job_runs"

    name: Mapped[str] = mapped_column(String, primary_key=True)
    last_run_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True))
    last_success: Mapped[bool] = mapped_column(Boolean)


def record_job_run(session: Session, name: str, success: bool, now: datetime.datetime | None = None) -> None:
    """Stamps a scheduled job's completion. Callable with a plain Session,
    not app.state, because the eleven deploy/ timer scripts reach a
    Session two different ways (app.state.get_db_session() for the
    create_app()-based ones, a raw make_engine/make_session_factory for
    scripts/refresh_site_policy.py) and this needs to work for both."""
    now = now or _now()
    row = session.get(ScheduledJobRun, name)
    if row is None:
        row = ScheduledJobRun(name=name)
        session.add(row)
    row.last_run_at = now
    row.last_success = success
    session.commit()


class MigrationFlag(Base):
    """One-shot migration markers (HANDOFF-COMPLIANCE.md §6) — a step that
    should run once ever, not on every boot, records its name here after
    it runs. To force a deliberate re-run, delete the row (or the whole
    table; init_db recreates it) and restart."""

    __tablename__ = "migration_flags"

    name: Mapped[str] = mapped_column(String, primary_key=True)
    ran_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=_now)


def make_engine(db_path: str):
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=5000")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    return engine


def make_session_factory(engine) -> sessionmaker:
    return sessionmaker(bind=engine, expire_on_commit=False)


# (new_column_name, SQL type) — appended here as the schema grows,
# since this project has no migration framework. init_db() adds any
# missing column to an existing table on startup; it never removes or
# renames one, so it's safe to run against a live DB every boot.
_CERTIFICATE_COLUMN_MIGRATIONS = [
    ("employee_name", "VARCHAR"),
    ("device_type", "VARCHAR"),
    ("device_model", "VARCHAR"),
    ("device_mac", "VARCHAR"),
    ("device_serial", "VARCHAR"),
    ("subsidiary", "VARCHAR"),
    ("expiry_alert_sent_at", "DATETIME"),
    ("cert_type", "VARCHAR DEFAULT 'client'"),
    ("site_id", "VARCHAR"),
    ("minimised_at", "DATETIME"),
    ("employee_key", "VARCHAR"),
    ("retired_at", "DATETIME"),
    ("subsidiary_id", "VARCHAR"),
    ("department_id", "VARCHAR"),
    ("network_role_id", "VARCHAR"),
    ("employee_id", "VARCHAR"),
    ("device_id", "VARCHAR"),
    ("identity_schema_version", "INTEGER DEFAULT 1"),
    ("issuance_policy_snapshot", "TEXT"),
    ("request_fingerprint", "VARCHAR"),
    ("is_canary", "BOOLEAN DEFAULT 0"),
]

DEVICE_TYPES = ["Laptop", "Phone", "Tablet", "Desktop", "Other"]

# Deprecated: this used to be the only source of subsidiary names for the
# legacy free-text issue form, site creation, and bulk CSV import. Prefer
# active_subsidiary_names(session) below, which reads the real
# Subsidiary table (app/routes/web_subsidiaries.py) -- a deleted
# subsidiary disappears from every dropdown immediately instead of
# lingering here forever. Kept only as the final fallback in
# active_subsidiary_names when the table is empty, and because
# SUBSIDIARY_COLORS below still keys off these exact display strings for
# the handful of certs/sites that predate the real table.
SUBSIDIARIES = [
    "Lezzgo Boracay",
    "Lezzgo Cebu",
    "Topline Business Development Corporation",
    "Light Fuels Corporation",
    "Commercial Fuel Trade",
    "Bay Mall",
    "BMEAD",
    "Others",
]


def active_subsidiary_names(session) -> list[str]:
    """Live dropdown source for the legacy free-text subsidiary fields
    (Certificate.subsidiary, Site.subsidiary, Admin.subsidiary_scope,
    bulk CSV import) -- the real Subsidiary table, not a hardcoded list.
    Falls back to the old hardcoded list only if the table is somehow
    empty (fresh DB mid-migration), so a dropdown is never blank."""
    names = [
        s.display_name
        for s in session.scalars(
            select(Subsidiary).where(Subsidiary.is_active.is_(True)).order_by(Subsidiary.display_name)
        ).all()
    ]
    return names or list(SUBSIDIARIES)

# Fixed (not hashed) colorway per subsidiary, so the same company always
# reads the same color across the dashboard chart, list chips, and detail
# page — a hash-based color risks two companies landing on the same hue.
SUBSIDIARY_COLORS = {
    "Lezzgo Boracay": "#0ea5e9",
    "Lezzgo Cebu": "#06b6d4",
    "Topline Business Development Corporation": "#1e3a8a",
    "Light Fuels Corporation": "#f59e0b",
    "Commercial Fuel Trade": "#ea580c",
    "Bay Mall": "#8b5cf6",
    "BMEAD": "#ec4899",
    "Others": "#64748b",
}
SUBSIDIARY_COLOR_UNASSIGNED = "#cbd5e1"


def subsidiary_color(name: str | None) -> str:
    if not name:
        return SUBSIDIARY_COLOR_UNASSIGNED
    return SUBSIDIARY_COLORS.get(name, SUBSIDIARY_COLOR_UNASSIGNED)


_ADMIN_COLUMN_MIGRATIONS = [
    ("subsidiary_scope", "VARCHAR"),
]

_SITE_COLUMN_MIGRATIONS = [
    ("last_alerted_status", "VARCHAR"),
    ("vlan_segmentation_enabled", "BOOLEAN DEFAULT 1"),
    ("wifi_ssid", "VARCHAR"),
    ("crl_push_host", "VARCHAR"),
    ("canary_cert_id", "VARCHAR"),
    ("last_canary_ok", "BOOLEAN"),
    ("last_canary_checked_at", "DATETIME"),
    ("revoked_canary_cert_id", "VARCHAR"),
    ("last_revoked_canary_ok", "BOOLEAN"),
    ("last_revoked_canary_checked_at", "DATETIME"),
    # Round 15 B1/B3: release identity + drift, forwarded via checkin the
    # same way restore_check_result and timer_audit are (app/routes/site.py).
    ("release_tag", "VARCHAR"),
    ("release_commit", "VARCHAR"),
    ("release_deployed_at", "DATETIME"),
    ("release_drift_clean", "BOOLEAN"),
    ("release_drift_files", "VARCHAR"),
    ("release_drift_checked_at", "DATETIME"),
    ("pending_recovery_count", "INTEGER DEFAULT 0"),
    ("last_alerted_signals", "VARCHAR"),
]

_AUDIT_LOG_COLUMN_MIGRATIONS = [
    ("subsidiary", "VARCHAR"),
    ("site_id", "VARCHAR"),
    ("minimised_at", "DATETIME"),
]

_CRL_STATE_COLUMN_MIGRATIONS = [
    ("current_sha256", "VARCHAR"),
]

_EMPLOYEE_COLUMN_MIGRATIONS = [
    ("legal_entity", "VARCHAR"),
    ("email", "VARCHAR"),
]

_NETWORK_ROLE_COLUMN_MIGRATIONS = [
    ("is_default_fallback", "BOOLEAN DEFAULT 0"),
    ("default_cert_days", "INTEGER"),
]

_DEPARTMENT_COLUMN_MIGRATIONS = [
    ("description", "VARCHAR"),
]


def _migrate_columns(engine, table: str, migrations: list[tuple[str, str]]) -> None:
    with engine.begin() as conn:
        existing = {row[1] for row in conn.execute(text(f"PRAGMA table_info({table})"))}
        if not existing:
            return  # table doesn't exist yet — create_all will make it with all columns
        for column_name, sql_type in migrations:
            if column_name not in existing:
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {column_name} {sql_type}"))


def init_db(engine) -> None:
    Base.metadata.create_all(engine)
    _migrate_columns(engine, "certificates", _CERTIFICATE_COLUMN_MIGRATIONS)
    _migrate_columns(engine, "admins", _ADMIN_COLUMN_MIGRATIONS)
    _migrate_columns(engine, "sites", _SITE_COLUMN_MIGRATIONS)
    _migrate_columns(engine, "audit_log", _AUDIT_LOG_COLUMN_MIGRATIONS)
    _migrate_columns(engine, "crl_state", _CRL_STATE_COLUMN_MIGRATIONS)
    _migrate_columns(engine, "employees", _EMPLOYEE_COLUMN_MIGRATIONS)
    _migrate_columns(engine, "network_roles", _NETWORK_ROLE_COLUMN_MIGRATIONS)
    _migrate_columns(engine, "departments", _DEPARTMENT_COLUMN_MIGRATIONS)
    run_once(engine, "audit_log_subsidiary_backfill", lambda: backfill_audit_log_subsidiary(engine))
    run_once(engine, "certificate_employee_key_backfill", lambda: backfill_employee_key(engine))
    from app.network_migrations import run_network_migrations
    run_network_migrations(engine)


def run_once(engine, name: str, fn) -> bool:
    """Runs fn() and records `name` as done, unless it already is. Used to
    guard a startup migration step that scans a table (like the audit-log
    subsidiary backfill below) behind a flag instead of re-scanning every
    boot forever (HANDOFF-COMPLIANCE.md §6). Returns True if fn() ran."""
    with Session(engine) as session:
        if session.get(MigrationFlag, name) is not None:
            return False
        fn()
        session.add(MigrationFlag(name=name))
        session.commit()
        return True


def backfill_stale_crl_validity_days(engine, correct_value: int) -> int:
    """X4: Site.crl_validity_days used to default to 30 while the CRL
    itself is actually generated with settings.crl_validity_days (default
    7) -- every site created without that value explicitly passed (every
    path except the bootstrap site) was born warning at a threshold its
    own CRL can never satisfy. One-time: resets every row still holding
    the old stale literal 30 to the real current setting. Call via
    run_once so a later admin who deliberately sets a site to 30 isn't
    overwritten on the next boot."""
    with Session(engine) as session:
        stale = session.scalars(select(Site).where(Site.crl_validity_days == 30)).all()
        for site in stale:
            site.crl_validity_days = correct_value
        session.commit()
        return len(stale)


def backfill_audit_log_subsidiary(engine) -> int:
    """HANDOFF-FLEET.md §8.3: for rows written before AuditLog.subsidiary
    existed, derive it from the target certificate's CN where possible.
    Idempotent (only touches subsidiary IS NULL rows). init_db() runs this
    exactly once (via run_once/MigrationFlag, HANDOFF-COMPLIANCE.md §6)
    rather than scanning the whole audit_log table on every boot forever;
    call it directly (as this function, or via scripts/rerun_audit_backfill.py)
    to deliberately re-run it — e.g. after correcting a certificate's
    subsidiary that audit rows should now pick up.
    Returns the number of rows updated."""
    with Session(engine) as session:
        cn_to_subsidiary = dict(
            session.execute(
                select(Certificate.cn, Certificate.subsidiary).where(
                    Certificate.subsidiary.is_not(None)
                )
            ).all()
        )
        if not cn_to_subsidiary:
            return 0

        rows = session.scalars(
            select(AuditLog).where(AuditLog.subsidiary.is_(None))
        ).all()
        updated = 0
        for row in rows:
            subsidiary = cn_to_subsidiary.get(row.target)
            if subsidiary is not None:
                row.subsidiary = subsidiary
                updated += 1
        if updated:
            session.commit()
        return updated


def backfill_employee_key(engine) -> int:
    """HANDOFF-LIFECYCLE.md §1.1: for rows written before employee_key
    existed, derive it from employee_name. Idempotent (only touches
    employee_key IS NULL rows). init_db() runs this exactly once (via
    run_once/MigrationFlag); call it directly to deliberately re-run it
    after a bulk correction to employee_name. Returns the number of rows
    updated."""
    from app.validation import normalize_employee_key

    with Session(engine) as session:
        rows = session.scalars(
            select(Certificate).where(
                Certificate.employee_key.is_(None), Certificate.employee_name.is_not(None)
            )
        ).all()
        updated = 0
        for row in rows:
            key = normalize_employee_key(row.employee_name)
            if key is not None:
                row.employee_key = key
                updated += 1
        if updated:
            session.commit()
        return updated


def audit(
    session: Session,
    actor: str,
    action: str,
    target: str,
    detail: str | None = None,
    subsidiary: str | None = None,
    site_id: str | None = None,
) -> None:
    session.add(
        AuditLog(
            actor=actor, action=action, target=target, detail=detail,
            subsidiary=subsidiary, site_id=site_id,
        )
    )


# W3 self-service enrollment (Round 16).

ENROLLMENT_TOKEN_EXPIRES_DAYS = 7


def _enrollment_token_lookup_hash(token: str) -> str:
    """SHA-256, not a password hasher: the token itself is a 32-byte
    secrets.token_urlsafe value, already far higher entropy than bcrypt's
    stretching exists to defend against. A plain digest is indexable --
    find_enrollment_token below does an equality lookup instead of
    bcrypt-verifying every row in the table on every click."""
    return hashlib.sha256(token.encode()).hexdigest()


def create_enrollment_token(
    session: Session, employee_id: str, cert_serial: str, expires_in: datetime.timedelta | None = None,
) -> str:
    """Returns the plaintext token -- shown/sent once, never stored.

    expires_in overrides the default multi-day email-link lifetime --
    used for the Topline Connect app handoff link (Round 19), which is
    minted fresh each time the guided Android page renders rather than
    carrying the original (already-consumed) email token forward."""
    import secrets as _secrets

    token = _secrets.token_urlsafe(32)
    record = EnrollmentToken(
        token_hash=_enrollment_token_lookup_hash(token),
        employee_id=employee_id,
        cert_serial=cert_serial,
        expires_at=_now() + (expires_in or datetime.timedelta(days=ENROLLMENT_TOKEN_EXPIRES_DAYS)),
    )
    session.add(record)
    session.commit()
    return token


def find_enrollment_token(session: Session, candidate: str) -> EnrollmentToken | None:
    """Indexed equality lookup on token_hash's SHA-256 digest -- O(1), not
    a scan. Matches any row regardless of its validity (not just valid
    ones) so the caller can distinguish not_found from
    expired/revoked/consumed."""
    return session.scalar(
        select(EnrollmentToken).where(EnrollmentToken.token_hash == _enrollment_token_lookup_hash(candidate))
    )


def try_consume_enrollment_token(session: Session, token_id: str) -> bool:
    """Atomic check-and-set: the WHERE clause re-checks every validity
    condition inside the single UPDATE, so two concurrent requests for the
    same token can never both succeed (design: "not a read followed by a
    write")."""
    now = _now()
    result = session.execute(
        update(EnrollmentToken)
        .where(
            EnrollmentToken.id == token_id,
            EnrollmentToken.consumed_at.is_(None),
            EnrollmentToken.revoked_at.is_(None),
            EnrollmentToken.expires_at > now,
        )
        .values(consumed_at=now)
        .execution_options(synchronize_session=False)
    )
    session.commit()
    return result.rowcount == 1


def mark_enrollment_token_opened(session: Session, token_id: str) -> None:
    session.execute(
        update(EnrollmentToken)
        .where(EnrollmentToken.id == token_id, EnrollmentToken.opened_at.is_(None))
        .values(opened_at=_now())
        .execution_options(synchronize_session=False)
    )
    session.commit()


def revoke_active_enrollment_tokens_for_employee(session: Session, employee_id: str) -> None:
    """Used by resend -- the previous token must stop working once a new
    one is issued, or an old email link stays live indefinitely."""
    session.execute(
        update(EnrollmentToken)
        .where(
            EnrollmentToken.employee_id == employee_id,
            EnrollmentToken.consumed_at.is_(None),
            EnrollmentToken.revoked_at.is_(None),
        )
        .values(revoked_at=_now())
        .execution_options(synchronize_session=False)
    )
    session.commit()


_enrollment_token_locks: dict[str, threading.Lock] = {}
_enrollment_token_locks_guard = threading.Lock()


def reissue_enrollment_token(session: Session, employee_id: str, cert_serial: str) -> str:
    """revoke-then-create, atomic per employee. Two resend clicks close
    together (a double-click, or two admins acting at once) each ran their
    own revoke-then-create without this lock: neither's revoke saw the
    other's not-yet-committed insert, so both tokens ended up active at
    once -- exactly the invariant resend exists to guarantee. One lock per
    employee_id keeps unrelated employees' resends from blocking each
    other."""
    with _enrollment_token_locks_guard:
        lock = _enrollment_token_locks.setdefault(employee_id, threading.Lock())
    with lock:
        revoke_active_enrollment_tokens_for_employee(session, employee_id)
        return create_enrollment_token(session, employee_id, cert_serial)


def record_enrollment_attempt(
    session: Session,
    token_hash_for_lookup: str,
    outcome: str,
    ip_address: str | None,
    user_agent: str | None,
) -> None:
    session.add(
        EnrollmentAttempt(
            token_hash=token_hash_for_lookup, outcome=outcome,
            ip_address=ip_address, user_agent=(user_agent or "")[:500] or None,
        )
    )
    session.commit()
