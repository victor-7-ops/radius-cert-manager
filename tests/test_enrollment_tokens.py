"""W3 self-service enrollment (Round 16): enrollment_tokens single-use
semantics, isolated from the HTTP layer so the atomic consume path can be
exercised directly."""

from __future__ import annotations

import datetime
import threading
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from app import auth, db


@pytest.fixture
def engine(tmp_path: Path):
    e = db.make_engine(str(tmp_path / "test_enroll.db"))
    db.init_db(e)
    return e


@pytest.fixture
def session(engine):
    s = Session(engine)
    yield s
    s.close()


def _make_employee(session: Session, email: str | None = "person@topline.ph") -> db.Employee:
    sub = session.scalar(db.select(db.Subsidiary).where(db.Subsidiary.code == "lezzgo_boracay"))
    dept = db.Department(subsidiary_id=sub.id, code="ops-" + db._uuid()[:8], display_name="Ops")
    session.add(dept)
    session.flush()
    emp = db.Employee(subsidiary_id=sub.id, display_name="Test Person", department_id=dept.id, email=email)
    session.add(emp)
    session.commit()
    return emp


def _make_active_cert(session: Session, employee_id: str, serial: str = "cert-1") -> db.Certificate:
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = db.Certificate(
        serial=serial, cn="test-device", status=db.CertStatus.active,
        issued_by="admin", request_id=f"req-{serial}",
        issued_at=now, expires_at=now + datetime.timedelta(days=365),
        employee_id=employee_id,
    )
    session.add(cert)
    session.commit()
    return cert


def test_token_roundtrip_create_find_consume(session):
    emp = _make_employee(session)
    cert = _make_active_cert(session, emp.id)
    token = db.create_enrollment_token(session, emp.id, cert.serial)

    row = db.find_enrollment_token(session, token)
    assert row is not None
    assert row.employee_id == emp.id
    assert row.cert_serial == cert.serial
    assert row.consumed_at is None

    assert db.try_consume_enrollment_token(session, row.id) is True
    session.refresh(row)
    assert row.consumed_at is not None


def test_token_hashed_at_rest_plaintext_nowhere_in_db(session, tmp_path):
    emp = _make_employee(session)
    cert = _make_active_cert(session, emp.id)
    token = db.create_enrollment_token(session, emp.id, cert.serial)

    row = db.find_enrollment_token(session, token)
    assert token not in row.token_hash
    assert row.token_hash == db._enrollment_token_lookup_hash(token)


def test_already_consumed_token_cannot_be_consumed_again(session):
    emp = _make_employee(session)
    cert = _make_active_cert(session, emp.id)
    token = db.create_enrollment_token(session, emp.id, cert.serial)
    row = db.find_enrollment_token(session, token)

    assert db.try_consume_enrollment_token(session, row.id) is True
    assert db.try_consume_enrollment_token(session, row.id) is False


def test_concurrent_consume_exactly_one_succeeds(session, engine):
    emp = _make_employee(session)
    cert = _make_active_cert(session, emp.id)
    token = db.create_enrollment_token(session, emp.id, cert.serial)
    row = db.find_enrollment_token(session, token)
    token_id = row.id

    results = []
    lock = threading.Lock()

    def attempt():
        # Own Session per thread, sharing the engine -- sharing one Session
        # object across threads is unsafe even with check_same_thread=False.
        with Session(engine) as thread_session:
            result = db.try_consume_enrollment_token(thread_session, token_id)
            with lock:
                results.append(result)

    threads = [threading.Thread(target=attempt) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert sum(1 for r in results if r) == 1


def test_expired_token_cannot_be_consumed(session):
    emp = _make_employee(session)
    cert = _make_active_cert(session, emp.id)
    token = db.create_enrollment_token(session, emp.id, cert.serial)
    row = db.find_enrollment_token(session, token)
    row.expires_at = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    session.commit()

    assert db.try_consume_enrollment_token(session, row.id) is False


def test_revoked_token_cannot_be_consumed(session):
    emp = _make_employee(session)
    cert = _make_active_cert(session, emp.id)
    token = db.create_enrollment_token(session, emp.id, cert.serial)
    row = db.find_enrollment_token(session, token)
    row.revoked_at = datetime.datetime.now(datetime.timezone.utc)
    session.commit()

    assert db.try_consume_enrollment_token(session, row.id) is False


def test_resend_revokes_previous_active_token(session):
    emp = _make_employee(session)
    cert = _make_active_cert(session, emp.id)
    first = db.create_enrollment_token(session, emp.id, cert.serial)
    first_row = db.find_enrollment_token(session, first)

    db.revoke_active_enrollment_tokens_for_employee(session, emp.id)
    session.refresh(first_row)
    assert first_row.revoked_at is not None

    second = db.create_enrollment_token(session, emp.id, cert.serial)
    second_row = db.find_enrollment_token(session, second)
    assert second_row.revoked_at is None
    assert db.try_consume_enrollment_token(session, first_row.id) is False
    assert db.try_consume_enrollment_token(session, second_row.id) is True


def test_concurrent_reissue_leaves_exactly_one_active_token(engine):
    with Session(engine) as setup_session:
        emp = _make_employee(setup_session)
        cert = _make_active_cert(setup_session, emp.id)
        emp_id, serial = emp.id, cert.serial

    tokens = []
    lock = threading.Lock()

    def reissue():
        with Session(engine) as thread_session:
            t = db.reissue_enrollment_token(thread_session, emp_id, serial)
            with lock:
                tokens.append(t)

    threads = [threading.Thread(target=reissue) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    with Session(engine) as check_session:
        rows = check_session.query(db.EnrollmentToken).filter_by(employee_id=emp_id).all()
        active = [r for r in rows if r.revoked_at is None and r.consumed_at is None]
        assert len(rows) == 10
        assert len(active) == 1


def test_mark_opened_is_idempotent_first_write_wins(session):
    emp = _make_employee(session)
    cert = _make_active_cert(session, emp.id)
    token = db.create_enrollment_token(session, emp.id, cert.serial)
    row = db.find_enrollment_token(session, token)

    db.mark_enrollment_token_opened(session, row.id)
    session.refresh(row)
    first_opened = row.opened_at
    assert first_opened is not None

    db.mark_enrollment_token_opened(session, row.id)
    session.refresh(row)
    assert row.opened_at == first_opened
