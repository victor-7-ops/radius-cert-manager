"""Read-only Slack slash commands (deploy/SLACK-INTEGRATION-DESIGN.md
Part 2): signature verification, and each command's output shape."""

import datetime
import hashlib
import hmac
import time
import urllib.parse
import uuid

from fastapi.testclient import TestClient

from app import crl_health, db, pki, slack_verify
from app.db import CertStatus
from app.main import create_app


def _site(**overrides):
    defaults = dict(
        id=str(uuid.uuid4()), name="Boracay", radius_cn="radius-boracay.internal",
        subsidiary="Lezzgo Boracay", auth_token_hash="x", crl_validity_days=30,
        checkin_interval_seconds=3600, is_active=True,
    )
    defaults.update(overrides)
    return db.Site(**defaults)


def _write_throwaway_pki(app_settings, throwaway_pki):
    inter_dir = app_settings.pki_path
    (inter_dir / "intermediate.crt").write_bytes(pki.cert_to_pem(throwaway_pki["inter_cert"]))
    (inter_dir / "private" / "intermediate.key").write_bytes(
        pki.private_key_to_pem(throwaway_pki["inter_key"])
    )
    (inter_dir / "root.crt").write_bytes(pki.cert_to_pem(throwaway_pki["root_cert"]))


def _signed_request(client, secret, text, now=None):
    now = now or int(time.time())
    form = {"command": "/certmanager", "text": text}
    # Must match exactly what httpx puts on the wire for data=form below --
    # url-encoded, in dict insertion order.
    body = urllib.parse.urlencode(form).encode()
    timestamp = str(now)
    basestring = f"v0:{timestamp}:".encode() + body
    signature = "v0=" + hmac.new(secret.encode(), basestring, hashlib.sha256).hexdigest()
    return client.post(
        "/api/slack/commands",
        data=form,
        headers={"x-slack-request-timestamp": timestamp, "x-slack-signature": signature},
    )


# --- signature verification (pure function) ---------------------------

def test_valid_signature_accepted():
    now = time.time()
    body = b"command=/certmanager&text=status"
    basestring = f"v0:{int(now)}:".encode() + body
    sig = "v0=" + hmac.new(b"secret123", basestring, hashlib.sha256).hexdigest()
    assert slack_verify.verify_slack_signature("secret123", str(int(now)), body, sig, now=now)


def test_wrong_secret_rejected():
    now = time.time()
    body = b"command=/certmanager&text=status"
    basestring = f"v0:{int(now)}:".encode() + body
    sig = "v0=" + hmac.new(b"wrong-secret", basestring, hashlib.sha256).hexdigest()
    assert not slack_verify.verify_slack_signature("secret123", str(int(now)), body, sig, now=now)


def test_tampered_body_rejected():
    now = time.time()
    basestring = f"v0:{int(now)}:".encode() + b"command=/certmanager&text=status"
    sig = "v0=" + hmac.new(b"secret123", basestring, hashlib.sha256).hexdigest()
    tampered_body = b"command=/certmanager&text=expiring"
    assert not slack_verify.verify_slack_signature("secret123", str(int(now)), tampered_body, sig, now=now)


def test_stale_timestamp_rejected():
    old = time.time() - 600  # 10 min old, past the 5 min window
    body = b"command=/certmanager&text=status"
    basestring = f"v0:{int(old)}:".encode() + body
    sig = "v0=" + hmac.new(b"secret123", basestring, hashlib.sha256).hexdigest()
    assert not slack_verify.verify_slack_signature("secret123", str(int(old)), body, sig, now=time.time())


# --- route-level ---------------------------------------------------------

def test_route_404_when_signing_secret_unset(app_settings, throwaway_pki):
    _write_throwaway_pki(app_settings, throwaway_pki)
    app = create_app(app_settings)
    client = TestClient(app)
    resp = client.post("/api/slack/commands", data={"command": "/certmanager", "text": "status"})
    assert resp.status_code == 404


def test_route_401_on_bad_signature(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "test-secret")
    from app.config import load_settings
    app_settings = load_settings()
    _write_throwaway_pki(app_settings, throwaway_pki)
    app = create_app(app_settings)
    client = TestClient(app)
    resp = client.post(
        "/api/slack/commands",
        data={"command": "/certmanager", "text": "status"},
        headers={"x-slack-request-timestamp": str(int(time.time())), "x-slack-signature": "v0=deadbeef"},
    )
    assert resp.status_code == 401


def test_status_command_no_sites(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "test-secret")
    from app.config import load_settings
    app_settings = load_settings()
    _write_throwaway_pki(app_settings, throwaway_pki)
    app = create_app(app_settings)
    client = TestClient(app)

    resp = _signed_request(client, "test-secret", "status")
    assert resp.status_code == 200
    # Fresh DB still has the one seeded site, with no checkin yet -- SILENT,
    # not an empty fleet.
    assert "Fleet:" in resp.json()["text"]


def test_health_command_all_clear(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "test-secret")
    from app.config import load_settings
    app_settings = load_settings()
    _write_throwaway_pki(app_settings, throwaway_pki)
    app = create_app(app_settings)
    client = TestClient(app)

    resp = _signed_request(client, "test-secret", "health")
    assert resp.status_code == 200
    # Fresh DB has never generated a CRL -- correctly reported CRITICAL
    # (app/crl_health.py's own fail-closed behavior), not "all clear".
    assert "Findings:" in resp.json()["text"]
    assert "CRL" in resp.json()["text"]


def test_health_command_all_clear_with_fresh_crl(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "test-secret")
    from app.config import load_settings
    app_settings = load_settings()
    _write_throwaway_pki(app_settings, throwaway_pki)
    app = create_app(app_settings)
    client = TestClient(app)

    engine = db.make_engine(str(app_settings.db_path))
    session = db.make_session_factory(engine)()
    crl_health.record_generation(
        session,
        next_update=datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=60),
        sha256="deadbeef",
    )
    crl_health.record_push_result(session, True)
    session.commit()

    import json
    (app_settings.pki_path.parent / "timer_audit.json").write_text(json.dumps({
        "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "expected_not_installed": [], "orphans": [], "not_enabled_or_failing": [],
    }))

    resp = _signed_request(client, "test-secret", "health")
    assert resp.status_code == 200
    assert "All clear" in resp.json()["text"]


def test_expiring_command_no_certs(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "test-secret")
    from app.config import load_settings
    app_settings = load_settings()
    _write_throwaway_pki(app_settings, throwaway_pki)
    app = create_app(app_settings)
    client = TestClient(app)

    resp = _signed_request(client, "test-secret", "expiring")
    assert resp.status_code == 200
    assert "No active certificates expiring" in resp.json()["text"]


def test_expiring_command_with_loose_phrase_extracts_days(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "test-secret")
    from app.config import load_settings
    app_settings = load_settings()
    _write_throwaway_pki(app_settings, throwaway_pki)
    app = create_app(app_settings)
    client = TestClient(app)

    resp = _signed_request(client, "test-secret", "expiring in 10 days?")
    assert resp.status_code == 200
    assert "within 10 days" in resp.json()["text"]


def test_site_command_no_match(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "test-secret")
    from app.config import load_settings
    app_settings = load_settings()
    _write_throwaway_pki(app_settings, throwaway_pki)
    app = create_app(app_settings)
    client = TestClient(app)

    resp = _signed_request(client, "test-secret", "site nonexistent")
    assert resp.status_code == 200
    assert "No site matching" in resp.json()["text"]


def test_unknown_subcommand(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "test-secret")
    from app.config import load_settings
    app_settings = load_settings()
    _write_throwaway_pki(app_settings, throwaway_pki)
    app = create_app(app_settings)
    client = TestClient(app)

    resp = _signed_request(client, "test-secret", "revoke whatever")
    assert resp.status_code == 200
    # No revoke/suspend/force-push command exists at all -- unrecognized
    # falls through to the usage message, it never dispatches to anything
    # state-changing.
    assert "Unknown command" in resp.json()["text"]


def test_freetext_phrasing_maps_to_status(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "test-secret")
    from app.config import load_settings
    app_settings = load_settings()
    _write_throwaway_pki(app_settings, throwaway_pki)
    app = create_app(app_settings)
    client = TestClient(app)

    resp = _signed_request(client, "test-secret", "how's the fleet doing?")
    assert resp.status_code == 200
    assert "Fleet:" in resp.json()["text"]


def test_freetext_phrasing_maps_to_site(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "test-secret")
    from app.config import load_settings
    app_settings = load_settings()
    _write_throwaway_pki(app_settings, throwaway_pki)
    app = create_app(app_settings)
    client = TestClient(app)

    resp = _signed_request(client, "test-secret", "site 127.0.0.1")
    assert resp.status_code == 200
    assert "No site matching" not in resp.json()["text"]


def test_freetext_no_match_falls_to_unknown(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "test-secret")
    from app.config import load_settings
    app_settings = load_settings()
    _write_throwaway_pki(app_settings, throwaway_pki)
    app = create_app(app_settings)
    client = TestClient(app)

    resp = _signed_request(client, "test-secret", "what's the weather like")
    assert resp.status_code == 200
    assert "Unknown command" in resp.json()["text"]


def test_help_command(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "test-secret")
    from app.config import load_settings
    app_settings = load_settings()
    _write_throwaway_pki(app_settings, throwaway_pki)
    app = create_app(app_settings)
    client = TestClient(app)

    resp = _signed_request(client, "test-secret", "help")
    assert resp.status_code == 200
    assert "/certmanager status" in resp.json()["text"]


def test_site_command_ignores_spacing_punctuation(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "test-secret")
    from app.config import load_settings
    app_settings = load_settings()
    _write_throwaway_pki(app_settings, throwaway_pki)
    app = create_app(app_settings)
    client = TestClient(app)

    # Seeded default site has radius_cn "127.0.0.1" -- spaced-out digits
    # should still match once punctuation/spacing is stripped from both sides.
    resp = _signed_request(client, "test-secret", "site 127 0 0 1")
    assert resp.status_code == 200
    assert "No site matching" not in resp.json()["text"]


def test_site_command_multiple_matches_lists_names(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "test-secret")
    from app.config import load_settings
    app_settings = load_settings()
    _write_throwaway_pki(app_settings, throwaway_pki)
    app = create_app(app_settings)
    session = app.state.get_db_session()
    session.add(_site(name="freeradius-a", radius_cn="radius-a.internal"))
    session.add(_site(name="freeradius-b", radius_cn="radius-b.internal"))
    session.commit()
    client = TestClient(app)

    resp = _signed_request(client, "test-secret", "site freeradius")
    assert resp.status_code == 200
    body = resp.json()["text"]
    assert "sites match" in body
    assert "freeradius-a" in body and "freeradius-b" in body
