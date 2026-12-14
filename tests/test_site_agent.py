"""Site agent install-safety logic (HANDOFF-FLEET.md §3.4/§4.4). Every
subprocess call (openssl, freeradius, systemctl) and every network call
is mocked — this test must never touch a real FreeRADIUS process or make
a real HTTP request (same rule as the rest of this suite, handoff §12)."""

import sys
import datetime
import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "deploy" / "agent"))

import site_agent  # noqa: E402
from app import site_policy  # noqa: E402


def _ok(stdout="", stderr=""):
    return MagicMock(returncode=0, stdout=stdout, stderr=stderr)


def _fail(stdout="", stderr="boom"):
    return MagicMock(returncode=1, stdout=stdout, stderr=stderr)


def _make_cfg(tmp_path):
    cert_dir = tmp_path / "certs"
    cert_dir.mkdir()
    cfg = site_agent.Config.__new__(site_agent.Config)
    cfg.hub_url = "https://hub.example"
    cfg.token = "tok"
    cfg.site_cn = "radius-x.internal"
    cfg.site_id = "site-radius-x"
    cfg.cert_dir = cert_dir
    cfg.state_dir = tmp_path / "state"
    cfg.policy_dir = tmp_path / "policy"
    cfg.policy_filename = "policy.json"
    cfg.policy_public_key_file = str(tmp_path / "policy-signing.pub")
    cfg.crl_filename = "crl.pem"
    cfg.server_cert_filename = "server.pem"
    cfg.server_key_filename = "server.key"
    cfg.ca_chain_filename = "ca-chain.pem"
    cfg.freeradius_service = "freeradius"
    cfg.request_timeout = 5.0
    cfg.hub_ca_bundle = str(tmp_path / "ca-chain.pem")
    cfg.radius_adapter_path = tmp_path / "radius" / "authorize_policy.py"
    cfg.radius_group = "freerad"
    cfg.clients_conf_dir = tmp_path / "policy" / "clients.d"
    cfg.clients_conf_filename = "aps_hub_managed.conf"
    cfg.agent_install_dir = tmp_path / "agent-install"
    cfg.agent_install_dir.mkdir(parents=True, exist_ok=True)
    cfg.restore_check_result_path = tmp_path / "restore_check_result.json"
    cfg.release_info_path = tmp_path / "release_info.json"
    cfg.release_drift_result_path = tmp_path / "release_drift_result.json"
    cfg.site_extra_sans = []
    return cfg


def test_read_restore_check_result_returns_none_when_file_absent(tmp_path):
    cfg = _make_cfg(tmp_path)
    assert site_agent._read_restore_check_result(cfg) is None


def test_read_restore_check_result_forwards_valid_file(tmp_path):
    cfg = _make_cfg(tmp_path)
    cfg.restore_check_result_path.write_text(json.dumps({
        "success": True, "checked_at": "2026-12-11T01:00:00+00:00",
    }))
    result = site_agent._read_restore_check_result(cfg)
    assert result == {"success": True, "checked_at": "2026-12-11T01:00:00+00:00"}


def test_read_restore_check_result_returns_none_on_garbage(tmp_path):
    cfg = _make_cfg(tmp_path)
    cfg.restore_check_result_path.write_text("not json")
    assert site_agent._read_restore_check_result(cfg) is None


def test_read_json_result_returns_none_when_file_absent(tmp_path):
    cfg = _make_cfg(tmp_path)
    assert site_agent._read_json_result(cfg.release_info_path, ("tag",)) is None


def test_read_json_result_forwards_valid_file(tmp_path):
    cfg = _make_cfg(tmp_path)
    cfg.release_info_path.write_text(json.dumps({"tag": "v1", "commit": "abc"}))
    assert site_agent._read_json_result(cfg.release_info_path, ("tag", "commit")) == {
        "tag": "v1", "commit": "abc",
    }


def test_read_json_result_returns_none_when_required_key_missing(tmp_path):
    cfg = _make_cfg(tmp_path)
    cfg.release_info_path.write_text(json.dumps({"tag": "v1"}))
    assert site_agent._read_json_result(cfg.release_info_path, ("tag", "commit")) is None


def test_read_json_result_returns_none_on_garbage(tmp_path):
    cfg = _make_cfg(tmp_path)
    cfg.release_info_path.write_text("not json")
    assert site_agent._read_json_result(cfg.release_info_path, ("tag",)) is None


def test_install_with_safety_succeeds_and_writes_new_content(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    monkeypatch.setattr(site_agent, "_run", lambda cmd, **k: _ok())
    monkeypatch.setattr(site_agent, "_freeradius_is_active", lambda service: True)
    monkeypatch.setattr(site_agent.time, "sleep", lambda s: None)

    target = cfg.cert_dir / "server.pem"
    ok = site_agent._install_with_safety(cfg, {target: b"NEW CERT"}, label="server-cert")

    assert ok is True
    assert target.read_bytes() == b"NEW CERT"


def test_install_with_safety_rolls_back_on_freeradius_check_failure(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    target = cfg.cert_dir / "server.pem"
    target.write_bytes(b"OLD CERT")

    def fake_run(cmd, **k):
        if cmd[:2] == ["freeradius", "-XC"]:
            return _fail()
        return _ok()

    monkeypatch.setattr(site_agent, "_run", fake_run)
    reload_calls = []
    monkeypatch.setattr(
        site_agent, "_freeradius_reload",
        lambda service: (reload_calls.append(service) or (True, "")),
    )

    ok = site_agent._install_with_safety(cfg, {target: b"BAD CERT"}, label="server-cert")

    assert ok is False
    assert target.read_bytes() == b"OLD CERT"  # rolled back
    assert reload_calls  # reload attempted after rollback, per §3.4


def test_install_with_safety_rolls_back_on_reload_failure(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    target = cfg.cert_dir / "crl.pem"
    target.write_bytes(b"OLD CRL")

    monkeypatch.setattr(site_agent, "_run", lambda cmd, **k: _ok())
    monkeypatch.setattr(site_agent, "_freeradius_reload", lambda service: (False, "reload failed"))

    ok = site_agent._install_with_safety(cfg, {target: b"NEW CRL"}, label="crl")

    assert ok is False
    assert target.read_bytes() == b"OLD CRL"


def test_install_with_safety_rolls_back_when_freeradius_not_active_after_reload(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    target = cfg.cert_dir / "crl.pem"
    target.write_bytes(b"OLD CRL")

    monkeypatch.setattr(site_agent, "_run", lambda cmd, **k: _ok())
    monkeypatch.setattr(site_agent, "_freeradius_reload", lambda service: (True, ""))
    monkeypatch.setattr(site_agent, "_freeradius_is_active", lambda service: False)
    monkeypatch.setattr(site_agent.time, "sleep", lambda s: None)

    ok = site_agent._install_with_safety(cfg, {target: b"NEW CRL"}, label="crl")

    assert ok is False
    assert target.read_bytes() == b"OLD CRL"


def test_install_with_safety_restores_absence_when_file_did_not_exist_before(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    target = cfg.cert_dir / "ca-chain.pem"
    assert not target.exists()

    monkeypatch.setattr(site_agent, "_run", lambda cmd, **k: _fail())

    ok = site_agent._install_with_safety(cfg, {target: b"NEW CHAIN"}, label="server-cert")

    assert ok is False
    assert not target.exists()


def test_install_with_safety_sets_group_writable_mode_on_dual_writer_files(tmp_path, monkeypatch):
    # ca_chain_filename (the eap_tls ca_file) is rewritten in place by
    # crlpush_forced_command.sh on the hub's push path, same as crl.pem --
    # 0o644 locks that path out if this agent wrote the file last
    # (confirmed broken live on topline-freeradius1, 3-4 Dec 2026).
    cfg = _make_cfg(tmp_path)
    monkeypatch.setattr(site_agent, "_run", lambda cmd, **k: _ok())
    monkeypatch.setattr(site_agent, "_freeradius_is_active", lambda service: True)
    monkeypatch.setattr(site_agent.time, "sleep", lambda s: None)

    crl_target = cfg.cert_dir / cfg.crl_filename
    chain_target = cfg.cert_dir / cfg.ca_chain_filename
    other_target = cfg.cert_dir / "server.pem"

    chmod_calls = {}
    real_chmod = Path.chmod

    def fake_chmod(self, mode):
        chmod_calls[self.name] = mode
        return real_chmod(self, mode)

    monkeypatch.setattr(Path, "chmod", fake_chmod)

    ok = site_agent._install_with_safety(
        cfg,
        {crl_target: b"CRL", chain_target: b"CHAIN", other_target: b"CERT"},
        label="crl",
    )

    assert ok is True
    assert chmod_calls[crl_target.name] == 0o664
    assert chmod_calls[chain_target.name] == 0o664
    assert chmod_calls[other_target.name] == 0o644


def test_fetch_and_install_crl_refuses_expired_next_update(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    session = MagicMock()
    session.get.return_value = MagicMock(status_code=200, content=b"FAKE CRL BYTES")

    # openssl crl -noout -nextupdate parse succeeds, but date -d gives a
    # timestamp in the past.
    def fake_run(cmd, **k):
        if cmd[0] == "openssl":
            return _ok(stdout="nextUpdate=Jan  1 00:00:00 2000 GMT")
        if cmd[0] == "date":
            return _ok(stdout="1")  # epoch 1 — far in the past
        return _ok()

    monkeypatch.setattr(site_agent, "_run", fake_run)
    install_calls = []
    monkeypatch.setattr(
        site_agent, "_install_with_safety",
        lambda cfg, files, label: install_calls.append(1) or True,
    )

    result = site_agent.fetch_and_install_crl(cfg, session, reported_etag=None)

    assert result is None
    assert not install_calls  # must never reach the install step


def test_fetch_and_install_crl_returns_304_as_no_op(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    session = MagicMock()
    session.get.return_value = MagicMock(status_code=304)

    result = site_agent.fetch_and_install_crl(cfg, session, reported_etag="abc")

    assert result is None
    session.get.assert_called_once()


def test_fetch_and_install_crl_installs_when_next_update_is_future(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    session = MagicMock()
    session.get.return_value = MagicMock(status_code=200, content=b"FAKE CRL BYTES")

    def fake_run(cmd, **k):
        if cmd[0] == "openssl":
            return _ok(stdout="nextUpdate=Jan  1 00:00:00 2099 GMT")
        if cmd[0] == "date":
            return _ok(stdout="4102444800")  # far future epoch
        return _ok()

    monkeypatch.setattr(site_agent, "_run", fake_run)
    monkeypatch.setattr(
        site_agent, "_install_with_safety", lambda cfg, files, label, restart=False: True
    )

    result = site_agent.fetch_and_install_crl(cfg, session, reported_etag=None)

    assert result == site_agent._sha256_bytes(b"FAKE CRL BYTES")


def test_fetch_and_install_crl_restarts_not_reloads(tmp_path, monkeypatch):
    # A reload (SIGHUP) doesn't rebuild eap_tls's X509 CRL store, so a
    # just-revoked cert keeps authenticating after it -- confirmed live,
    # 19 Nov 2026. CRL installs must force a restart.
    cfg = _make_cfg(tmp_path)
    session = MagicMock()
    session.get.return_value = MagicMock(status_code=200, content=b"FAKE CRL BYTES")

    def fake_run(cmd, **k):
        if cmd[0] == "openssl":
            return _ok(stdout="nextUpdate=Jan  1 00:00:00 2099 GMT")
        if cmd[0] == "date":
            return _ok(stdout="4102444800")
        return _ok()

    monkeypatch.setattr(site_agent, "_run", fake_run)
    calls = []
    monkeypatch.setattr(
        site_agent,
        "_install_with_safety",
        lambda cfg, files, label, restart=False: calls.append(restart) or True,
    )

    site_agent.fetch_and_install_crl(cfg, session, reported_etag=None)

    assert calls == [True]


def test_fetch_and_install_crl_merges_into_ca_chain_file(tmp_path, monkeypatch):
    # rlm_eap_tls only loads CRLs concatenated into ca_file itself -- a
    # standalone crl.pem is never read, so check_crl silently never
    # enforces anything (found live, P1 acceptance test, 25 Nov 2026).
    cfg = _make_cfg(tmp_path)
    (cfg.cert_dir / cfg.ca_chain_filename).write_bytes(b"PRISTINE CA CHAIN")

    session = MagicMock()
    session.get.return_value = MagicMock(status_code=200, content=b"FAKE CRL BYTES")

    def fake_run(cmd, **k):
        if cmd[0] == "openssl":
            return _ok(stdout="nextUpdate=Jan  1 00:00:00 2099 GMT")
        if cmd[0] == "date":
            return _ok(stdout="4102444800")
        return _ok()

    monkeypatch.setattr(site_agent, "_run", fake_run)
    staged_calls = []
    monkeypatch.setattr(
        site_agent, "_install_with_safety",
        lambda cfg, files, label, restart=False: staged_calls.append(files) or True,
    )

    site_agent.fetch_and_install_crl(cfg, session, reported_etag=None)

    staged = staged_calls[0]
    assert staged[cfg.cert_dir / cfg.crl_filename] == b"FAKE CRL BYTES"
    assert staged[cfg.cert_dir / cfg.ca_chain_filename] == b"PRISTINE CA CHAIN" + b"FAKE CRL BYTES"
    # base file bootstrapped from the (assumed pristine, pre-bug) live chain
    assert (cfg.cert_dir / (cfg.ca_chain_filename + ".base")).read_bytes() == b"PRISTINE CA CHAIN"


def test_fetch_and_install_crl_reuses_existing_base_not_already_merged_chain(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    (cfg.cert_dir / (cfg.ca_chain_filename + ".base")).write_bytes(b"BASE ONLY")
    # live chain already has an old CRL merged in -- must not be reused as the base
    (cfg.cert_dir / cfg.ca_chain_filename).write_bytes(b"BASE ONLY" + b"OLD CRL")

    session = MagicMock()
    session.get.return_value = MagicMock(status_code=200, content=b"NEW CRL")

    def fake_run(cmd, **k):
        if cmd[0] == "openssl":
            return _ok(stdout="nextUpdate=Jan  1 00:00:00 2099 GMT")
        if cmd[0] == "date":
            return _ok(stdout="4102444800")
        return _ok()

    monkeypatch.setattr(site_agent, "_run", fake_run)
    staged_calls = []
    monkeypatch.setattr(
        site_agent, "_install_with_safety",
        lambda cfg, files, label, restart=False: staged_calls.append(files) or True,
    )

    site_agent.fetch_and_install_crl(cfg, session, reported_etag=None)

    assert staged_calls[0][cfg.cert_dir / cfg.ca_chain_filename] == b"BASE ONLY" + b"NEW CRL"


def test_renew_server_cert_refreshes_base_and_remerges_existing_crl(tmp_path, monkeypatch):
    # Overwriting ca_chain_filename with the pristine hub chain on every
    # cert renewal (previous behavior) silently dropped the merged CRL
    # until the next CRL pull -- a check_crl enforcement gap.
    cfg = _make_cfg(tmp_path)
    (cfg.cert_dir / cfg.crl_filename).write_bytes(b"LIVE CRL")

    session = MagicMock()
    session.post.return_value = MagicMock(
        status_code=200,
        json=lambda: {"cert_pem": "CERT", "ca_chain_pem": "NEW CHAIN", "serial": "123"},
    )
    monkeypatch.setattr(
        site_agent, "_generate_key_and_csr",
        lambda cn, work_dir, extra_sans=None: _fake_keypair(work_dir),
    )
    install_calls = []
    monkeypatch.setattr(
        site_agent, "_install_with_safety",
        lambda cfg, files, label: install_calls.append(files) or True,
    )

    ok = site_agent.renew_server_cert(cfg, session)

    assert ok is True
    staged = install_calls[0]
    assert staged[cfg.cert_dir / (cfg.ca_chain_filename + ".base")] == b"NEW CHAIN"
    assert staged[cfg.cert_dir / cfg.ca_chain_filename] == b"NEW CHAIN" + b"LIVE CRL"


def test_renew_server_cert_rejects_when_hub_rejects_csr(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    session = MagicMock()
    session.post.return_value = MagicMock(status_code=403, text="CSR rejected")

    monkeypatch.setattr(site_agent, "_run", lambda cmd, **k: _ok())
    monkeypatch.setattr(
        site_agent, "_generate_key_and_csr",
        lambda cn, work_dir, extra_sans=None: _fake_keypair(work_dir),
    )

    ok = site_agent.renew_server_cert(cfg, session)

    assert ok is False


def test_renew_server_cert_installs_returned_cert_on_success(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    session = MagicMock()
    session.post.return_value = MagicMock(
        status_code=200,
        json=lambda: {"cert_pem": "CERT", "ca_chain_pem": "CHAIN", "serial": "123"},
    )

    monkeypatch.setattr(
        site_agent, "_generate_key_and_csr",
        lambda cn, work_dir, extra_sans=None: _fake_keypair(work_dir),
    )
    install_calls = []
    monkeypatch.setattr(
        site_agent, "_install_with_safety",
        lambda cfg, files, label: install_calls.append(files) or True,
    )

    ok = site_agent.renew_server_cert(cfg, session)

    assert ok is True
    staged = install_calls[0]
    assert staged[cfg.cert_dir / cfg.server_cert_filename] == b"CERT"
    assert staged[cfg.cert_dir / cfg.server_key_filename] == b"FAKE KEY BYTES"


def _fake_keypair(work_dir: Path):
    work_dir.mkdir(parents=True, exist_ok=True)
    key_path = work_dir / "server_new.key"
    csr_path = work_dir / "server_new.csr"
    key_path.write_bytes(b"FAKE KEY BYTES")
    csr_path.write_text("FAKE CSR PEM")
    return key_path, csr_path


def _set_base_env(monkeypatch):
    monkeypatch.setenv("HUB_URL", "https://hub.example")
    monkeypatch.setenv("SITE_TOKEN", "tok")
    monkeypatch.setenv("SITE_CN", "radius-x.internal")


def test_config_fails_closed_when_ca_bundle_unset(monkeypatch):
    _set_base_env(monkeypatch)
    monkeypatch.delenv("HUB_CA_BUNDLE", raising=False)
    with pytest.raises(SystemExit, match="HUB_CA_BUNDLE"):
        site_agent.Config()


def test_config_fails_closed_when_ca_bundle_missing(monkeypatch, tmp_path):
    _set_base_env(monkeypatch)
    monkeypatch.setenv("HUB_CA_BUNDLE", str(tmp_path / "does-not-exist.pem"))
    with pytest.raises(SystemExit, match="does not exist"):
        site_agent.Config()


def test_config_accepts_existing_ca_bundle(monkeypatch, tmp_path):
    _set_base_env(monkeypatch)
    bundle = tmp_path / "ca-chain.pem"
    bundle.write_text("fake pem")
    public_key = tmp_path / "policy-signing.pub"
    public_key.write_text("fake pem")
    monkeypatch.setenv("HUB_CA_BUNDLE", str(bundle))
    monkeypatch.setenv("POLICY_PUBLIC_KEY_FILE", str(public_key))
    cfg = site_agent.Config()
    assert cfg.hub_ca_bundle == str(bundle)


def test_config_fails_closed_when_policy_pin_unset(monkeypatch, tmp_path):
    _set_base_env(monkeypatch)
    bundle = tmp_path / "ca-chain.pem"
    bundle.write_text("fake pem")
    monkeypatch.setenv("HUB_CA_BUNDLE", str(bundle))
    monkeypatch.delenv("POLICY_PUBLIC_KEY_FILE", raising=False)
    with pytest.raises(SystemExit, match="POLICY_PUBLIC_KEY_FILE"):
        site_agent.Config()


def _signed_policy_response(cfg, *, revision=1, expires_delta=datetime.timedelta(hours=1)):
    private_key, _ = site_policy.generate_policy_signing_key()
    public_key_path = Path(cfg.policy_public_key_file)
    public_key_path.write_bytes(site_policy.export_public_key_pem(private_key.public_key()))
    payload = {
        "schema_version": 2,
        "site_id": cfg.site_id,
        "revision": revision,
        "issued_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "expires_at": (datetime.datetime.now(datetime.timezone.utc) + expires_delta).isoformat(),
        "bindings": [],
    }
    envelope = site_policy.sign_policy_payload(payload, private_key)
    content = json.dumps(envelope).encode()
    return MagicMock(
        status_code=200,
        headers={"ETag": "hash-one"},
        content=content,
        json=lambda: envelope,
    )


def test_policy_fetch_rejects_forged_envelope(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    response = _signed_policy_response(cfg)
    forged = dict(response.json())
    forged["signature_base64"] = "AAAA"
    response.json = lambda: forged
    monkeypatch.setattr(site_agent, "_hub_request", lambda *a, **k: response)
    monkeypatch.setattr(site_agent, "_send_policy_ack", lambda *a, **k: None)
    assert site_agent.fetch_and_install_policy(cfg, MagicMock()) is False


def test_policy_304_rejects_expired_cached_policy(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    cfg.state_dir.mkdir()
    cfg.policy_dir.mkdir()
    (cfg.state_dir / "policy_hash.txt").write_text("hash-one")
    (cfg.state_dir / "policy_revision.txt").write_text("1")
    expired = {
        "schema_version": 2,
        "site_id": cfg.site_id,
        "revision": 1,
        "expires_at": (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=1)).isoformat(),
        "bindings": [],
    }
    (cfg.policy_dir / cfg.policy_filename).write_text(json.dumps(expired))
    response = MagicMock(status_code=304)
    monkeypatch.setattr(site_agent, "_hub_request", lambda *a, **k: response)
    assert site_agent.fetch_and_install_policy(cfg, MagicMock()) is False


def test_policy_fetch_rejects_same_revision_with_different_hash(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    cfg.state_dir.mkdir()
    (cfg.state_dir / "policy_hash.txt").write_text("old-hash")
    (cfg.state_dir / "policy_revision.txt").write_text("7")
    response = _signed_policy_response(cfg, revision=7)
    response.headers = {"ETag": "new-hash"}
    monkeypatch.setattr(site_agent, "_hub_request", lambda *a, **k: response)
    monkeypatch.setattr(site_agent, "_send_policy_ack", lambda *a, **k: None)
    monkeypatch.setattr(site_agent, "_install_with_safety", lambda *a, **k: pytest.fail("must not install"))
    assert site_agent.fetch_and_install_policy(cfg, MagicMock()) is False


def _pin_adapter_pub_key(cfg):
    priv, _ = site_policy.generate_policy_signing_key()
    Path(cfg.policy_public_key_file).write_bytes(site_policy.export_public_key_pem(priv.public_key()))
    return priv


def test_clients_conf_fetch_installs_on_200_with_restart(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    cfg.state_dir.mkdir()
    content = b"client ap1 {\n    ipaddr = 10.0.0.1\n    secret = s3cret\n}\n"
    response = MagicMock(status_code=200, content=content, headers={"ETag": "abc123"})
    monkeypatch.setattr(site_agent, "_hub_request", lambda *a, **k: response)

    installed = []
    monkeypatch.setattr(
        site_agent, "_install_with_safety",
        lambda cfg, staged, label, restart=False: installed.append((staged, restart)) or True,
    )

    assert site_agent.fetch_and_install_clients_conf(cfg, MagicMock()) is True
    staged, restart = installed[0]
    assert staged == {cfg.clients_conf_dir / cfg.clients_conf_filename: content}
    assert restart is True
    assert (cfg.state_dir / "clients_conf_hash.txt").read_text() == "abc123"


def test_clients_conf_fetch_304_is_noop(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    response = MagicMock(status_code=304)
    monkeypatch.setattr(site_agent, "_hub_request", lambda *a, **k: response)
    monkeypatch.setattr(
        site_agent, "_install_with_safety",
        lambda *a, **k: pytest.fail("must not install on 304"),
    )

    assert site_agent.fetch_and_install_clients_conf(cfg, MagicMock()) is True


def test_clients_conf_fetch_failure_does_not_install(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    response = MagicMock(status_code=500, text="boom")
    monkeypatch.setattr(site_agent, "_hub_request", lambda *a, **k: response)
    monkeypatch.setattr(
        site_agent, "_install_with_safety",
        lambda *a, **k: pytest.fail("must not install on error"),
    )

    assert site_agent.fetch_and_install_clients_conf(cfg, MagicMock()) is False


def test_radius_adapter_fetch_installs_on_200(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    cfg.state_dir.mkdir()
    priv = _pin_adapter_pub_key(cfg)
    content = b"# new adapter source\n"
    envelope = site_policy.sign_code_bundle(content, version="v1", private_key=priv)
    response = MagicMock(status_code=200, json=lambda: envelope)
    monkeypatch.setattr(site_agent, "_hub_request", lambda *a, **k: response)

    installed = []
    monkeypatch.setattr(
        site_agent, "_install_with_safety",
        lambda cfg, staged, label, restart=False: installed.append((staged, restart)) or True,
    )

    assert site_agent.fetch_and_install_radius_adapter(cfg, MagicMock()) is True
    staged, restart = installed[0]
    assert staged == {cfg.radius_adapter_path: content}
    assert restart is True


def test_radius_adapter_fetch_rejects_forged_signature(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    _pin_adapter_pub_key(cfg)
    other_priv, _ = site_policy.generate_policy_signing_key()
    envelope = site_policy.sign_code_bundle(b"content", version="v1", private_key=other_priv)
    response = MagicMock(status_code=200, json=lambda: envelope)
    monkeypatch.setattr(site_agent, "_hub_request", lambda *a, **k: response)
    monkeypatch.setattr(
        site_agent, "_install_with_safety",
        lambda *a, **k: pytest.fail("must not install an unverified bundle"),
    )

    assert site_agent.fetch_and_install_radius_adapter(cfg, MagicMock()) is False


def test_radius_adapter_fetch_304_is_noop(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    response = MagicMock(status_code=304)
    monkeypatch.setattr(site_agent, "_hub_request", lambda *a, **k: response)
    monkeypatch.setattr(
        site_agent, "_install_with_safety",
        lambda *a, **k: pytest.fail("must not install on 304"),
    )

    assert site_agent.fetch_and_install_radius_adapter(cfg, MagicMock()) is True


def test_radius_adapter_fetch_404_is_noop(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    response = MagicMock(status_code=404)
    monkeypatch.setattr(site_agent, "_hub_request", lambda *a, **k: response)
    monkeypatch.setattr(
        site_agent, "_install_with_safety",
        lambda *a, **k: pytest.fail("must not install when hub has no bundle"),
    )

    assert site_agent.fetch_and_install_radius_adapter(cfg, MagicMock()) is True


def _make_agent_bundle_tarball():
    import io
    import tarfile

    members = {
        "site_agent.py": b"x = 1\n",
        "app/db.py": b"y = 2\n",
        "app/site_policy.py": b"z = 3\n",
    }
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_agent_bundle_fetch_installs_on_200(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    cfg.state_dir.mkdir()
    priv = _pin_adapter_pub_key(cfg)
    content = _make_agent_bundle_tarball()
    envelope = site_policy.sign_code_bundle(content, version="abc1234", private_key=priv, bundle_type="agent_bundle")
    response = MagicMock(status_code=200, json=lambda: envelope)
    monkeypatch.setattr(site_agent, "_hub_request", lambda *a, **k: response)
    monkeypatch.setattr(site_agent, "_selfcheck_staged_agent", lambda staged_dir: (True, "ok"))

    assert site_agent.fetch_and_install_agent_update(cfg, MagicMock()) is True
    assert (cfg.agent_install_dir / "site_agent.py").read_bytes() == b"x = 1\n"
    assert (cfg.agent_install_dir / "app" / "db.py").read_bytes() == b"y = 2\n"
    assert (cfg.state_dir / "agent_version.txt").read_text() == "abc1234"
    assert site_agent._read_agent_version(cfg) == "abc1234"


def test_agent_bundle_fetch_rejects_forged_signature(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    cfg.state_dir.mkdir()
    _pin_adapter_pub_key(cfg)
    other_priv, _ = site_policy.generate_policy_signing_key()
    content = _make_agent_bundle_tarball()
    envelope = site_policy.sign_code_bundle(content, version="v1", private_key=other_priv, bundle_type="agent_bundle")
    response = MagicMock(status_code=200, json=lambda: envelope)
    monkeypatch.setattr(site_agent, "_hub_request", lambda *a, **k: response)

    assert site_agent.fetch_and_install_agent_update(cfg, MagicMock()) is False
    assert not (cfg.agent_install_dir / "site_agent.py").exists()


def test_agent_bundle_fetch_304_is_noop(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    cfg.state_dir.mkdir()
    response = MagicMock(status_code=304)
    monkeypatch.setattr(site_agent, "_hub_request", lambda *a, **k: response)

    assert site_agent.fetch_and_install_agent_update(cfg, MagicMock()) is True
    assert not (cfg.agent_install_dir / "site_agent.py").exists()


def test_agent_bundle_fetch_does_not_install_when_selfcheck_fails(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    cfg.state_dir.mkdir()
    priv = _pin_adapter_pub_key(cfg)
    content = _make_agent_bundle_tarball()
    envelope = site_policy.sign_code_bundle(content, version="v1", private_key=priv, bundle_type="agent_bundle")
    response = MagicMock(status_code=200, json=lambda: envelope)
    monkeypatch.setattr(site_agent, "_hub_request", lambda *a, **k: response)
    monkeypatch.setattr(site_agent, "_selfcheck_staged_agent", lambda staged_dir: (False, "ImportError: boom"))

    assert site_agent.fetch_and_install_agent_update(cfg, MagicMock()) is False
    assert not (cfg.agent_install_dir / "site_agent.py").exists()


def test_agent_bundle_fetch_rejects_bundle_missing_a_member(tmp_path, monkeypatch):
    import io
    import tarfile

    cfg = _make_cfg(tmp_path)
    cfg.state_dir.mkdir()
    priv = _pin_adapter_pub_key(cfg)

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo(name="site_agent.py")
        data = b"x = 1\n"
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    content = buf.getvalue()

    envelope = site_policy.sign_code_bundle(content, version="v1", private_key=priv, bundle_type="agent_bundle")
    response = MagicMock(status_code=200, json=lambda: envelope)
    monkeypatch.setattr(site_agent, "_hub_request", lambda *a, **k: response)

    assert site_agent.fetch_and_install_agent_update(cfg, MagicMock()) is False
    assert not (cfg.agent_install_dir / "site_agent.py").exists()


def test_read_agent_version_falls_back_when_never_updated(tmp_path):
    cfg = _make_cfg(tmp_path)
    cfg.state_dir.mkdir()
    assert site_agent._read_agent_version(cfg) == site_agent.AGENT_VERSION_FALLBACK


def test_run_once_verifies_against_hub_ca_bundle(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    seen_sessions = []

    class _FakeSession:
        def __init__(self):
            self.verify = None
            seen_sessions.append(self)

        def post(self, *a, **k):
            return MagicMock(
                status_code=200,
                raise_for_status=lambda: None,
                json=lambda: {"newer_crl_available": False, "renewal_due": False},
            )

    monkeypatch.setattr(site_agent.requests, "Session", _FakeSession)
    monkeypatch.setattr(site_agent, "_freeradius_is_active", lambda service: True)
    monkeypatch.setattr(site_agent, "fetch_and_install_policy", lambda cfg, session: True)
    monkeypatch.setattr(site_agent, "fetch_and_install_radius_adapter", lambda cfg, session: True)
    monkeypatch.setattr(site_agent, "fetch_and_install_clients_conf", lambda cfg, session: True)

    site_agent.run_once(cfg)

    assert seen_sessions[0].verify == cfg.hub_ca_bundle


def test_run_once_returns_failure_when_policy_sync_fails(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    session = MagicMock()
    session.post.return_value = MagicMock(
        status_code=200,
        raise_for_status=lambda: None,
        json=lambda: {"newer_crl_available": False, "renewal_due": False},
    )
    monkeypatch.setattr(site_agent.requests, "Session", lambda: session)
    monkeypatch.setattr(site_agent, "_freeradius_is_active", lambda service: True)
    monkeypatch.setattr(site_agent, "fetch_and_install_policy", lambda cfg, session: False)
    monkeypatch.setattr(site_agent, "fetch_and_install_radius_adapter", lambda cfg, session: True)
    monkeypatch.setattr(site_agent, "fetch_and_install_clients_conf", lambda cfg, session: True)
    assert site_agent.run_once(cfg) == 1


def test_dual_hub_failover_on_connection_error(tmp_path):
    cfg = _make_cfg(tmp_path)
    cfg.hub_url = "https://primary-hub.internal"
    cfg.hub_url_secondary = "https://secondary-hub.internal"

    calls = []

    class _FailoverSession:
        def get(self, url, **kwargs):
            calls.append(url)
            if "primary-hub" in url:
                raise site_agent.requests.ConnectionError("Connection refused")
            return MagicMock(status_code=200, content=b"SECONDARY CRL BYTES")

    session = _FailoverSession()
    resp = site_agent._hub_request(cfg, session, "GET", "/api/site/crl")

    assert resp.status_code == 200
    assert resp.content == b"SECONDARY CRL BYTES"
    assert calls == [
        "https://primary-hub.internal/api/site/crl",
        "https://secondary-hub.internal/api/site/crl",
    ]


def test_dual_hub_failover_on_502_bad_gateway(tmp_path):
    cfg = _make_cfg(tmp_path)
    cfg.hub_url = "https://primary-hub.internal"
    cfg.hub_url_secondary = "https://secondary-hub.internal"

    calls = []

    class _BadGatewaySession:
        def post(self, url, **kwargs):
            calls.append(url)
            if "primary-hub" in url:
                return MagicMock(status_code=502, text="Bad Gateway")
            return MagicMock(status_code=200, json=lambda: {"ok": True})

    session = _BadGatewaySession()
    resp = site_agent._hub_request(cfg, session, "POST", "/api/site/checkin", json={})

    assert resp.status_code == 200
    assert resp.json() == {"ok": True}
    assert calls == [
        "https://primary-hub.internal/api/site/checkin",
        "https://secondary-hub.internal/api/site/checkin",
    ]


def test_san_entries_no_extras_matches_today(tmp_path):
    assert site_agent._san_entries("radius-x.internal", []) == ["DNS:radius-x.internal"]


def test_san_entries_appends_extra_sans():
    assert site_agent._san_entries("radius-x.internal", ["radius-x.example.com"]) == [
        "DNS:radius-x.internal",
        "DNS:radius-x.example.com",
    ]


def test_san_entries_multiple_extra_sans():
    result = site_agent._san_entries("cn", ["a.example.com", "b.example.com"])
    assert result == ["DNS:cn", "DNS:a.example.com", "DNS:b.example.com"]


def test_san_entries_ip_extra_san_uses_ip_prefix():
    assert site_agent._san_entries("radius-x.internal", ["10.0.0.5"]) == [
        "DNS:radius-x.internal",
        "IP:10.0.0.5",
    ]


def _csr_san_text(csr_path: Path) -> str:
    result = site_agent._run(["openssl", "req", "-noout", "-text", "-in", str(csr_path)])
    assert result.returncode == 0, result.stderr
    return result.stdout


def test_generate_key_and_csr_no_extra_sans_is_regression_safe(tmp_path):
    key_path, csr_path = site_agent._generate_key_and_csr("radius-x.internal", tmp_path)
    assert key_path.exists() and csr_path.exists()
    text = _csr_san_text(csr_path)
    assert "DNS:radius-x.internal" in text
    assert text.count("DNS:") == 1


def test_generate_key_and_csr_with_extra_sans(tmp_path):
    _key_path, csr_path = site_agent._generate_key_and_csr(
        "radius-x.internal", tmp_path, extra_sans=["radius-x.example.com"]
    )
    text = _csr_san_text(csr_path)
    assert "DNS:radius-x.internal" in text
    assert "DNS:radius-x.example.com" in text


def test_generate_key_and_csr_extra_san_as_ip(tmp_path):
    _key_path, csr_path = site_agent._generate_key_and_csr(
        "radius-x.internal", tmp_path, extra_sans=["10.0.0.9"]
    )
    text = _csr_san_text(csr_path)
    assert "IP Address:10.0.0.9" in text or "10.0.0.9" in text


def test_generate_key_and_csr_fallback_path_still_gets_extra_sans(tmp_path, monkeypatch):
    """Simulates an OpenSSL without -addext support: the primary call
    fails, the fallback (-config file) must carry the SAME extra SANs,
    not drop them."""
    real_run = site_agent._run

    def _fake_run(cmd, **kwargs):
        if "-addext" in cmd:
            return MagicMock(returncode=1, stdout="", stderr="unknown option -addext")
        return real_run(cmd, **kwargs)

    monkeypatch.setattr(site_agent, "_run", _fake_run)

    _key_path, csr_path = site_agent._generate_key_and_csr(
        "radius-x.internal", tmp_path, extra_sans=["radius-x.example.com", "10.0.0.9"]
    )
    text = _csr_san_text(csr_path)
    assert "DNS:radius-x.internal" in text
    assert "DNS:radius-x.example.com" in text
    assert "10.0.0.9" in text


def test_generate_key_and_csr_both_openssl_paths_produce_identical_sans(tmp_path):
    primary_dir = tmp_path / "primary"
    fallback_dir = tmp_path / "fallback"
    primary_dir.mkdir()
    fallback_dir.mkdir()

    _key1, csr1 = site_agent._generate_key_and_csr(
        "radius-x.internal", primary_dir, extra_sans=["radius-x.example.com", "10.0.0.9"]
    )

    real_run = site_agent._run

    def _force_fallback(cmd, **kwargs):
        if "-addext" in cmd:
            return MagicMock(returncode=1, stdout="", stderr="unknown option -addext")
        return real_run(cmd, **kwargs)

    import unittest.mock as _mock
    with _mock.patch.object(site_agent, "_run", side_effect=_force_fallback):
        _key2, csr2 = site_agent._generate_key_and_csr(
            "radius-x.internal", fallback_dir, extra_sans=["radius-x.example.com", "10.0.0.9"]
        )

    def _san_line(csr_path):
        text = _csr_san_text(csr_path)
        for line in text.splitlines():
            if "DNS:" in line or "IP Address:" in line:
                return line.strip()
        return ""

    assert _san_line(csr1) == _san_line(csr2)
