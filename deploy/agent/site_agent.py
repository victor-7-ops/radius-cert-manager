#!/usr/bin/env python3
"""Site-side agent for a FreeRADIUS box (HANDOFF-FLEET.md §4.4).

Runs from a systemd timer, not as a daemon — every invocation is a single
idempotent pass: check in, pull a newer CRL if one exists, renew the
server cert if the hub says it's due, sync the signed network policy, and
sync the signed FreeRADIUS adapter source. Standard library + `requests`
for everything except signature verification; key/CSR generation shells
out to `openssl`, already present on any box running FreeRADIUS.

Policy/adapter envelope verification imports `app.site_policy` (and
transitively `app.db` for its SQLAlchemy 2.x model declarations), so this
is NOT actually stdlib-only end to end despite the line above — the
deploy venv needs `cryptography` and `sqlalchemy>=2.0` (see
deploy/agent/README.md's Install section), and `app/db.py` +
`app/site_policy.py` must be copied alongside this script with
PYTHONPATH set to their parent directory. A plain system Python without
that setup will fail with `ModuleNotFoundError: No module named 'app'`.

Install safety (§3.4) is non-negotiable and applies to both the CRL and
the server cert: stage -> `freeradius -XC` -> only on success install and
reload -> verify FreeRADIUS came back -> on ANY failure, restore what was
there before, reload again, and let the next check-in report it (via
freeradius_ok=False, which the fleet view already treats as CRITICAL).
"""

from __future__ import annotations

import datetime
import hashlib
import io
import json
import logging
import os
import shutil
import subprocess
import sys
import tarfile
import time
import uuid
from pathlib import Path

import requests

try:
    import grp  # POSIX only -- this agent only ever runs on the RADIUS boxes
except ImportError:
    grp = None

logger = logging.getLogger("site_agent")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

# Fallback for a box that has never been updated through
# fetch_and_install_agent_update -- a real install reports whatever
# version it actually pulled (see _read_agent_version), not this.
AGENT_VERSION_FALLBACK = "1.0.0"


def _read_agent_version(cfg: "Config") -> str:
    version_file = cfg.state_dir / "agent_version.txt"
    if version_file.exists():
        value = version_file.read_text(encoding="utf-8").strip()
        if value:
            return value
    return AGENT_VERSION_FALLBACK


class Config:
    def __init__(self):
        self.hub_url = _require_env("HUB_URL").rstrip("/")
        self.hub_url_secondary = os.environ.get("HUB_URL_SECONDARY", "").rstrip("/")
        self.token = _require_env("SITE_TOKEN")
        self.site_cn = _require_env("SITE_CN")
        self.site_id = os.environ.get("SITE_ID", self.site_cn)
        # Round 13 B: Android's Wi-Fi "Domain" field is suffix-matched, so
        # it cannot match a bare label like topline-freeradius1. The CN
        # stays as-is (Site.radius_cn is unique and the hub validates CSR
        # CN against it, app/cert_service.py:382) -- this only adds extra
        # SANs alongside it, e.g. an FQDN. Comma-separated, each entry
        # emitted as DNS: or IP: per _is_ip in _generate_key_and_csr.
        self.site_extra_sans = [
            s.strip() for s in os.environ.get("SITE_EXTRA_SANS", "").split(",") if s.strip()
        ]
        self.cert_dir = Path(os.environ.get("CERT_DIR", "/etc/freeradius/3.0/certs"))
        self.state_dir = Path(os.environ.get("STATE_DIR", "/var/lib/certmanager-agent"))
        self.policy_dir = Path(os.environ.get("POLICY_DIR", "/etc/freeradius/3.0"))
        self.policy_filename = os.environ.get("POLICY_FILENAME", "policy.json")
        self.policy_public_key_file = os.environ.get("POLICY_PUBLIC_KEY_FILE", "")
        self.crl_filename = os.environ.get("CRL_FILENAME", "crl.pem")
        self.clients_conf_dir = Path(os.environ.get("CLIENTS_CONF_DIR", str(self.policy_dir / "clients.d")))
        self.clients_conf_filename = os.environ.get("CLIENTS_CONF_FILENAME", "aps_hub_managed.conf")
        self.server_cert_filename = os.environ.get("SERVER_CERT_FILENAME", "server.pem")
        self.server_key_filename = os.environ.get("SERVER_KEY_FILENAME", "server.key")
        self.ca_chain_filename = os.environ.get("CA_CHAIN_FILENAME", "ca-chain.pem")
        self.freeradius_service = os.environ.get("FREERADIUS_SERVICE", "freeradius")
        self.radius_group = os.environ.get("RADIUS_GROUP", "freerad")
        self.radius_adapter_path = Path(
            os.environ.get("RADIUS_ADAPTER_PATH", "/opt/certmanager/deploy/radius/authorize_policy.py")
        )
        self.request_timeout = float(os.environ.get("REQUEST_TIMEOUT_SECONDS", "30"))
        # Round 12 Z1 bridge: scripts/restore_check.py runs on this same
        # CM4 (deploy/backup-restore-check.service) but can't reach the
        # hub's ScheduledJobRun table directly -- it's a different host.
        # It drops its result here instead; this agent, which already
        # talks to the hub authenticated, forwards it on the next
        # check-in. Whichever user runs backup-restore-check.service
        # (topline-freeradius1 on fr1, certmanager-backup on fr2, per
        # that service's own header comment) needs write access to this
        # path -- a one-time host permission fix, not something this
        # script sets up.
        self.restore_check_result_path = Path(
            os.environ.get("RESTORE_CHECK_RESULT_PATH", "/var/lib/certmanager-agent/restore_check_result.json")
        )
        # Round 15 B1/B3: same bridge as restore_check_result_path above,
        # for scripts/release_deploy.py and scripts/check_release_drift.py.
        self.release_info_path = Path(
            os.environ.get("RELEASE_INFO_PATH", "/var/lib/certmanager-agent/release_info.json")
        )
        self.release_drift_result_path = Path(
            os.environ.get("RELEASE_DRIFT_RESULT_PATH", "/var/lib/certmanager-agent/release_drift_result.json")
        )
        self.hub_ca_bundle = _require_ca_bundle()
        self.policy_public_key_file = _require_file_env("POLICY_PUBLIC_KEY_FILE")
        # Where this script itself (and the app/ it imports) actually lives
        # -- resolved at runtime, not hardcoded, so self-update
        # (fetch_and_install_agent_update) writes to wherever it was
        # actually invoked from rather than assuming /opt/certmanager-agent.
        self.agent_install_dir = Path(__file__).resolve().parent


def _require_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise SystemExit(f"missing required environment variable: {name}")
    return value


def _require_file_env(name: str) -> str:
    value = _require_env(name)
    path = Path(value)
    if not path.is_file():
        raise SystemExit(f"{name} does not exist: {value}")
    try:
        if not path.read_bytes():
            raise OSError("file is empty")
    except OSError as exc:
        raise SystemExit(f"{name} is not readable: {value}: {exc}") from exc
    return value


def _require_ca_bundle() -> str:
    """HANDOFF-COMPLIANCE.md §5 (security defect): the hub's TLS cert is
    issued by the Arekushi intermediate, which isn't in the system trust
    store, so a bare requests.Session() fails verification against a real
    hub — and the obvious workaround under time pressure is verify=False,
    which exposes the CRL feed and CSR exchange to anyone on the network
    path. Fail closed: no bundle, no fallback to system trust, no
    fallback to no verification — just refuse to start."""
    value = os.environ.get("HUB_CA_BUNDLE")
    if not value:
        raise SystemExit("missing required environment variable: HUB_CA_BUNDLE")
    if not Path(value).is_file():
        raise SystemExit(f"HUB_CA_BUNDLE does not exist: {value}")
    return value


def _run(cmd: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str | None:
    if not path.exists():
        return None
    return _sha256_bytes(path.read_bytes())


def _freeradius_check() -> tuple[bool, str]:
    result = _run(["freeradius", "-XC"])
    ok = result.returncode == 0
    return ok, (result.stdout + result.stderr)[-2000:]


def _freeradius_reload(service: str) -> tuple[bool, str]:
    result = _run(["systemctl", "reload", service])
    return result.returncode == 0, (result.stdout + result.stderr)[-2000:]


def _freeradius_restart(service: str) -> tuple[bool, str]:
    """A reload (SIGHUP) doesn't reimport Python modules inside rlm_python3,
    so an adapter code change needs a real restart to take effect."""
    result = _run(["systemctl", "restart", service])
    return result.returncode == 0, (result.stdout + result.stderr)[-2000:]


def _freeradius_is_active(service: str) -> bool:
    result = _run(["systemctl", "is-active", "--quiet", service])
    return result.returncode == 0


class InstallState:
    """Tracks what's currently at CERT_DIR so a failed install can be
    rolled back byte-for-byte rather than just "reverted to nothing"."""

    def __init__(self, paths: list[Path]):
        self.paths = paths
        self._backup: dict[Path, bytes | None] = {}

    def snapshot(self) -> None:
        self._backup = {p: (p.read_bytes() if p.exists() else None) for p in self.paths}

    def restore(self) -> None:
        for path, content in self._backup.items():
            if content is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(content)


def _install_with_safety(cfg: Config, staged_files: dict[Path, bytes], label: str, restart: bool = False) -> bool:
    """Stage -> validate -> install -> reload/restart -> verify -> rollback
    on any failure. staged_files maps final path -> new content. Pass
    restart=True for changes a SIGHUP reload won't pick up (e.g. Python
    module source, per _freeradius_restart). Returns True on a verified
    successful install."""
    apply = _freeradius_restart if restart else _freeradius_reload

    live_paths = list(staged_files.keys())
    state = InstallState(live_paths)
    state.snapshot()

    staging_dir = cfg.state_dir / "staging"
    staging_dir.mkdir(parents=True, exist_ok=True)
    for path, content in staged_files.items():
        (staging_dir / path.name).write_bytes(content)

    try:
        for path, content in staged_files.items():
            path.write_bytes(content)
            if "key" in path.name:
                mode = 0o640
            elif path.name in (cfg.crl_filename, cfg.ca_chain_filename):
                # crl.pem has two independent writers: this agent's pull
                # path (certmgr-agent) and the hub's push path (crlpush,
                # via crlpush_forced_command.sh's `cp`). Both are in the
                # freerad group, but `cp` onto an existing file never
                # changes its owner/group -- whichever of the two creates
                # the file first fixes its owner for good. 0o644 denies
                # group-write, so if this agent creates it first the push
                # path can never update it again (confirmed broken on
                # topline-freeradius2, 18 Nov 2026). 0o664 keeps it
                # writable by both regardless of creation order.
                #
                # ca_chain_filename (the eap_tls ca_file) has the exact
                # same hazard: crlpush_forced_command.sh rewrites it in
                # place (`cat base crl > ca_file`) to merge the CRL in,
                # so whichever of this agent or crlpush creates it first
                # must not lock the other out (confirmed broken on
                # topline-freeradius1, 3-4 Dec 2026 -- this agent's own
                # renewal write left it at 0o644, silently blocking every
                # push-path CRL merge afterward).
                mode = 0o664
            else:
                mode = 0o644
            path.chmod(mode)
            # Writing a file here always sets its group to this process's
            # own primary group (certmgr-agent), which freeradius -XC --
            # run by the crlpush SSH user during a CRL push, see
            # crlpush_forced_command.sh -- cannot read even at mode 0o640.
            # crlpush is already in cfg.radius_group (same group FreeRADIUS
            # itself runs as); chgrp'ing every installed file to it keeps
            # server.key etc. readable regardless of which process wrote
            # the file last. Confirmed broken without this: freeradius -XC
            # silently failing permission-denied on server.key during
            # every push-path install, both boxes, 18 Nov 2026 -- harmless
            # only because check_crl is still off.
            if grp is not None:
                try:
                    radius_gid = grp.getgrnam(cfg.radius_group).gr_gid
                    os.chown(path, -1, radius_gid)
                except KeyError:
                    logger.warning("group %r not found, skipping chgrp on %s", cfg.radius_group, path)

        ok, detail = _freeradius_check()
        if not ok:
            logger.error("%s: freeradius -XC failed after staging, rolling back: %s", label, detail)
            state.restore()
            apply(cfg.freeradius_service)
            return False

        apply_ok, apply_detail = apply(cfg.freeradius_service)
        if not apply_ok:
            logger.error("%s: %s failed, rolling back: %s", label, "restart" if restart else "reload", apply_detail)
            state.restore()
            apply(cfg.freeradius_service)
            return False

        # Give the reload/restart a moment to take effect before checking.
        time.sleep(2)
        if not _freeradius_is_active(cfg.freeradius_service):
            logger.error("%s: freeradius not active after %s, rolling back", label, "restart" if restart else "reload")
            state.restore()
            apply(cfg.freeradius_service)
            return False

        logger.info("%s: installed and verified", label)
        return True
    except Exception:
        logger.exception("%s: unexpected error during install, rolling back", label)
        state.restore()
        apply(cfg.freeradius_service)
        return False


def _crl_next_update_epoch(crl_bytes: Path) -> int:
    result = _run(["openssl", "crl", "-in", str(crl_bytes), "-noout", "-nextupdate"])
    if result.returncode != 0:
        return 0
    # Output like "nextUpdate=Jan  1 00:00:00 2030 GMT"
    value = result.stdout.strip().split("=", 1)[-1]
    date_result = _run(["date", "-d", value, "+%s"])
    if date_result.returncode != 0:
        return 0
    try:
        return int(date_result.stdout.strip())
    except ValueError:
        return 0


def _hub_request(
    cfg: Config, session: requests.Session, method: str, path: str, **kwargs
) -> requests.Response:
    secondary = getattr(cfg, "hub_url_secondary", "")
    urls = [cfg.hub_url]
    if secondary and secondary != cfg.hub_url:
        urls.append(secondary)

    timeout = kwargs.pop("timeout", cfg.request_timeout)
    last_exc = None
    resp = None
    for i, url in enumerate(urls):
        full_url = f"{url}{path}"
        try:
            if method.upper() == "GET":
                get_fn = getattr(session, "get", None)
                if get_fn is None:
                    return None
                resp = get_fn(full_url, timeout=timeout, **kwargs)
            elif method.upper() == "POST":
                post_fn = getattr(session, "post", None)
                if post_fn is None:
                    return None
                resp = post_fn(full_url, timeout=timeout, **kwargs)
            else:
                req_fn = getattr(session, "request", None)
                if req_fn is None:
                    return None
                resp = req_fn(method, full_url, timeout=timeout, **kwargs)

            status_code = getattr(resp, "status_code", None)
            if isinstance(status_code, int) and status_code >= 500 and i < len(urls) - 1:
                logger.warning(
                    "hub %s returned %s, failing over to secondary hub", url, status_code
                )
                continue
            return resp
        except requests.RequestException as exc:
            last_exc = exc
            if i < len(urls) - 1:
                logger.warning(
                    "hub %s unreachable (%s), failing over to secondary hub", url, exc
                )
                continue
    if last_exc:
        raise last_exc
    return resp


def fetch_and_install_crl(cfg: Config, session: requests.Session, reported_etag: str | None) -> str | None:
    """Returns the new sha256 hex if a newer CRL was pulled and installed,
    None if unchanged or the pull/install failed (logged, not raised —
    a CRL pull failure isn't fatal to the rest of this run)."""
    headers = {"Authorization": f"Bearer {cfg.token}"}
    if reported_etag:
        headers["If-None-Match"] = reported_etag
    try:
        resp = _hub_request(cfg, session, "GET", "/api/site/crl", headers=headers, timeout=cfg.request_timeout)
    except requests.RequestException:
        logger.exception("CRL fetch failed")
        return None

    if resp.status_code == 304:
        logger.info("CRL unchanged")
        return None
    if resp.status_code != 200:
        logger.error("CRL fetch returned %s", resp.status_code)
        return None

    crl_bytes = resp.content
    staging_path = cfg.state_dir / "staging" / "crl_candidate.pem"
    staging_path.parent.mkdir(parents=True, exist_ok=True)
    staging_path.write_bytes(crl_bytes)

    # TRAP (§4.4): refuse to install a CRL whose nextUpdate is already in
    # the past — ported from deploy/crlpush_forced_command.sh's push-side
    # check, same logic, agent-side.
    next_update_epoch = _crl_next_update_epoch(staging_path)
    if next_update_epoch <= int(time.time()):
        logger.error("fetched CRL's nextUpdate is in the past (or unparseable) — refusing to install")
        return None

    live_path = cfg.cert_dir / cfg.crl_filename
    # rlm_eap_tls only loads CRLs concatenated INTO ca_file itself -- a
    # standalone crl.pem next to it is never read, so check_crl silently
    # never enforces anything (found live, P1 acceptance test, 25 Nov
    # 2026 -- same bug as crlpush_forced_command.sh's push-side install,
    # fixed there the same way: rebuild ca_file as pristine-base + CRL on
    # every install instead of leaving crl.pem unreferenced).
    ca_chain_path = cfg.cert_dir / cfg.ca_chain_filename
    ca_chain_base_path = cfg.cert_dir / (cfg.ca_chain_filename + ".base")
    if not ca_chain_base_path.exists() and ca_chain_path.exists():
        ca_chain_base_path.write_bytes(ca_chain_path.read_bytes())
    ca_chain_new = ca_chain_base_path.read_bytes() + crl_bytes if ca_chain_base_path.exists() else None

    staged = {live_path: crl_bytes}
    if ca_chain_new is not None:
        staged[ca_chain_path] = ca_chain_new

    # restart=True: a reload (SIGHUP) does not rebuild eap_tls's X509 CRL
    # store, so a just-revoked cert keeps authenticating after a reload --
    # confirmed live, 19 Nov 2026 (see crlpush_forced_command.sh for the
    # matching push-side fix and the acceptance test that found this).
    installed = _install_with_safety(cfg, staged, label="crl", restart=True)
    if not installed:
        return None
    return _sha256_bytes(crl_bytes)


def fetch_and_install_clients_conf(cfg: Config, session: requests.Session) -> bool:
    """Pulls this site's hub-managed AP client blocks and installs them to
    CLIENTS_CONF_DIR/CLIENTS_CONF_FILENAME, restart=True -- a reload does
    NOT pick up a clients.conf secret change (confirmed live on fr2, 23
    Nov 2026, same failure class as the 19 Nov CRL/X509 reload bug). The
    main clients.conf must $INCLUDE this file once, by hand, per
    deploy/radius/README.md's onboarding step -- this never touches
    clients.conf itself, so existing manually-managed client entries
    (localhost, any AP added before this system existed) are untouched."""
    headers = {"Authorization": f"Bearer {cfg.token}"}
    hash_file = cfg.state_dir / "clients_conf_hash.txt"

    etag = hash_file.read_text().strip() if hash_file.exists() else None
    if etag:
        headers["If-None-Match"] = etag

    try:
        resp = _hub_request(
            cfg, session, "GET", "/api/site/clients-conf", headers=headers, timeout=cfg.request_timeout
        )
    except requests.RequestException:
        logger.exception("clients.conf pull request failed")
        return False

    if resp is None:
        return True

    if resp.status_code == 304:
        logger.info("clients.conf (AP secrets) unchanged (304)")
        return True

    if resp.status_code != 200:
        logger.error("clients.conf pull failed: %s %s", resp.status_code, resp.text[:500])
        return False

    content = resp.content
    new_hash = resp.headers.get("ETag") or _sha256_bytes(content)

    cfg.clients_conf_dir.mkdir(parents=True, exist_ok=True)
    live_path = cfg.clients_conf_dir / cfg.clients_conf_filename
    installed = _install_with_safety(cfg, {live_path: content}, label="clients-conf", restart=True)

    if installed:
        hash_file.write_text(new_hash)
        logger.info("clients.conf (AP secrets) installed: sha256=%s", new_hash[:16])
        return True
    return False


def _is_ip(val: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(val)
        return True
    except ValueError:
        return False


def _san_entries(cn: str, extra_sans: list[str]) -> list[str]:
    """CN first, then each extra SAN, each rendered as IP: or DNS: per
    _is_ip -- an extra SAN can be an IP just as easily as a hostname."""
    values = [cn] + list(extra_sans)
    return [f"IP:{v}" if _is_ip(v) else f"DNS:{v}" for v in values]


def _generate_key_and_csr(cn: str, work_dir: Path, extra_sans: list[str] | None = None) -> tuple[Path, Path]:
    """Generates an EC P-256 key and CSR via openssl — never via a
    serialization path that could re-encrypt the key (§3.4 trap: the
    private key must never leave this box and must never end up
    password-protected, or FreeRADIUS's TLS stack rejects it).

    Round 13 B: extra_sans must survive BOTH the primary (-addext) path
    and the fallback for OpenSSL versions without -addext support. The
    fallback previously dropped SANs entirely rather than just the extras
    -- a box on an older OpenSSL would silently issue a single-SAN (or
    no-SAN) cert and Android would fail there with nothing in the logs
    pointing at why. The fallback here uses a temp -config file's
    [v3_req] section instead, which every OpenSSL version supports."""
    work_dir.mkdir(parents=True, exist_ok=True)
    key_path = work_dir / "server_new.key"
    csr_path = work_dir / "server_new.csr"

    keygen = _run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key_path)])
    if keygen.returncode != 0:
        raise RuntimeError(f"key generation failed: {keygen.stderr}")
    key_path.chmod(0o600)

    san_list = _san_entries(cn, extra_sans or [])
    san_val = ",".join(san_list)

    csr = _run([
        "openssl", "req", "-new", "-key", str(key_path), "-out", str(csr_path),
        "-subj", f"/CN={cn}",
        "-addext", f"subjectAltName = {san_val}",
    ])
    if csr.returncode != 0:
        config_path = work_dir / "server_new_req.cnf"
        config_path.write_text(
            "[req]\n"
            "distinguished_name = req_distinguished_name\n"
            "req_extensions = v3_req\n"
            "prompt = no\n\n"
            "[req_distinguished_name]\n"
            f"CN = {cn}\n\n"
            "[v3_req]\n"
            f"subjectAltName = {san_val}\n"
        )
        csr = _run([
            "openssl", "req", "-new", "-key", str(key_path), "-out", str(csr_path),
            "-config", str(config_path),
        ])
    if csr.returncode != 0:
        raise RuntimeError(f"CSR generation failed: {csr.stderr}")

    return key_path, csr_path


def renew_server_cert(cfg: Config, session: requests.Session) -> bool:
    work_dir = cfg.state_dir / "staging"
    try:
        key_path, csr_path = _generate_key_and_csr(cfg.site_cn, work_dir, extra_sans=cfg.site_extra_sans)
    except RuntimeError:
        logger.exception("could not generate key/CSR for server cert renewal")
        return False

    headers = {"Authorization": f"Bearer {cfg.token}"}
    payload = {"csr_pem": csr_path.read_text(), "request_id": str(uuid.uuid4())}
    try:
        resp = _hub_request(
            cfg, session, "POST", "/api/site/server-cert/renew", json=payload, headers=headers,
            timeout=cfg.request_timeout,
        )
    except requests.RequestException:
        logger.exception("server cert renewal request failed")
        return False

    if resp.status_code != 200:
        logger.error("server cert renewal rejected: %s %s", resp.status_code, resp.text[:500])
        return False

    data = resp.json()
    new_key = key_path.read_bytes()
    new_cert = data["cert_pem"].encode()
    new_chain = data.get("ca_chain_pem", "").encode()

    staged = {
        cfg.cert_dir / cfg.server_key_filename: new_key,
        cfg.cert_dir / cfg.server_cert_filename: new_cert,
    }
    if new_chain:
        # ca_chain_filename is also the eap_tls ca_file, which the CRL
        # pull path (fetch_and_install_crl) keeps rebuilt as base+CRL --
        # writing the pristine hub chain straight into it here would
        # silently drop the merged CRL until the next CRL pull. Refresh
        # the base alongside it and re-merge any CRL already on disk so
        # check_crl enforcement never has a gap after a cert renewal.
        ca_chain_base_path = cfg.cert_dir / (cfg.ca_chain_filename + ".base")
        staged[ca_chain_base_path] = new_chain
        crl_path = cfg.cert_dir / cfg.crl_filename
        live_chain = new_chain + crl_path.read_bytes() if crl_path.exists() else new_chain
        staged[cfg.cert_dir / cfg.ca_chain_filename] = live_chain

    return _install_with_safety(cfg, staged, label="server-cert")


def _read_restore_check_result(cfg: Config) -> dict | None:
    """Round 12 Z1 bridge: forward whatever scripts/restore_check.py
    last dropped at cfg.restore_check_result_path. Best-effort -- a
    missing or unreadable file just means nothing to forward this pass,
    not a check-in failure."""
    try:
        if not cfg.restore_check_result_path.exists():
            return None
        data = json.loads(cfg.restore_check_result_path.read_text())
        if "success" not in data or "checked_at" not in data:
            return None
        return {"success": bool(data["success"]), "checked_at": data["checked_at"]}
    except Exception:
        logger.exception("could not read restore_check_result_path -- skipping this pass")
        return None


def _read_json_result(path: Path, required_keys: tuple[str, ...]) -> dict | None:
    """Shared best-effort read for release_info.json / release_drift_result.json
    -- same contract as _read_restore_check_result: a missing or unreadable
    file just means nothing to forward this pass, never a check-in failure."""
    try:
        if not path.exists():
            return None
        data = json.loads(path.read_text())
        if not all(k in data for k in required_keys):
            return None
        return data
    except Exception:
        logger.exception(f"could not read {path} -- skipping this pass")
        return None


def run_once(cfg: Config) -> int:
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    session = requests.Session()
    session.verify = cfg.hub_ca_bundle
    headers = {"Authorization": f"Bearer {cfg.token}"}

    # Checked first, before anything else this pass does: a verified
    # install here only ever takes effect on the NEXT scheduled run (this
    # process already has the old code loaded in memory), so there's no
    # ordering hazard with the rest of this pass using newly-written files
    # mid-run.
    fetch_and_install_agent_update(cfg, session)

    reported_crl_sha256 = _sha256_file(cfg.cert_dir / cfg.crl_filename)
    server_cert_path = cfg.cert_dir / cfg.server_cert_filename
    server_cert_serial = _server_cert_serial(server_cert_path) if server_cert_path.exists() else None
    freeradius_ok = _freeradius_is_active(cfg.freeradius_service)
    restore_check_result = _read_restore_check_result(cfg)
    release_info = _read_json_result(cfg.release_info_path, ("tag", "commit", "deployed_at"))
    release_drift_result = _read_json_result(cfg.release_drift_result_path, ("clean", "checked_at"))

    try:
        resp = _hub_request(
            cfg,
            session,
            "POST",
            "/api/site/checkin",
            json={
                "agent_version": _read_agent_version(cfg),
                "freeradius_ok": freeradius_ok,
                "crl_sha256": reported_crl_sha256,
                "server_cert_serial": server_cert_serial,
                "restore_check_result": restore_check_result,
                "release_info": release_info,
                "release_drift_result": release_drift_result,
            },
            headers=headers,
            timeout=cfg.request_timeout,
        )
        resp.raise_for_status()
        checkin_data = resp.json()
    except requests.RequestException:
        logger.exception("checkin failed — will still try a CRL pull, since pull recovers on its own")
        checkin_data = {"newer_crl_available": True, "renewal_due": False}

    if checkin_data.get("newer_crl_available"):
        fetch_and_install_crl(cfg, session, reported_etag=None)

    if checkin_data.get("renewal_due"):
        renew_server_cert(cfg, session)

    # Synchronize signed network policy (B05)
    policy_ok = fetch_and_install_policy(cfg, session)

    # Synchronize the signed FreeRADIUS adapter source itself -- a code
    # change ships by redeploying the hub, every site then picks it up
    # here on its next poll, same pull-only trust model as the policy above.
    adapter_ok = fetch_and_install_radius_adapter(cfg, session)

    # AP shared secrets (handoff task M) -- separate file, restart=True
    # install, same safety as above; see fetch_and_install_clients_conf.
    clients_conf_ok = fetch_and_install_clients_conf(cfg, session)

    return 0 if (policy_ok and adapter_ok and clients_conf_ok) else 1


def _validate_cached_policy(cfg: Config, rev_file: Path) -> bool:
    """Validate the installed decoded policy before accepting an HTTP 304."""
    live_path = cfg.policy_dir / cfg.policy_filename
    try:
        payload = json.loads(live_path.read_text(encoding="utf-8"))
        if payload.get("schema_version") != 2 or payload.get("site_id") != cfg.site_id:
            raise ValueError("cached policy schema/site does not match local configuration")
        revision = payload.get("revision")
        recorded_revision = int(rev_file.read_text().strip())
        if not isinstance(revision, int) or revision != recorded_revision:
            raise ValueError("cached policy revision does not match recorded revision")
        expires_at = datetime.datetime.fromisoformat(payload["expires_at"])
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=datetime.timezone.utc)
        if expires_at <= datetime.datetime.now(datetime.timezone.utc):
            raise ValueError("cached policy lease has expired")
    except Exception as exc:
        logger.error("cached network policy is not usable: %s", exc)
        return False
    return True


def fetch_and_install_policy(cfg: Config, session: requests.Session) -> bool:
    headers = {"Authorization": f"Bearer {cfg.token}"}
    hash_file = cfg.state_dir / "policy_hash.txt"
    rev_file = cfg.state_dir / "policy_revision.txt"

    etag = hash_file.read_text().strip() if hash_file.exists() else None
    if etag:
        headers["If-None-Match"] = etag

    try:
        resp = _hub_request(
            cfg, session, "GET", "/api/site/network-policy", headers=headers, timeout=cfg.request_timeout
        )
    except requests.RequestException:
        logger.exception("network policy pull request failed")
        return False

    if resp is None:
        return True

    if resp.status_code == 304:
        if not _validate_cached_policy(cfg, rev_file):
            return False
        logger.info("network policy unchanged (304); cached lease remains valid")
        return True

    if resp.status_code != 200:
        logger.error("network policy pull failed: %s %s", resp.status_code, resp.text[:500])
        return False

    try:
        envelope = resp.json()
    except Exception:
        logger.exception("network policy payload was not valid JSON")
        return False

    try:
        from app import site_policy
        pub_key = site_policy.load_public_key_pem(Path(cfg.policy_public_key_file).read_bytes())
        current_rev = int(rev_file.read_text().strip()) if rev_file.exists() else None
        min_rev = current_rev if current_rev is not None else 1
        payload = site_policy.verify_policy_envelope(
            envelope,
            pub_key,
            expected_site_id=cfg.site_id,
            min_revision=min_rev,
        )
    except Exception as e:
        logger.error("network policy signature verification failed: %s", e)
        _send_policy_ack(cfg, session, revision=0, payload_hash=None, success=False, detail=str(e))
        return False

    new_hash = resp.headers.get("ETag") or hashlib.sha256(resp.content).hexdigest()
    old_hash = hash_file.read_text().strip() if hash_file.exists() else None
    if current_rev is not None and payload.get("revision") == current_rev and old_hash and new_hash != old_hash:
        detail = "same policy revision arrived with a different payload hash"
        logger.error(detail)
        _send_policy_ack(cfg, session, revision=current_rev, payload_hash=new_hash, success=False, detail=detail)
        return False

    policy_bytes = json.dumps(payload, indent=2).encode("utf-8")
    cfg.policy_dir.mkdir(parents=True, exist_ok=True)
    live_path = cfg.policy_dir / cfg.policy_filename
    installed = _install_with_safety(cfg, {live_path: policy_bytes}, label="network-policy")

    rev = payload.get("revision", 0)
    if installed:
        rev_file.write_text(str(rev))
        hash_file.write_text(new_hash)
        _send_policy_ack(cfg, session, revision=rev, payload_hash=new_hash, success=True, detail="Installed cleanly")
        return True
    else:
        _send_policy_ack(cfg, session, revision=rev, payload_hash=new_hash, success=False, detail="Installation safety check failed")
        return False


def _send_policy_ack(cfg: Config, session: requests.Session, revision: int, payload_hash: str | None, success: bool, detail: str) -> None:
    headers = {"Authorization": f"Bearer {cfg.token}"}
    try:
        _hub_request(
            cfg, session, "POST", "/api/site/network-policy/ack",
            json={
                "revision": revision,
                "payload_hash": payload_hash,
                "success": success,
                "detail": detail,
                "agent_version": _read_agent_version(cfg),
            },
            headers=headers,
            timeout=cfg.request_timeout,
        )
    except Exception:
        logger.warning("failed to send policy ack to hub")


def fetch_and_install_radius_adapter(cfg: Config, session: requests.Session) -> bool:
    """Pulls the hub's signed FreeRADIUS adapter source and installs it if
    changed. Verified the same way as the network policy -- Ed25519
    signature against the locally pinned POLICY_PUBLIC_KEY_FILE -- then
    staged through _install_with_safety(restart=True), so a bad bundle
    (fails freeradius -XC, or the service won't come back up) rolls back
    automatically and never leaves the adapter module in a broken state."""
    headers = {"Authorization": f"Bearer {cfg.token}"}
    hash_file = cfg.state_dir / "radius_adapter_hash.txt"

    etag = hash_file.read_text().strip() if hash_file.exists() else None
    if etag:
        headers["If-None-Match"] = etag

    try:
        resp = _hub_request(
            cfg, session, "GET", "/api/site/radius-adapter", headers=headers, timeout=cfg.request_timeout
        )
    except requests.RequestException:
        logger.exception("radius adapter pull request failed")
        return False

    if resp is None:
        return True

    if resp.status_code == 304:
        logger.info("radius adapter unchanged (304)")
        return True

    if resp.status_code == 404:
        logger.info("no radius adapter bundle published by hub")
        return True

    if resp.status_code != 200:
        logger.error("radius adapter pull failed: %s %s", resp.status_code, resp.text[:500])
        return False

    try:
        envelope = resp.json()
    except Exception:
        logger.exception("radius adapter payload was not valid JSON")
        return False

    try:
        from app import site_policy
        pub_key = site_policy.load_public_key_pem(Path(cfg.policy_public_key_file).read_bytes())
        payload = site_policy.verify_code_bundle_envelope(envelope, pub_key)
    except Exception as e:
        logger.error("radius adapter signature verification failed: %s", e)
        return False

    content = payload["content_bytes"]
    new_hash = payload["sha256"]

    if new_hash == etag:
        # Signed bundle matches what's already installed (e.g. after a
        # 200 without a matching If-None-Match comparison upstream).
        hash_file.write_text(new_hash)
        return True

    cfg.radius_adapter_path.parent.mkdir(parents=True, exist_ok=True)
    installed = _install_with_safety(
        cfg, {cfg.radius_adapter_path: content}, label="radius-adapter", restart=True
    )

    if installed:
        hash_file.write_text(new_hash)
        logger.info("radius adapter installed: sha256=%s version=%s", new_hash[:16], payload.get("version"))
        return True
    return False


AGENT_BUNDLE_MEMBERS = ["site_agent.py", "app/db.py", "app/site_policy.py"]


def _selfcheck_staged_agent(staged_dir: Path) -> tuple[bool, str]:
    """Runs the staged tree's own --selfcheck in a subprocess with
    PYTHONPATH set to it, exactly as the live systemd unit would invoke
    it (same PYTHONPATH=<install dir> pattern as site-agent.service) --
    proves the staged files import cleanly (app.db's SQLAlchemy models,
    app.site_policy's crypto imports) before anything live is touched. A
    bad bundle fails here, in a directory nothing reads from yet, never
    as a half-broken live install."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(staged_dir)
    result = subprocess.run(
        [sys.executable, str(staged_dir / "site_agent.py"), "--selfcheck"],
        capture_output=True, text=True, env=env, timeout=30,
    )
    return result.returncode == 0, (result.stdout + result.stderr)[-2000:]


def fetch_and_install_agent_update(cfg: Config, session: requests.Session) -> bool:
    """Pulls the hub's signed tarball of site_agent.py + the app/ modules
    it imports and installs it if changed (W2, closing the hand-copy
    agent deploy problem). Verified the same way as the policy and radius
    adapter -- Ed25519 signature, then a syntax + import self-check of
    the staged tree in complete isolation from the live install -- before
    anything is swapped in. A bundle that fails either check is simply
    not installed; the box keeps running whatever it was already running,
    which the next check-in already surfaces via a stale agent_version if
    that ever matters. No restart: this is a oneshot timer invocation, not
    a daemon, so the next scheduled run picks up the new code on its own."""
    headers = {"Authorization": f"Bearer {cfg.token}"}
    hash_file = cfg.state_dir / "agent_bundle_hash.txt"

    etag = hash_file.read_text().strip() if hash_file.exists() else None
    if etag:
        headers["If-None-Match"] = etag

    try:
        resp = _hub_request(cfg, session, "GET", "/api/site/agent-bundle", headers=headers, timeout=cfg.request_timeout)
    except requests.RequestException:
        logger.exception("agent bundle pull request failed")
        return False

    if resp is None:
        return True
    if resp.status_code == 304:
        logger.info("agent bundle unchanged (304)")
        return True
    if resp.status_code != 200:
        logger.error("agent bundle pull failed: %s %s", resp.status_code, resp.text[:500])
        return False

    try:
        envelope = resp.json()
    except Exception:
        logger.exception("agent bundle payload was not valid JSON")
        return False

    try:
        from app import site_policy
        pub_key = site_policy.load_public_key_pem(Path(cfg.policy_public_key_file).read_bytes())
        payload = site_policy.verify_code_bundle_envelope(envelope, pub_key, bundle_type="agent_bundle")
    except Exception as e:
        logger.error("agent bundle signature verification failed: %s", e)
        return False

    content = payload["content_bytes"]
    new_hash = payload["sha256"]
    new_version = payload.get("version", new_hash[:12])

    if new_hash == etag:
        hash_file.write_text(new_hash)
        return True

    staging_dir = cfg.state_dir / "agent-staging"
    if staging_dir.exists():
        shutil.rmtree(staging_dir)
    staging_dir.mkdir(parents=True)

    try:
        with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as tar:
            # Extract only the exact members expected, by name, rather than
            # tar.extractall -- sidesteps path-traversal/symlink tar members
            # entirely instead of depending on extractall's filter= kwarg
            # (Python 3.12+ only; this script's venv version isn't pinned).
            for member in AGENT_BUNDLE_MEMBERS:
                try:
                    info = tar.getmember(member)
                except KeyError:
                    logger.error("agent bundle missing expected member: %s", member)
                    return False
                if not info.isfile():
                    logger.error("agent bundle member %s is not a regular file", member)
                    return False
                extracted = tar.extractfile(info)
                if extracted is None:
                    logger.error("agent bundle member %s could not be read", member)
                    return False
                dest = staging_dir / member
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(extracted.read())
    except Exception:
        logger.exception("agent bundle tarball extraction failed")
        return False

    # The tarball carries only the files that actually change; app/ needs
    # __init__.py to import as a package at all, same as the one-time
    # `touch` in deploy/agent/README.md's install steps.
    (staging_dir / "app" / "__init__.py").touch()

    for member in AGENT_BUNDLE_MEMBERS:
        result = subprocess.run([sys.executable, "-m", "py_compile", str(staging_dir / member)], capture_output=True, text=True)
        if result.returncode != 0:
            logger.error("agent bundle: %s failed to compile: %s", member, result.stderr[-1000:])
            return False

    ok, detail = _selfcheck_staged_agent(staging_dir)
    if not ok:
        logger.error("agent bundle failed self-check, not installing: %s", detail)
        return False

    # Verified. Swap the live files -- previous copies kept one level
    # back for a human to compare/restore from if something still goes
    # wrong at runtime despite passing the checks above (a logic bug, not
    # an import/syntax one, is exactly what those checks can't catch).
    previous_dir = cfg.state_dir / "agent-previous"
    if previous_dir.exists():
        shutil.rmtree(previous_dir)
    previous_dir.mkdir(parents=True)
    for member in AGENT_BUNDLE_MEMBERS:
        live_path = cfg.agent_install_dir / member
        if live_path.exists():
            backup_path = previous_dir / member
            backup_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(live_path, backup_path)

    for member in AGENT_BUNDLE_MEMBERS:
        live_path = cfg.agent_install_dir / member
        live_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(staging_dir / member, live_path)

    hash_file.write_text(new_hash)
    (cfg.state_dir / "agent_version.txt").write_text(new_version)
    logger.info("agent bundle installed: sha256=%s version=%s", new_hash[:16], new_version)
    return True


def _server_cert_serial(cert_path: Path) -> str | None:
    result = _run(["openssl", "x509", "-in", str(cert_path), "-noout", "-serial"])
    if result.returncode != 0:
        return None
    # Output like "serial=1A2B3C" — hub stores decimal serials, so convert.
    hex_serial = result.stdout.strip().split("=", 1)[-1]
    try:
        return str(int(hex_serial, 16))
    except ValueError:
        return None


def _selfcheck() -> int:
    """Invoked as `site_agent.py --selfcheck` against a staged, not-yet-live
    copy (see _selfcheck_staged_agent) -- proves this exact file plus
    app/db.py and app/site_policy.py import cleanly from here, with no
    Config() (and so no HUB_URL/SITE_TOKEN/etc.) required at all, since a
    staged bundle being checked has none of that configured yet."""
    try:
        from app import db  # noqa: F401
        from app import site_policy  # noqa: F401
    except Exception as exc:
        print(f"selfcheck failed: {exc}", file=sys.stderr)
        return 1
    print("selfcheck ok")
    return 0


def main() -> int:
    if "--selfcheck" in sys.argv[1:]:
        return _selfcheck()
    cfg = Config()
    return run_once(cfg)


if __name__ == "__main__":
    sys.exit(main())
