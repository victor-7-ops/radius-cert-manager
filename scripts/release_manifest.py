"""W2 release deploy/drift core (Round 15 B): shared hashing/comparison
logic for scripts/release_deploy.py and scripts/check_release_drift.py,
so the two can never silently disagree on what a file's hash means.

FILE_MAP lists everything a release touches on an appliance that is NOT
already self-updated by site_agent.py's own fetch_and_install_agent_update
pull (site_agent.py, app/db.py, app/site_policy.py) -- those already have
a working pull-and-verify path. This covers what's left: systemd unit
files and the radius policy helper, each paired with the systemd unit to
restart when it (or its own file) changes. A unit of "" means no restart
is needed (daemon-reload-only files or scripts the agent re-reads fresh
each run).
"""

from __future__ import annotations

import hashlib
import subprocess
from dataclasses import dataclass


@dataclass(frozen=True)
class ReleaseFile:
    repo_path: str  # path in the git repo, e.g. "deploy/agent/site-agent.service"
    install_path: str  # absolute path on the appliance
    restart_unit: str  # systemd unit to restart if this file changes, or ""


FILE_MAP: tuple[ReleaseFile, ...] = (
    ReleaseFile("deploy/agent/site-agent.service", "/etc/systemd/system/site-agent.service", "site-agent.timer"),
    ReleaseFile("deploy/agent/site-agent.timer", "/etc/systemd/system/site-agent.timer", "site-agent.timer"),
    ReleaseFile("deploy/radius/backup-restore-check.service", "/etc/systemd/system/backup-restore-check.service", "backup-restore-check.timer"),
    ReleaseFile("deploy/radius/backup-restore-check.timer", "/etc/systemd/system/backup-restore-check.timer", "backup-restore-check.timer"),
    ReleaseFile("deploy/radius/authorize_policy.py", "/opt/certmanager-agent/authorize_policy.py", ""),
    ReleaseFile("deploy/radius/release-drift-check.service", "/etc/systemd/system/release-drift-check.service", "release-drift-check.timer"),
    ReleaseFile("deploy/radius/release-drift-check.timer", "/etc/systemd/system/release-drift-check.timer", "release-drift-check.timer"),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_git_blob(repo: str, ref: str, repo_path: str) -> bytes:
    """Reads a file's content at a given ref without checking out a
    working tree -- the repo clone stays untouched between deploys."""
    result = subprocess.run(
        ["git", "-C", repo, "show", f"{ref}:{repo_path}"],
        capture_output=True, check=True,
    )
    return result.stdout


def resolve_commit(repo: str, ref: str) -> str:
    result = subprocess.run(
        ["git", "-C", repo, "rev-parse", ref],
        capture_output=True, check=True, text=True,
    )
    return result.stdout.strip()


def build_manifest(repo: str, ref: str, files: tuple[ReleaseFile, ...] = FILE_MAP) -> dict[str, str]:
    """path -> sha256, for every file in `files` as it exists at `ref`."""
    return {f.repo_path: sha256_bytes(read_git_blob(repo, ref, f.repo_path)) for f in files}


def hash_installed(install_path: str) -> str | None:
    try:
        with open(install_path, "rb") as fh:
            return sha256_bytes(fh.read())
    except FileNotFoundError:
        return None


def compare(manifest: dict[str, str], files: tuple[ReleaseFile, ...] = FILE_MAP) -> list[str]:
    """Returns repo_paths whose installed file doesn't match the manifest
    (missing or content differs) -- this is what deploy copies and what
    drift reports."""
    mismatched = []
    for f in files:
        expected = manifest.get(f.repo_path)
        actual = hash_installed(f.install_path)
        if expected is None or actual != expected:
            mismatched.append(f.repo_path)
    return mismatched
