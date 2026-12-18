"""Builds the site-agent code bundle GET /api/site/agent-bundle serves,
and derives its version from the bundle's own content (Round 20).

Previously both this bundle's served `version` and
app/fleet_health.py's CURRENT_AGENT_VERSION were the hub's own GIT_SHA.
That looked like one source of truth but wasn't: GIT_SHA changes on
EVERY commit to this repo, including ones that touch nothing in
AGENT_BUNDLE_FILES below (confirmed live, 18 Dec 2026 -- a commit that
only replaced a binary under app/static/ marked every site permanently
"agent_behind", because the hub's idea of "current" moved and the
already-installed agent's version obviously didn't). Hashing the bundle
itself fixes that: the version changes if and only if what the agent
would actually install changes.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import tarfile
from pathlib import Path

# Files a site agent needs to run itself (deploy/agent/README.md's Install
# section) -- (source path relative to repo root, path inside the tarball).
# Keep in sync with that README if the agent ever needs another app module.
AGENT_BUNDLE_FILES = [
    ("deploy/agent/site_agent.py", "site_agent.py"),
    ("app/db.py", "app/db.py"),
    ("app/site_policy.py", "app/site_policy.py"),
]


def _deterministic_tarinfo(info: tarfile.TarInfo) -> tarfile.TarInfo:
    # Zero out everything that varies between identical requests but
    # isn't actual content -- mtime especially, since a source file's
    # on-disk mtime can shift across container rebuilds/checkouts even
    # when its bytes don't. Without this, the tarball's sha256 (and so
    # the agent's "unchanged, do nothing" check, and now also the fleet
    # staleness check) never actually settles, which makes every single
    # pass reinstall / look stale forever (confirmed live, 1 Dec 2026 --
    # two runs, zero source changes, two different hashes).
    info.mtime = 0
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info


def build_tarball(source_dir: Path) -> bytes:
    buf = io.BytesIO()
    # gzip's own header embeds a wall-clock timestamp by default (same
    # entropy source as the TarInfo mtime above, one level further
    # down) -- mtime=0 here is what actually makes two builds of
    # identical content byte-for-byte identical, not just the tar
    # metadata around them.
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w|") as tar:
            for src_rel, arcname in AGENT_BUNDLE_FILES:
                tar.add(str(source_dir / src_rel), arcname=arcname, filter=_deterministic_tarinfo)
    return buf.getvalue()


def compute_version(source_dir: Path) -> str:
    """The value both GET /api/site/agent-bundle's `version` and
    fleet_health.CURRENT_AGENT_VERSION must agree on: the sha256 of the
    exact bytes the bundle route serves. Deterministic for identical
    source content regardless of mtimes or build time (see build_tarball)."""
    return hashlib.sha256(build_tarball(source_dir)).hexdigest()
