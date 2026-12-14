"""W2 pull-based deploy (Round 15 B2/B4): fetch a tag from the appliance's
read-only clone, place only the files whose content actually changed, and
restart only the systemd units those files belong to.

Rollback is the same path with an older tag -- no special case. Idempotent:
running the same tag twice copies nothing and restarts nothing, since
comparison is by content hash, not by tag name.

Usage:
    python3 -m scripts.release_deploy --repo /opt/certmanager-deploy v2026.12.1

The repo at --repo is a bare or regular clone with a read-only deploy key
already installed (see deploy/W2-DEPLOY-KEY-SETUP.md) -- this script only
fetches and reads blobs, never pushes, never checks out a working tree.
"""

from __future__ import annotations

import argparse
import datetime
import json
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.release_manifest import FILE_MAP, build_manifest, hash_installed, read_git_blob, resolve_commit

RELEASE_INFO_PATH = Path("/var/lib/certmanager-agent/release_info.json")


def _fail(message: str) -> int:
    print(f"RELEASE DEPLOY FAILED: {message}", file=sys.stderr)
    return 1


def fetch_tags(repo: str) -> None:
    subprocess.run(["git", "-C", repo, "fetch", "--tags"], check=True)


def deploy(repo: str, ref: str) -> tuple[list[str], dict[str, str]]:
    """Returns (changed_repo_paths, manifest). Copies each changed file
    into place and restarts its unit; the caller writes release_info."""
    manifest = build_manifest(repo, ref, FILE_MAP)
    changed: list[str] = []
    units_to_restart: set[str] = set()

    for f in FILE_MAP:
        expected = manifest[f.repo_path]
        if hash_installed(f.install_path) == expected:
            continue
        data = read_git_blob(repo, ref, f.repo_path)
        install_path = Path(f.install_path)
        install_path.parent.mkdir(parents=True, exist_ok=True)
        install_path.write_bytes(data)
        changed.append(f.repo_path)
        if f.restart_unit:
            units_to_restart.add(f.restart_unit)

    unit_files_changed = any(f.repo_path.endswith((".service", ".timer")) for f in FILE_MAP if f.repo_path in changed)
    if unit_files_changed:
        subprocess.run(["systemctl", "daemon-reload"], check=True)
    for unit in sorted(units_to_restart):
        # "restart" not "reload" everywhere here deliberately -- these are
        # oneshot timers and a script the agent re-execs fresh each run,
        # never a long-lived process with reloadable in-memory state.
        subprocess.run(["systemctl", "restart", unit], check=True)

    return changed, manifest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("ref", help="git tag or commit to deploy")
    parser.add_argument("--repo", required=True, help="path to the appliance's read-only clone")
    args = parser.parse_args()

    try:
        fetch_tags(args.repo)
        commit = resolve_commit(args.repo, args.ref)
        changed, manifest = deploy(args.repo, args.ref)
    except subprocess.CalledProcessError as e:
        return _fail(str(e))

    RELEASE_INFO_PATH.parent.mkdir(parents=True, exist_ok=True)
    RELEASE_INFO_PATH.write_text(json.dumps({
        "tag": args.ref,
        "commit": commit,
        "deployed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "manifest": manifest,
    }))

    if changed:
        print(f"Deployed {args.ref} ({commit[:12]}): updated {', '.join(changed)}")
    else:
        print(f"Deployed {args.ref} ({commit[:12]}): already up to date, nothing changed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
