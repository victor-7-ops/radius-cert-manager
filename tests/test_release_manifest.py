from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from scripts.release_manifest import ReleaseFile, build_manifest, compare, hash_installed, sha256_bytes


def _init_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=repo, check=True)
    (repo / "a.service").write_text("v1")
    subprocess.run(["git", "add", "a.service"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    subprocess.run(["git", "tag", "v1"], cwd=repo, check=True)
    (repo / "a.service").write_text("v2")
    subprocess.run(["git", "add", "a.service"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "v2"], cwd=repo, check=True)
    subprocess.run(["git", "tag", "v2"], cwd=repo, check=True)
    return repo


def test_build_manifest_reads_blob_at_tag(tmp_path):
    repo = _init_repo(tmp_path)
    files = (ReleaseFile("a.service", str(tmp_path / "installed.service"), ""),)
    manifest = build_manifest(str(repo), "v1", files)
    assert manifest["a.service"] == sha256_bytes(b"v1")
    manifest2 = build_manifest(str(repo), "v2", files)
    assert manifest2["a.service"] == sha256_bytes(b"v2")


def test_hash_installed_missing_file_returns_none(tmp_path):
    assert hash_installed(str(tmp_path / "nope")) is None


def test_compare_flags_missing_and_mismatched_files(tmp_path):
    installed = tmp_path / "installed.service"
    files = (ReleaseFile("a.service", str(installed), ""),)
    manifest = {"a.service": sha256_bytes(b"expected")}

    assert compare(manifest, files) == ["a.service"]

    installed.write_bytes(b"wrong content")
    assert compare(manifest, files) == ["a.service"]

    installed.write_bytes(b"expected")
    assert compare(manifest, files) == []
