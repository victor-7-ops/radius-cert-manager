from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest import mock

import pytest

from scripts import release_deploy
from scripts.release_manifest import ReleaseFile

_real_run = subprocess.run


def _only_mock_systemctl(cmd, **kw):
    """Lets real git calls through (release_manifest reads blobs via git
    show) while faking out systemctl so tests never touch the real
    service manager."""
    if cmd and cmd[0] == "systemctl":
        return mock.Mock(returncode=0)
    return _real_run(cmd, **kw)


def _capture(calls, cmd, **kw):
    calls.append(cmd)
    return _only_mock_systemctl(cmd, **kw)


def _init_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=repo, check=True)
    (repo / "a.service").write_text("version-1")
    subprocess.run(["git", "add", "a.service"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    subprocess.run(["git", "tag", "v1"], cwd=repo, check=True)
    return repo


def test_deploy_copies_changed_file_and_restarts_its_unit(tmp_path, monkeypatch):
    repo = _init_repo(tmp_path)
    install_path = tmp_path / "installed" / "a.service"
    files = (ReleaseFile("a.service", str(install_path), "a.timer"),)
    monkeypatch.setattr(release_deploy, "FILE_MAP", files)

    calls = []
    monkeypatch.setattr(
        release_deploy.subprocess, "run",
        lambda cmd, **kw: _capture(calls, cmd, **kw),
    )

    changed, manifest = release_deploy.deploy(str(repo), "v1")

    assert changed == ["a.service"]
    assert install_path.read_text() == "version-1"
    assert ["systemctl", "restart", "a.timer"] in calls
    assert ["systemctl", "daemon-reload"] in calls


def test_deploy_is_idempotent_second_run_changes_nothing(tmp_path, monkeypatch):
    repo = _init_repo(tmp_path)
    install_path = tmp_path / "installed" / "a.service"
    files = (ReleaseFile("a.service", str(install_path), "a.timer"),)
    monkeypatch.setattr(release_deploy, "FILE_MAP", files)
    monkeypatch.setattr(release_deploy.subprocess, "run", _only_mock_systemctl)

    release_deploy.deploy(str(repo), "v1")

    calls = []
    monkeypatch.setattr(
        release_deploy.subprocess, "run",
        lambda cmd, **kw: _capture(calls, cmd, **kw),
    )
    changed, _ = release_deploy.deploy(str(repo), "v1")

    assert changed == []
    assert [c for c in calls if c[0] == "systemctl"] == []


def test_deploy_only_restarts_unit_for_file_that_changed(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=repo, check=True)
    (repo / "a.service").write_text("a-content")
    (repo / "b.service").write_text("b-content")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    subprocess.run(["git", "tag", "v1"], cwd=repo, check=True)

    install_a = tmp_path / "installed" / "a.service"
    install_b = tmp_path / "installed" / "b.service"
    install_b.parent.mkdir(parents=True)
    install_b.write_text("b-content")  # already matches -- unchanged

    files = (
        ReleaseFile("a.service", str(install_a), "unit-a.timer"),
        ReleaseFile("b.service", str(install_b), "unit-b.timer"),
    )
    monkeypatch.setattr(release_deploy, "FILE_MAP", files)

    calls = []
    monkeypatch.setattr(
        release_deploy.subprocess, "run",
        lambda cmd, **kw: _capture(calls, cmd, **kw),
    )

    changed, _ = release_deploy.deploy(str(repo), "v1")

    assert changed == ["a.service"]
    assert ["systemctl", "restart", "unit-a.timer"] in calls
    assert ["systemctl", "restart", "unit-b.timer"] not in calls


def test_rollback_is_same_path_with_older_tag(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=repo, check=True)
    (repo / "a.service").write_text("old")
    subprocess.run(["git", "add", "a.service"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "v1"], cwd=repo, check=True)
    subprocess.run(["git", "tag", "v1"], cwd=repo, check=True)
    (repo / "a.service").write_text("new")
    subprocess.run(["git", "add", "a.service"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "v2"], cwd=repo, check=True)
    subprocess.run(["git", "tag", "v2"], cwd=repo, check=True)

    install_path = tmp_path / "installed" / "a.service"
    files = (ReleaseFile("a.service", str(install_path), ""),)
    monkeypatch.setattr(release_deploy, "FILE_MAP", files)
    monkeypatch.setattr(release_deploy.subprocess, "run", _only_mock_systemctl)

    release_deploy.deploy(str(repo), "v2")
    assert install_path.read_text() == "new"

    changed, _ = release_deploy.deploy(str(repo), "v1")
    assert changed == ["a.service"]
    assert install_path.read_text() == "old"
