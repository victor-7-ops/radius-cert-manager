from __future__ import annotations

from scripts.check_release_drift import check_drift
from scripts.release_manifest import ReleaseFile, sha256_bytes


def test_check_drift_clean_when_installed_matches_manifest(tmp_path, monkeypatch):
    installed = tmp_path / "a.service"
    installed.write_text("content")
    files = (ReleaseFile("a.service", str(installed), ""),)
    monkeypatch.setattr("scripts.check_release_drift.FILE_MAP", files)

    release_info = {"tag": "v1", "manifest": {"a.service": sha256_bytes(b"content")}}
    result = check_drift(release_info)

    assert result["clean"] is True
    assert result["drifted_files"] == []
    assert result["release_tag"] == "v1"


def test_check_drift_flags_a_file_modified_after_deploy(tmp_path, monkeypatch):
    installed = tmp_path / "a.service"
    installed.write_text("content")
    files = (ReleaseFile("a.service", str(installed), ""),)
    monkeypatch.setattr("scripts.check_release_drift.FILE_MAP", files)

    release_info = {"tag": "v1", "manifest": {"a.service": sha256_bytes(b"content")}}
    assert check_drift(release_info)["clean"] is True

    installed.write_text("tampered")
    result = check_drift(release_info)
    assert result["clean"] is False
    assert result["drifted_files"] == ["a.service"]


def test_check_drift_empty_manifest_flags_everything(tmp_path, monkeypatch):
    files = (ReleaseFile("a.service", str(tmp_path / "a.service"), ""),)
    monkeypatch.setattr("scripts.check_release_drift.FILE_MAP", files)

    result = check_drift({"tag": None, "manifest": {}})
    assert result["clean"] is False
    assert result["drifted_files"] == ["a.service"]
