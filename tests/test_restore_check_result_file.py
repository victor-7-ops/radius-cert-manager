"""Round 12 Z1 bridge: scripts/restore_check.py writes its result to a
local file for deploy/agent/site_agent.py to forward to the hub, since
it can't reach the hub's DB directly (different host)."""

import importlib.util
import json
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "restore_check.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("restore_check", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_write_result_for_agent_writes_success(tmp_path, monkeypatch):
    module = _load_module()
    result_path = tmp_path / "state" / "restore_check_result.json"
    monkeypatch.setenv("RESTORE_CHECK_RESULT_PATH", str(result_path))

    module._write_result_for_agent(True)

    data = json.loads(result_path.read_text())
    assert data["success"] is True
    assert "checked_at" in data


def test_write_result_for_agent_survives_unwritable_path(tmp_path, monkeypatch, capsys):
    module = _load_module()
    # A path under a file (not a directory) can never be created.
    bogus = tmp_path / "not_a_dir" / "result.json"
    (tmp_path / "not_a_dir").write_text("i am a file, not a directory")
    monkeypatch.setenv("RESTORE_CHECK_RESULT_PATH", str(bogus))

    module._write_result_for_agent(True)  # must not raise

    captured = capsys.readouterr()
    assert "FAILED to write" in captured.err
