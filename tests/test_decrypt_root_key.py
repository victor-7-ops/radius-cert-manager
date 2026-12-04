"""scripts/decrypt_root_key.py — dual-control reconstruction of the root
key passphrase from both witnesses' components."""

import importlib.util
import sys
from pathlib import Path

from app import pki

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "decrypt_root_key.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("decrypt_root_key", SCRIPT_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _make_encrypted_key(tmp_path, passphrase: str) -> Path:
    cert, key = pki.build_self_signed_ca("Test Root", 10)
    key_path = tmp_path / "root.key.pem"
    key_path.write_bytes(pki.private_key_to_encrypted_pem(key, passphrase.encode()))
    return key_path


def test_correct_components_decrypt(tmp_path, monkeypatch, capsys):
    key_path = _make_encrypted_key(tmp_path, "partA123partB456")
    module = _load_module()

    names = iter(["Witness A", "Witness B"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(names))
    parts = iter(["partA123", "partB456"])
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(parts))
    monkeypatch.setattr(sys, "argv", ["decrypt_root_key.py", "--key", str(key_path)])

    rc = module.main()
    assert rc == 0
    assert "Passphrase correct" in capsys.readouterr().out


def test_wrong_component_refuses(tmp_path, monkeypatch, capsys):
    key_path = _make_encrypted_key(tmp_path, "partA123partB456")
    module = _load_module()

    names = iter(["Witness A", "Witness B"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(names))
    parts = iter(["partA123", "wrong-part"])
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(parts))
    monkeypatch.setattr(sys, "argv", ["decrypt_root_key.py", "--key", str(key_path)])

    rc = module.main()
    assert rc == 1
    assert "Wrong passphrase" in capsys.readouterr().err


def test_out_writes_decrypted_copy(tmp_path, monkeypatch):
    key_path = _make_encrypted_key(tmp_path, "partA123partB456")
    out_path = tmp_path / "decrypted.key.pem"
    module = _load_module()

    names = iter(["Witness A", "Witness B"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(names))
    parts = iter(["partA123", "partB456"])
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(parts))
    monkeypatch.setattr(
        sys, "argv",
        ["decrypt_root_key.py", "--key", str(key_path), "--out", str(out_path)],
    )

    rc = module.main()
    assert rc == 0
    assert b"ENCRYPTED" not in out_path.read_bytes()
