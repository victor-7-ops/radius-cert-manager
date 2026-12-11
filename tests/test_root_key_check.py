from cryptography.hazmat.primitives import serialization

from app import pki
from app.root_key_check import check_root_key_absence


def _write_key_pem(path, key):
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )


def test_root_key_absent_when_no_matching_key(tmp_path):
    root_cert, root_key = pki.build_self_signed_ca("Test Root", days=3650)
    unrelated_key = pki.generate_private_key()
    (tmp_path / "private").mkdir()
    _write_key_pem(tmp_path / "private" / "intermediate.key", unrelated_key)

    result = check_root_key_absence(tmp_path, root_cert)

    assert result.root_key_found is False
    assert result.matched_paths == []
    assert result.checked_file_count == 1


def test_root_key_found_when_present(tmp_path):
    root_cert, root_key = pki.build_self_signed_ca("Test Root", days=3650)
    (tmp_path / "private").mkdir()
    _write_key_pem(tmp_path / "private" / "root.key", root_key)

    result = check_root_key_absence(tmp_path, root_cert)

    assert result.root_key_found is True
    assert str(tmp_path / "private" / "root.key") in result.matched_paths


def test_root_key_found_despite_misleading_filename(tmp_path):
    """A root key renamed old.key.bak is still a root key -- matched by
    public key material, not filename or extension."""
    root_cert, root_key = pki.build_self_signed_ca("Test Root", days=3650)
    _write_key_pem(tmp_path / "old.key.bak", root_key)

    result = check_root_key_absence(tmp_path, root_cert)

    assert result.root_key_found is True
    assert str(tmp_path / "old.key.bak") in result.matched_paths


def test_unencrypted_unrelated_key_does_not_false_positive(tmp_path):
    root_cert, _root_key = pki.build_self_signed_ca("Test Root", days=3650)
    other_key = pki.generate_private_key()
    _write_key_pem(tmp_path / "server.key", other_key)

    result = check_root_key_absence(tmp_path, root_cert)

    assert result.root_key_found is False
    assert result.checked_file_count == 1
