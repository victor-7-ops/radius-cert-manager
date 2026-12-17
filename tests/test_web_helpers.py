from app.routes import web_helpers as h


def test_wants_legacy_pkcs12_below_android_12():
    assert h.wants_legacy_pkcs12("Mozilla/5.0 (Linux; Android 9; SM-G960F)") is True
    assert h.wants_legacy_pkcs12("Mozilla/5.0 (Linux; Android 11; Pixel 4)") is True


def test_wants_legacy_pkcs12_android_12_and_above_is_modern():
    assert h.wants_legacy_pkcs12("Mozilla/5.0 (Linux; Android 12; Pixel 6)") is False
    assert h.wants_legacy_pkcs12("Mozilla/5.0 (Linux; Android 14; Pixel 9)") is False


def test_wants_legacy_pkcs12_unparseable_or_missing_defaults_to_modern():
    assert h.wants_legacy_pkcs12("") is False
    assert h.wants_legacy_pkcs12("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)") is False
    assert h.wants_legacy_pkcs12("some-custom-client/1.0") is False
