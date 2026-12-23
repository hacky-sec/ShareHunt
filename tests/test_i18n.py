"""Language-layer tests."""
import pytest

from sharehunt import i18n, results, settings
from sharehunt.results import Share


@pytest.fixture(autouse=True)
def _restore_tr():
    yield
    i18n.set_language("Türkçe")  # back to Turkish after each test


def test_default_language_turkish():
    assert settings.defaults()["general"]["language"] == "Türkçe"


def test_english_source_as_is():
    i18n.set_language("English")
    assert i18n.t("Start scan") == "Start scan"


def test_translates_to_turkish():
    i18n.set_language("Türkçe")
    assert i18n.t("Start scan") == "Taramayı başlat"
    assert i18n.t("Public") == "Herkese açık"


def test_technical_terms_preserved():
    i18n.set_language("Türkçe")
    for term in ("SMB", "NFS", "FTP", "public", "WinRM", "iSCSI"):
        assert i18n.t(term) == term


def test_untranslated_text_pass_through():
    i18n.set_language("Türkçe")
    assert i18n.t("10.0.0.5 custom string") == "10.0.0.5 custom string"


def test_summary_by_language():
    shares = [Share("x", "SMB", "Read", True), Share("", "RDP", "", False)]
    i18n.set_language("Türkçe")
    assert results.summary(shares) == "1 paylaşım, 1 servis"
    i18n.set_language("English")
    assert results.summary(shares) == "1 share, 1 service"


def test_invalid_language_falls_to_turkish():
    i18n.set_language("Klingon")
    assert i18n.ACTIVE == "Türkçe"


def test_smb_coverage_english():
    i18n.set_language("English")
    complete, text = settings.smb_coverage("All (SMB1 - 3.1.1)", "Automatic", [445, 139])
    assert complete and "All covered" in text
