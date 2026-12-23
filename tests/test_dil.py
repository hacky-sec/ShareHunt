"""Dil katmanı testleri."""
import pytest

from sharehunt import ayarlar, dil, sonuclar
from sharehunt.sonuclar import Paylasim


@pytest.fixture(autouse=True)
def _tr_geri():
    yield
    dil.ayarla("Türkçe")  # her testten sonra Türkçe'ye dön


def test_varsayilan_dil_turkce():
    assert ayarlar.varsayilanlar()["genel"]["dil"] == "Türkçe"


def test_turkce_kaynak_oldugu_gibi():
    dil.ayarla("Türkçe")
    assert dil.C("Taramayı başlat") == "Taramayı başlat"


def test_ingilizce_cevirir():
    dil.ayarla("English")
    assert dil.C("Taramayı başlat") == "Start scan"
    assert dil.C("Herkese açık") == "Public"


def test_teknik_terimler_korunur():
    dil.ayarla("English")
    for terim in ("SMB", "NFS", "FTP", "public", "WinRM", "iSCSI"):
        assert dil.C(terim) == terim


def test_cevrilmemis_metin_pass_through():
    dil.ayarla("English")
    assert dil.C("10.0.0.5 özel bir dize") == "10.0.0.5 özel bir dize"


def test_ozet_dile_gore():
    paylar = [Paylasim("x", "SMB", "Okuma", True), Paylasim("", "RDP", "", False)]
    dil.ayarla("Türkçe")
    assert sonuclar.ozet(paylar) == "1 paylaşım, 1 servis"
    dil.ayarla("English")
    assert sonuclar.ozet(paylar) == "1 shares, 1 services"


def test_gecersiz_dil_turkceye_duser():
    dil.ayarla("Klingon")
    assert dil.AKTIF == "Türkçe"


def test_smb_kapsam_ingilizce():
    dil.ayarla("English")
    tam, metin = ayarlar.smb_kapsam("Tümü (SMB1 - 3.1.1)", "Otomatik", [445, 139])
    assert tam and "All covered" in metin
