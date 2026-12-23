from sharehunt.kimlik import HESAPSIZ, ORTAK, OZEL, Hesap, Kimlikler


def test_ortak_hesap_varsayilan_olarak_yalniz_smbye_gider():
    k = Kimlikler()
    assert k.hesap("smb") is None and k.hata() is None
    k.ortak = Hesap("svc", "gizli")
    assert k.hesap("smb").kullanici == "svc"
    assert [k.hesap(p) for p in ("ftp", "http", "rsync", "sftp", "nfs")] == [None] * 5
    assert k.ozet() == "Hesaplar: SMB: svc"


def test_ozel_hesap_ortagin_yerine_gecer():
    k = Kimlikler()
    k.ortak, k.ozel["ftp"], k.kip["ftp"] = Hesap("svc"), Hesap("ftpci"), OZEL
    assert k.hesap("ftp").kullanici == "ftpci"
    k.kip["ftp"] = ORTAK
    assert k.hesap("ftp").kullanici == "svc"
    k.kip["ftp"] = k.kip["smb"] = HESAPSIZ
    assert k.ozet() == "Hesap yok, anonim denenecek"


def test_eksik_hesap_bildirilir():
    k = Kimlikler()
    k.kip["sftp"] = OZEL
    assert k.hata()[0] == "sftp"
    k.kip["sftp"] = ORTAK
    assert k.hata() == ("sftp", "ortak hesap boş")


def test_parola_yazdirilmaz():
    assert "gizli" not in repr(Hesap("a", "gizli"))


def test_dogrulama_turu_ortak_hesapta_da_gecerli():
    k = Kimlikler()
    k.ortak = Hesap("svc", "gizli", "SIRKET")
    k.ozel["smb"].dogrulama = "Yalnızca Kerberos"
    h = k.hesap("smb")
    assert (h.kullanici, h.alan, h.dogrulama) == ("svc", "SIRKET", "Yalnızca Kerberos")
