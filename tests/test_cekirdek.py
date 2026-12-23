import json

import pytest

from sharehunt import ayarlar, hedefler, sonuclar
from sharehunt.sonuclar import Makine, Paylasim


def test_karisik_ayirici_yorum_ve_aralik():
    h = hedefler.oku("# merkez\n10.0.0.0/24\n10.0.1.5, 10.0.1.6;10.0.1.7\n\n10.0.5.10 - 50 # kat 2\nfs01.sirket.local")
    assert h.adet == 254 + 3 + 41 + 1
    assert h.adlar == ["fs01.sirket.local"] and not h.hatalar


def test_cakisanlar_bir_kez_sayilir():
    assert hedefler.oku("10.0.0.0/24, 10.0.0.5, 10.0.0.1-10.0.0.9, 10.0.0.5").adet == 254


def test_hatali_girdi_satir_numarasiyla_gelir():
    h = hedefler.oku("10.0.0.1\n10.0.0.999, 10.0.0.2\n10.0.0.0/33\n10.0.0.9-3\nfe80::1")
    assert h.hatalar == [(2, "10.0.0.999"), (3, "10.0.0.0/33"), (4, "10.0.0.9-3"), (5, "fe80::1")]
    assert h.adet == 2


def test_tek_adresli_subnetler():
    assert [hedefler.oku(x).adet for x in ("10.0.0.1/32", "10.0.0.0/31", "10.0.0.7/30", "")] == [1, 2, 2, 0]


@pytest.mark.parametrize("kod", ["utf-8", "utf-8-sig", "utf-16"])
def test_windows_dosyasi(tmp_path, kod):
    d = tmp_path / "h.txt"
    d.write_bytes("10.0.0.1\r\n10.0.0.2".encode(kod))
    h = hedefler.dosyadan_oku(d)
    assert h.adet == 2 and not h.hatalar


def test_ayar_kaydet_yukle_ve_bozuk_deger(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert ayarlar.yukle() == ayarlar.varsayilanlar()
    a = ayarlar.varsayilanlar()
    a["smb"]["portlar"] = [445, 1445]
    ayarlar.kaydet(a)
    assert ayarlar.yukle() == a
    a["smb"]["bekleme"] = 999
    a["nfs"] = "bozuk"
    ayarlar.kaydet(a)
    y = ayarlar.yukle()
    assert y["smb"]["bekleme"] == 5 and y["smb"]["portlar"] == [445, 1445]
    assert y["nfs"] == ayarlar.varsayilanlar()["nfs"]
    open(ayarlar.yol(), "w").write("{")
    assert ayarlar.yukle() == ayarlar.varsayilanlar()


def test_port_oku():
    assert ayarlar.port_oku("445, 139;445 1445") == [445, 139, 1445]
    for kotu in ("", "0", "65536", "abc", "-1", "²"):
        with pytest.raises(ValueError):
            ayarlar.port_oku(kotu)


def test_uzak_ad_komutta_ve_adreste_kacirilir():
    m, p = Makine("10.0.0.1"), Paylasim("a b;$(id)", "SMB", "Okuma", True)
    assert sonuclar.komut(m, p) == "smbclient '//10.0.0.1/a b;$(id)'"
    assert sonuclar.adres(m, p) == "smb://10.0.0.1/a%20b%3B%24%28id%29"


def test_suzme():
    s = sonuclar.suz(sonuclar.ORNEK, {"SMB", "NFS"}, True)
    assert [(m.ip, len(m.paylasimlar)) for m in s] == [("10.0.0.12", 2), ("10.0.0.20", 1)]


def test_disa_aktarma(tmp_path):
    m = [Makine("10.0.0.1", "x", [Paylasim("=1+1", "SMB", "Okuma", True)])]
    sonuclar.disa_aktar(m, tmp_path / "a.csv", "CSV")
    sonuclar.disa_aktar(m, tmp_path / "a.json", "JSON")
    assert ",'=1+1," in (tmp_path / "a.csv").read_text("utf-8-sig")
    assert json.loads((tmp_path / "a.json").read_text())[0]["paylasim"] == "=1+1"


def test_web_satirlari():
    m = Makine("10.0.0.20")
    giris = Paylasim("/", "HTTPS", "Giriş sayfası", False, 443, "NAS")
    dizin = Paylasim("/yedekler", "HTTP", "Açık dizin", True, 8080)
    ozel = Paylasim("/", "HTTPS", "Giriş sayfası", False, 8443)
    assert [p.gorunen_ad for p in (giris, dizin, ozel)] == [":443  NAS", ":8080  /yedekler", ":8443  /"]
    assert [sonuclar.adres(m, p) for p in (giris, dizin, ozel)] == [
        "https://10.0.0.20/", "http://10.0.0.20:8080/yedekler", "https://10.0.0.20:8443/"]
    assert sonuclar.komut(m, giris) == "curl -ik https://10.0.0.20/"
    m.paylasimlar = [giris, dizin, Paylasim("x", "SMB", "Okuma", True)]
    assert [len(x.paylasimlar) for x in sonuclar.suz([m], {"HTTP"}, False)] == [2]
    assert sonuclar.suz([m], {"HTTP"}, True)[0].paylasimlar == [dizin]


def test_ozet():
    giris, dizin = Paylasim("/", "HTTP", "Giriş sayfası", False), Paylasim("/", "HTTP", "Açık dizin", True)
    assert [sonuclar.ozet(x) for x in ([giris, dizin], [giris], [dizin], [])] == [
        "1 paylaşım, 1 web", "1 web", "1 paylaşım", "0 paylaşım"]


def test_ozel_port_komutta():
    m = Makine("10.0.0.1")
    assert sonuclar.komut(m, Paylasim("a", "SMB", "", True, 1445)) == "smbclient //10.0.0.1/a -p 1445"
    assert sonuclar.komut(m, Paylasim("/", "FTP", "", True, 2121)) == "ftp 10.0.0.1 2121"
    assert sonuclar.komut(m, Paylasim("/", "FTP", "", True, 21)) == "ftp 10.0.0.1"


def test_smb_varsayilani_tum_windowslari_kapsar():
    s = ayarlar.varsayilanlar()["smb"]
    assert s["portlar"] == [445, 139] and s["koruma"] == "Otomatik"
    assert ayarlar.smb_kapsam(s["en_eski"], s["koruma"], s["portlar"])[0]


@pytest.mark.parametrize("sira, koruma, portlar, beklenen", [
    (1, "Otomatik", [445, 139], "2003"), (3, "Otomatik", [445], "Server 2012"),
    (0, "Şifreleme zorunlu", [445, 139], "2008"), (0, "İmzalama zorunlu", [445, 139], "İmzalamayı"),
    (0, "Otomatik", [445], "139 olmadan"), (0, "Otomatik", [139], "445 olmadan"),
    (0, "Otomatik", [1445], "bulunmaz")])
def test_smb_kapsamini_daraltan_ayarlar_bildirilir(sira, koruma, portlar, beklenen):
    tam, metin = ayarlar.smb_kapsam(list(ayarlar.SMB_KAPSAM)[sira], koruma, portlar)
    assert not tam and beklenen in metin


def test_db_ve_rdp_servis_sayilir_ve_suzulur():
    db = next(m for m in sonuclar.ORNEK if m.ad == "DB01")
    assert sonuclar.ozet(db.paylasimlar) == "3 servis"
    assert [p.servis for p in sonuclar.suz([db], {"DB"}, False)[0].paylasimlar] == ["MSSQL", "REDIS"]
    assert [p.servis for p in sonuclar.suz([db], {"DB", "RDP"}, True)[0].paylasimlar] == ["REDIS"]
    assert db.paylasimlar[0].gorunen_ad == ":1433  SQL Server 2019"
    assert [sonuclar.adres(db, p) for p in db.paylasimlar] == [
        "mssql://10.0.0.40:1433", "redis://10.0.0.40:6379", "rdp://10.0.0.40:3389"]
    assert sonuclar.komut(db, db.paylasimlar[2]) == "xfreerdp3 /v:10.0.0.40:3389"


def test_her_servisin_adresi_ve_komutu_var():
    m = Makine("10.0.0.1")
    for s in sonuclar.VARSAYILAN_PORT:
        p = Paylasim("x", s, "", True)
        assert "10.0.0.1" in sonuclar.adres(m, p) and "10.0.0.1" in sonuclar.komut(m, p)


def test_db_portu_bos_birakilabilir(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert ayarlar.port_oku(" ", bos=True) == []
    a = ayarlar.varsayilanlar()
    a["db"]["oracle"], a["smb"]["portlar"] = [], []
    ayarlar.kaydet(a)
    assert ayarlar.yukle()["db"]["oracle"] == [] and ayarlar.yukle()["smb"]["portlar"] == [445, 139]


def test_smtp_ve_posta_ayrisir():
    m = next(m for m in sonuclar.ORNEK if m.ad == "MAIL01")
    smtp = [p for p in m.paylasimlar if p.filtre == "SMTP"]
    assert len(smtp) == 3
    assert [p.filtre for p in m.paylasimlar] == ["SMTP", "SMTP", "SMTP", "POP3", "IMAP"]
    assert [p.port for p in sonuclar.suz([m], {"SMTP"}, True)[0].paylasimlar] == [25]
    assert [sonuclar.komut(m, p) for p in smtp] == [
        "nc -v 10.0.0.50 25", "openssl s_client -starttls smtp -crlf -connect 10.0.0.50:587",
        "openssl s_client -crlf -connect 10.0.0.50:465"]
    pop, imap = m.paylasimlar[3], m.paylasimlar[4]
    assert sonuclar.komut(m, pop) == "nc -v 10.0.0.50 110"
    assert sonuclar.komut(m, imap) == "nc -v 10.0.0.50 143"
    assert ayarlar.varsayilanlar()["smtp"]["relay"] is False


def test_mysql_ve_postgresql_ornegi():
    m = next(m for m in sonuclar.ORNEK if m.ad == "db02")
    assert [sonuclar.komut(m, p) for p in m.paylasimlar] == [
        "mysql -h 10.0.0.41 -P 3306 -p", "psql -h 10.0.0.41 -p 5432"]
    assert len(sonuclar.suz([m], {"DB"}, False)[0].paylasimlar) == 2 and not sonuclar.suz([m], {"DB"}, True)


def test_yeni_protokoller_tur_filtre_komut():
    makineler = {m.ad: m for m in sonuclar.ORNEK}
    depo = makineler["depo"]
    assert sonuclar.ozet(depo.paylasimlar) == "3 paylaşım, 1 servis"  # AFP,S3,TFTP paylaşım; iSCSI servis
    turler = {p.servis: p.tur for p in depo.paylasimlar}
    assert turler == {"ISCSI": "servis", "AFP": "paylaşım", "S3": "paylaşım", "TFTP": "paylaşım"}
    dc = makineler["DC01"]
    assert [p.filtre for p in dc.paylasimlar] == ["LDAP", "LDAP"]  # LDAPS -> LDAP
    assert sonuclar.komut(dc, dc.paylasimlar[1]).startswith("ldapsearch -x -H ldaps://10.0.0.10:636")
    kam = makineler["kamera-2"]
    assert sonuclar.komut(kam, kam.paylasimlar[0]) == "vncviewer 10.0.5.60::5900"
    assert sonuclar.komut(kam, kam.paylasimlar[2]) == "snmpwalk -v2c -c public 10.0.5.60"
    assert sonuclar.komut(makineler["depo"], depo.paylasimlar[2]) == "aws s3 ls --no-sign-request --endpoint-url http://10.0.5.21:9000"


def test_her_sema_bolumu_bir_filtre():
    # SEMA[1:] anahtarları ile filtre değerleri eşleşmeli (gizli protokol kalmasın)
    anahtarlar = {b[0].upper() for b in ayarlar.SEMA[1:]}
    for m in sonuclar.ORNEK:
        for p in m.paylasimlar:
            assert p.filtre in anahtarlar, (p.servis, p.filtre)


def test_rdp_tek_tanimli():
    assert sum(b[0] == "rdp" for b in ayarlar.SEMA) == 1
    assert ayarlar.varsayilanlar()["snmp"]["public"] is True


def test_altag_24():
    assert sonuclar.altag("10.0.5.60") == "10.0.5.0/24"
    assert sonuclar.altag("10.0.0.12") == "10.0.0.0/24"


def test_grupla_altaglara_ayirir_ve_siralar():
    ms = [Makine("10.0.5.60", "b"), Makine("10.0.0.20", "a"), Makine("10.0.0.5", "c")]
    gruplar = sonuclar.grupla(ms)
    etiketler = [e for e, _ in gruplar]
    assert etiketler == ["10.0.0.0/24", "10.0.5.0/24"]          # alt ağlar sıralı
    ilk_grup_ipleri = [m.ip for m in gruplar[0][1]]
    assert ilk_grup_ipleri == ["10.0.0.5", "10.0.0.20"]          # grup içi IP sıralı
    assert [m.ip for m in gruplar[1][1]] == ["10.0.5.60"]


def test_grupla_ornek_veri_iki_grup():
    gruplar = sonuclar.grupla(sonuclar.ORNEK)
    assert [e for e, _ in gruplar] == ["10.0.0.0/24", "10.0.5.0/24"]
