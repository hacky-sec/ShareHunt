"""Ayar şeması, doğrulama ve kayıt. Parola burada tutulmaz."""
import json
import os
import re
from dataclasses import dataclass

from . import dil


@dataclass(frozen=True)
class Alan:
    anahtar: str
    etiket: str
    tur: str  # bool, sayi, secim, port
    varsayilan: object
    alt: int = 0
    ust: int = 0
    secenekler: tuple = ()
    bos: bool = False  # port listesi boş bırakılabilir


def _b(a, e, v=True):
    return Alan(a, e, "bool", v)


def _n(a, e, v, alt, ust):
    return Alan(a, e, "sayi", v, alt, ust)


def _s(a, e, *o):
    return Alan(a, e, "secim", o[0], secenekler=tuple(o))


def _p(a, e, *v):
    return Alan(a, e, "port", list(v))


def _db(a, e, *v):
    return Alan(a, e, "port", list(v), bos=True)


_BAGLANTI = [_n("bekleme", "Bekleme (sn)", 5, 1, 60), _n("deneme", "Yeniden deneme", 1, 0, 3)]

# Seçenek -> kapsanan kuşak sayısı; kuşaklar en yeniden eskiye sıralı.
SMB_KAPSAM = {"Tümü (SMB1 - 3.1.1)": 4, "2008 ve sonrası (SMB 2.0+)": 3,
              "2012 ve sonrası (SMB 3.0+)": 2, "2016 ve sonrası (SMB 3.1.1)": 1}
_KUSAKLAR = ("Windows 10/11, Server 2016-2025", "Windows 8, Server 2012", "Vista/7, Server 2008", "XP, Server 2003")

# (anahtar, başlık, simge, varsayılan açık mı, [(grup, alanlar)])
SEMA = [
    ("genel", "Genel", "preferences-system-symbolic", True, [
        ("Tarama", [_n("eszamanli", "Aynı anda taranan makine", 32, 1, 128),
                    _n("port_es", "Aynı anda taranan port (toplam)", 48, 1, 256),
                    _b("pingsiz", "Ping'e yanıt vermeyenleri de dene")]),
        ("Sonuçlar", [_b("bos_goster", "Paylaşımı olmayan makineleri göster", False),
                      _s("bicim", "Dışa aktarma biçimi", "CSV", "JSON")]),
        ("Arayüz", [_s("dil", "Dil / Language", *dil.SECENEKLER)])]),
    ("smb", "SMB", "network-workgroup-symbolic", True, [
        ("Bağlantı", [_p("portlar", "Portlar", 445, 139), *_BAGLANTI]),
        ("Windows uyumluluğu", [
            _s("en_eski", "Windows sürümleri", *SMB_KAPSAM),
            _s("koruma", "Koruma", "Otomatik", "İmzalama zorunlu", "Şifreleme zorunlu")]),
        ("Oturum", [_b("hesap", "Verilen hesap"), _b("misafir", "Misafir"), _b("anonim", "Anonim")]),
        ("Sonuçlar", [_b("yonetim", "Yönetim paylaşımlarını göster (C$, ADMIN$)"),
                      _b("yazici", "Yazıcıları göster", False)])]),
    ("nfs", "NFS", "network-server-symbolic", True, [
        ("Bağlantı", [_p("portlar", "Portlar", 111, 2049), *_BAGLANTI]),
        ("Sonuçlar", [_b("kisitli", "Kısıtlı exportları göster"),
                      _b("vurgula", "Herkese açık exportları vurgula")])]),
    ("ftp", "FTP", "folder-remote-symbolic", True, [
        ("Bağlantı", [_p("portlar", "Portlar", 21, 2121), *_BAGLANTI, _b("ftps", "FTPS sunucularını bildir (990)")]),
        ("Oturum", [_b("anonim", "Anonim giriş"), _b("pasif", "Pasif mod")])]),
    ("http", "HTTP", "network-wired-symbolic", True, [
        ("Bağlantı", [_p("portlar", "HTTP portları", 80, 8080, 8000),
                      _p("tls_portlar", "HTTPS portları", 443, 8443), *_BAGLANTI]),
        ("Kontroller", [_b("baslik", "Sayfa başlığı ve sunucu adı"), _b("dizin", "Açık dizin listesi"),
                        _b("webdav", "WebDAV desteği"), _b("sertifika", "Geçersiz sertifikada devam et")])]),
    ("rsync", "rsync", "view-refresh-symbolic", True, [
        ("Bağlantı", [_p("portlar", "Portlar", 873), *_BAGLANTI]),
        ("Sonuçlar", [_b("moduller", "Hesapsız görülebilen modülleri listele")])]),
    ("sftp", "SFTP", "channel-secure-symbolic", False, [
        ("Bağlantı", [_p("portlar", "Portlar", 22), *_BAGLANTI]),
        ("Oturum", [_b("hesap", "Verilen hesapla klasörleri listele", False)])]),
    ("db", "DB", "drive-harddisk-symbolic", True, [
        ("Portlar (boş bırakılan taranmaz)", [
            _db("mssql", "SQL Server", 1433), _db("mysql", "MySQL / MariaDB", 3306), _db("postgres", "PostgreSQL", 5432),
            _db("oracle", "Oracle", 1521), _db("mongo", "MongoDB", 27017), _db("redis", "Redis", 6379),
            _db("elastic", "Elasticsearch", 9200)]),
        ("Bağlantı", list(_BAGLANTI)),
        ("Kontroller", [_b("browser", "SQL Server'ın diğer örneklerini sor (UDP 1434)"),
                        _b("parolasiz", "Parolasız erişimi bildir (MongoDB, Redis, Elasticsearch)")])]),
    ("smtp", "SMTP", "mail-unread-symbolic", True, [
        ("Bağlantı", [_p("portlar", "SMTP portları", 25, 587), _p("tls_portlar", "SMTPS portları", 465), *_BAGLANTI]),
        ("Kontroller", [_b("surum", "Sunucu adı ve sürümünü göster"), _b("starttls", "STARTTLS desteğini göster"),
                        _b("relay", "Hesapsız gönderime izni dene (e-posta göndermez, iz bırakır)", False)])]),
    ("pop3", "POP3", "mail-unread-symbolic", True, [
        ("Bağlantı", [_p("portlar", "POP3 portları", 110), _p("tls_portlar", "POP3S portları", 995), *_BAGLANTI]),
        ("Kontroller", [_b("surum", "Sunucu adı ve sürümünü göster"), _b("stls", "STLS desteğini göster")])]),
    ("imap", "IMAP", "mail-unread-symbolic", True, [
        ("Bağlantı", [_p("portlar", "IMAP portları", 143), _p("tls_portlar", "IMAPS portları", 993), *_BAGLANTI]),
        ("Kontroller", [_b("surum", "Sunucu adı ve sürümünü göster"), _b("starttls", "STARTTLS desteğini göster")])]),
    ("ldap", "LDAP", "system-users-symbolic", True, [
        ("Bağlantı", [_p("portlar", "LDAP portları", 389), _p("tls_portlar", "LDAPS portları", 636),
                      _p("gc_portlar", "Global Catalog", 3268, 3269), *_BAGLANTI]),
        ("Kontroller", [_b("anonim", "Anonim bind dene"), _b("base", "Base DN ve naming context'leri oku"),
                        _b("surum", "Sunucu ve etki alanı bilgisi")])]),
    ("vnc", "VNC", "video-display-symbolic", True, [
        ("Bağlantı", [_p("portlar", "Portlar", 5900, 5901, 5902), *_BAGLANTI]),
        ("Kontroller", [_b("parolasiz", "Parolasız ekranları bildir"),
                        _b("yontem", "Kimlik doğrulama türünü göster")])]),
    ("rdp", "RDP", "video-display-symbolic", True, [
        ("Bağlantı", [_p("portlar", "Portlar", 3389), *_BAGLANTI]),
        ("Kontroller", [_b("nla", "NLA zorunlu mu göster"), _b("sertifika", "Makine adını sertifikadan oku")])]),
    ("winrm", "WinRM", "system-run-symbolic", True, [
        ("Bağlantı", [_p("portlar", "HTTP portu", 5985), _p("tls_portlar", "HTTPS portu", 5986), *_BAGLANTI]),
        ("Kontroller", [_b("yontem", "Desteklenen kimlik doğrulama yöntemleri")])]),
    ("telnet", "Telnet", "utilities-terminal-symbolic", True, [
        ("Bağlantı", [_p("portlar", "Portlar", 23, 2323), *_BAGLANTI]),
        ("Kontroller", [_b("banner", "Karşılama (banner) metnini göster")])]),
    ("snmp", "SNMP", "network-wired-symbolic", True, [
        ("Bağlantı", [_p("portlar", "Portlar (UDP)", 161), *_BAGLANTI]),
        ("Topluluk adları (dene)", [_b("public", "public"), _b("private", "private"),
                                    _b("community", "community"), _b("manager", "manager")]),
        ("Sonuçlar", [_b("sysdescr", "Cihaz adı ve açıklamasını (sysDescr) oku")])]),
    ("iscsi", "iSCSI", "drive-multidisk-symbolic", True, [
        ("Bağlantı", [_p("portlar", "Portlar", 3260), *_BAGLANTI]),
        ("Kontroller", [_b("hedefler", "Hedef listesini (sendtargets) iste"),
                        _b("chap", "CHAP isteyen hedefleri de göster")])]),
    ("afp", "AFP", "folder-remote-symbolic", True, [
        ("Bağlantı", [_p("portlar", "Portlar", 548), *_BAGLANTI]),
        ("Sonuçlar", [_b("misafir", "Misafir (anonim) birimleri dene"),
                      _b("liste", "Birim listesini göster")])]),
    ("s3", "S3 / MinIO", "network-server-symbolic", True, [
        ("Bağlantı", [_p("portlar", "Portlar", 9000, 9001), *_BAGLANTI]),
        ("Kontroller", [_b("herkese", "Herkese açık kovaları listele"), _b("tls", "HTTPS üzerinden de dene")])]),
    ("tftp", "TFTP", "folder-download-symbolic", True, [
        ("Bağlantı", [_p("portlar", "Portlar (UDP)", 69), *_BAGLANTI]),
        ("Kontroller", [_b("dosya", "Yaygın dosya adlarını dene (iz bırakır)")])]),
]


def alanlar(bolum):
    return [a for _, grup in bolum[4] for a in grup]


def varsayilan_bolum(bolum):
    d = {a.anahtar: list(a.varsayilan) if a.tur == "port" else a.varsayilan for a in alanlar(bolum)}
    d["acik"] = bolum[3]
    return d


def varsayilanlar():
    return {b[0]: varsayilan_bolum(b) for b in SEMA}


def port_oku(metin, bos=False):
    """'445, 139' -> [445, 139]; geçersizse ValueError."""
    parcalar = [p for p in re.split(r"[\s,;]+", metin) if p]
    if bos and not parcalar:
        return []
    if not parcalar or not all(re.fullmatch(r"[0-9]{1,5}", p) and 0 < int(p) < 65536 for p in parcalar):
        raise ValueError(dil.C("virgülle ayrılmış geçerli portlar yaz"))
    return list(dict.fromkeys(map(int, parcalar)))


def smb_kapsam(en_eski, koruma, portlar):
    """(tam mı, açıklama): bu ayarlarla SMB konuşulabilen Windows kuşakları."""
    if not {445, 139} & set(portlar):
        return False, dil.C("445 ve 139 listede yok: standart Windows sunucuları bulunmaz.")
    n = SMB_KAPSAM[en_eski]
    if koruma == "Şifreleme zorunlu":  # şifreleme SMB 3.0 ile geldi
        n = min(n, 2)
    eksik = []
    if n < 4:
        eksik.append(dil.C("Atlanır: ") + "; ".join(_KUSAKLAR[n:]) + ".")
    if koruma == "İmzalama zorunlu":
        eksik.append(dil.C("İmzalamayı desteklemeyen veya kapatan sunucular atlanır."))
    if 139 not in portlar and n == 4:
        eksik.append(dil.C("139 olmadan yalnızca NetBIOS kullanan eski sunucular atlanır."))
    if 445 not in portlar:
        eksik.append(dil.C("445 olmadan NetBIOS'u kapalı sunucular atlanır."))
    if eksik:
        return False, " ".join(eksik)
    return True, dil.C("Hepsi kapsanıyor: XP / Server 2003'ten Windows 11 / Server 2025'e.")


def gecerli(a, d):
    if a.tur == "bool":
        return isinstance(d, bool)
    if a.tur == "sayi":
        return type(d) is int and a.alt <= d <= a.ust
    if a.tur == "secim":
        return d in a.secenekler
    return isinstance(d, list) and (bool(d) or a.bos) and all(type(p) is int and 0 < p < 65536 for p in d)


def yol():
    kok = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(kok, "sharehunt", "ayarlar.json")


def yukle():
    """Bozuk veya eksik değerlerin yerine varsayılanı koyar."""
    sonuc = varsayilanlar()
    try:
        with open(yol(), encoding="utf-8") as d:
            kayit = json.load(d)
    except (OSError, ValueError):
        dil.ayarla(sonuc["genel"]["dil"])
        return sonuc
    for b in SEMA:
        k = kayit.get(b[0]) if isinstance(kayit, dict) else None
        if not isinstance(k, dict):
            continue
        if isinstance(k.get("acik"), bool) and b[0] != "genel":
            sonuc[b[0]]["acik"] = k["acik"]
        for a in alanlar(b):
            if a.anahtar in k and gecerli(a, k[a.anahtar]):
                sonuc[b[0]][a.anahtar] = k[a.anahtar]
    dil.ayarla(sonuc["genel"]["dil"])
    return sonuc


def kaydet(ayar):
    os.makedirs(os.path.dirname(yol()), exist_ok=True)
    gecici = yol() + ".yeni"
    with open(gecici, "w", encoding="utf-8") as d:
        json.dump(ayar, d, ensure_ascii=False, indent=2)
    os.replace(gecici, yol())
