"""Sonuç kayıtları, adres/komut üretimi ve dışa aktarma."""
import csv
import ipaddress
import json
import shlex
from dataclasses import dataclass, field
from urllib.parse import quote

from . import dil


VARSAYILAN_PORT = {"SMB": 445, "NFS": 2049, "FTP": 21, "HTTP": 80, "HTTPS": 443, "RSYNC": 873, "SFTP": 22,
                   "RDP": 3389, "SMTP": 25, "SMTPS": 465, "MSSQL": 1433, "MYSQL": 3306, "POSTGRESQL": 5432, "ORACLE": 1521,
                   "MONGODB": 27017, "REDIS": 6379, "ELASTIC": 9200,
                   "ISCSI": 3260, "AFP": 548, "S3": 9000, "TFTP": 69, "LDAP": 389, "LDAPS": 636, "VNC": 5900,
                   "SNMP": 161, "TELNET": 23, "WINRM": 5985, "POP3": 110, "POP3S": 995, "IMAP": 143, "IMAPS": 993}
VERITABANLARI = {"MSSQL", "MYSQL", "POSTGRESQL", "ORACLE", "MONGODB", "REDIS", "ELASTIC"}
POSTA = {"SMTP", "SMTPS", "POP3", "POP3S", "IMAP", "IMAPS"}
# Paylaşım değil, "servis" sayılan ve dosya yöneticisiyle açılmayan protokoller.
SERVISLER = VERITABANLARI | POSTA | {"RDP", "VNC", "ISCSI", "LDAP", "LDAPS", "SNMP", "TELNET", "WINRM"}
# Şifreli değişken -> ana filtre.
_FILTRE = {"HTTPS": "HTTP", "SMTPS": "SMTP", "POP3S": "POP3", "IMAPS": "IMAP", "LDAPS": "LDAP"}


@dataclass
class Paylasim:
    ad: str
    servis: str
    erisim: str
    erisilebilir: bool
    port: int = 0  # 0: servisin varsayılan portu
    baslik: str = ""  # web sayfası başlığı

    @property
    def web(self):
        return self.servis in ("HTTP", "HTTPS")

    @property
    def db(self):
        return self.servis in VERITABANLARI

    @property
    def posta(self):
        return self.servis in POSTA

    @property
    def filtre(self):
        """Şifreli değişkeni ve tüm veritabanlarını ana filtreye bağlar."""
        return "DB" if self.db else _FILTRE.get(self.servis, self.servis)

    @property
    def tur(self):
        if self.servis in SERVISLER:
            return "servis"
        return "web" if self.web and not self.erisilebilir else "paylaşım"

    @property
    def gorunen_ad(self):
        if self.web or self.tur == "servis":
            return f":{self.port or VARSAYILAN_PORT[self.servis]}  {self.baslik or self.ad}"
        return self.ad


@dataclass
class Makine:
    ip: str
    ad: str = ""
    paylasimlar: list = field(default_factory=list)


ORNEK = [
    Makine("10.0.0.12", "FS01", [Paylasim("Muhasebe", "SMB", "Okuma", True), Paylasim("Yedek", "SMB", "Okuma", True),
                                 Paylasim("Yonetim", "SMB", "Reddedildi", False)]),
    Makine("10.0.0.20", "nas", [Paylasim("/export/ortak", "NFS", "Herkese açık", True),
                                Paylasim("/export/db", "NFS", "10.0.0.5 ile sınırlı", False),
                                Paylasim("/", "FTP", "Anonim", True),
                                Paylasim("/", "HTTP", "Giriş sayfası", False, 80, "Synology DiskStation"),
                                Paylasim("/yedekler", "HTTP", "Açık dizin", True, 8080),
                                Paylasim("/", "HTTPS", "Giriş sayfası", False, 443, "Synology DiskStation")]),
    Makine("10.0.0.31", "yazici-3", [Paylasim("/", "FTP", "Anonim", True)]),
    Makine("10.0.0.40", "DB01", [Paylasim("", "MSSQL", "Parola gerekli", False, 1433, "SQL Server 2019"),
                                 Paylasim("", "REDIS", "Parolasız", True, 6379, "Redis 6.2"),
                                 Paylasim("", "RDP", "NLA zorunlu", False, 3389, "DB01.sirket.local")]),
    Makine("10.0.0.41", "db02", [Paylasim("", "MYSQL", "Parola gerekli", False, 3306, "MySQL 8.0.36"),
                                 Paylasim("", "POSTGRESQL", "Parola gerekli", False, 5432, "PostgreSQL")]),
    Makine("10.0.0.50", "MAIL01", [Paylasim("", "SMTP", "Hesapsız gönderime açık", True, 25, "Microsoft Exchange"),
                                   Paylasim("", "SMTP", "Hesap gerekli", False, 587, "Microsoft Exchange"),
                                   Paylasim("", "SMTPS", "Hesap gerekli", False, 465, "Microsoft Exchange"),
                                   Paylasim("", "POP3", "STLS destekli", False, 110, "Dovecot"),
                                   Paylasim("", "IMAP", "STARTTLS destekli", False, 143, "Dovecot")]),
    Makine("10.0.5.21", "depo", [Paylasim("/sanal-makineler", "ISCSI", "Hedef açık (CHAP yok)", True, 3260, "iqn.2000-01.com.synology"),
                                 Paylasim("Ortak", "AFP", "Misafir erişimi", True, 548),
                                 Paylasim("yedekler", "S3", "Herkese açık kova", True, 9000, "MinIO"),
                                 Paylasim("/boot", "TFTP", "Yanıt veriyor", True, 69)]),
    Makine("10.0.0.10", "DC01", [Paylasim("", "LDAP", "Anonim bind açık", True, 389, "sirket.local"),
                                 Paylasim("", "LDAPS", "Hesap gerekli", False, 636, "sirket.local")]),
    Makine("10.0.5.60", "kamera-2", [Paylasim("", "VNC", "Parolasız ekran", True, 5900, "RealVNC"),
                                     Paylasim("", "TELNET", "Açık banner", True, 23, "BusyBox"),
                                     Paylasim("", "SNMP", "public ile okunuyor", True, 161, "HP LaserJet")]),
    Makine("10.0.0.15", "WIN11-01", [Paylasim("", "WINRM", "Negotiate; Basic kapalı", False, 5985, "Windows 11")]),
]


def ozet(paylasimlar):
    """Yalnızca gerçek paylaşımlar paylaşım sayılır: '4 paylaşım, 2 web, 1 servis'."""
    turler = [p.tur for p in paylasimlar]
    return ", ".join(f"{turler.count(t)} {dil.C(t)}" for t in ("paylaşım", "web", "servis") if t in turler) \
        or f"0 {dil.C('paylaşım')}"


def _ip_anahtar(ip):
    """Sıralama için: geçerli IPv4 sayıya, çözülemeyen değer sona."""
    try:
        return (0, int(ipaddress.IPv4Address(ip)))
    except (ipaddress.AddressValueError, ValueError):
        return (1, 0)


def altag(ip, uzunluk=24):
    """Bir IP'nin ait olduğu alt ağ etiketi, örn. '10.0.0.0/24'. IP değilse ip döner."""
    try:
        return f"{ipaddress.ip_network(f'{ip}/{uzunluk}', strict=False).network_address}/{uzunluk}"
    except ValueError:
        return ip


def grupla(makineler, uzunluk=24):
    """Makineleri alt ağa göre gruplar → alt ağ ve IP'ye göre sıralı [(etiket, [makine,...])]."""
    gruplar = {}
    for m in makineler:
        gruplar.setdefault(altag(m.ip, uzunluk), []).append(m)
    sirali = sorted(gruplar.items(), key=lambda kv: _ip_anahtar(kv[0].split("/", 1)[0]))
    for _etiket, uyeler in sirali:
        uyeler.sort(key=lambda m: _ip_anahtar(m.ip))
    return sirali


def _ozel_port(p):
    return p.port if p.port and p.port != VARSAYILAN_PORT.get(p.servis) else 0


def adres(m, p):
    if p.tur == "servis":
        sema = "http" if p.servis == "ELASTIC" else p.servis.lower()
        return f"{sema}://{m.ip}:{p.port or VARSAYILAN_PORT[p.servis]}"
    # Paylaşım adları uzak makineden gelir; özel karakterler kodlanır.
    return f"{p.servis.lower()}://{m.ip}{f':{_ozel_port(p)}' if _ozel_port(p) else ''}/{quote(p.ad.lstrip('/'))}"


def komut(m, p):
    if p.tur == "servis":
        ip, port = shlex.quote(m.ip), p.port or VARSAYILAN_PORT[p.servis]
        if p.posta:
            if p.servis == "SMTP" and port != 25:
                return f"openssl s_client -starttls smtp -crlf -connect {ip}:{port}"
            if p.servis.endswith("S") or port in (465, 993, 995):
                return f"openssl s_client -crlf -connect {ip}:{port}"
            return f"nc -v {ip} {port}"
        return {"RDP": f"xfreerdp3 /v:{ip}:{port}", "MSSQL": f"sqlcmd -S {ip},{port}",
                "MYSQL": f"mysql -h {ip} -P {port} -p", "POSTGRESQL": f"psql -h {ip} -p {port}",
                "MONGODB": f"mongosh --host {ip} --port {port}", "REDIS": f"redis-cli -h {ip} -p {port}",
                "ELASTIC": f"curl -i http://{ip}:{port}/", "VNC": f"vncviewer {ip}::{port}",
                "ISCSI": f"iscsiadm -m discovery -t sendtargets -p {ip}:{port}",
                "LDAP": f"ldapsearch -x -H ldap://{ip}:{port} -s base -b '' namingContexts",
                "LDAPS": f"ldapsearch -x -H ldaps://{ip}:{port} -s base -b '' namingContexts",
                "SNMP": f"snmpwalk -v2c -c public {ip}", "TELNET": f"telnet {ip} {port}",
                "WINRM": f"curl -i http://{ip}:{port}/wsman"}.get(p.servis, f"nmap -Pn -sV -p {port} {ip}")
    if p.servis == "SMB":
        port = f" -p {_ozel_port(p)}" if _ozel_port(p) else ""
        return "smbclient " + shlex.quote(f"//{m.ip}/{p.ad}") + port
    if p.servis == "NFS":
        return "showmount -e " + shlex.quote(m.ip)
    if p.web:
        return ("curl -ik " if p.servis == "HTTPS" else "curl -i ") + shlex.quote(adres(m, p))
    if p.servis == "RSYNC":
        return "rsync --list-only " + shlex.quote(adres(m, p))
    if p.servis == "SFTP":
        return "sftp " + (f"-P {_ozel_port(p)} " if _ozel_port(p) else "") + shlex.quote(m.ip)
    if p.servis == "AFP":
        return "gio mount " + shlex.quote(adres(m, p))
    if p.servis == "S3":
        return f"aws s3 ls --no-sign-request --endpoint-url http://{shlex.quote(m.ip)}:{p.port or 9000}"
    if p.servis == "TFTP":
        return "tftp " + shlex.quote(m.ip) + f" {p.port or 69}"
    return "ftp " + shlex.quote(m.ip) + (f" {_ozel_port(p)}" if _ozel_port(p) else "")


def suz(makineler, servisler, sadece_erisilebilir):
    sonuc = []
    for m in makineler:
        p = [x for x in m.paylasimlar if x.filtre in servisler and (x.erisilebilir or not sadece_erisilebilir)]
        if p:
            sonuc.append(Makine(m.ip, m.ad, p))
    return sonuc


def disa_aktar(makineler, dosya, bicim):
    satirlar = [{"ip": m.ip, "ad": m.ad, "servis": p.servis,
                 "port": str(p.port or VARSAYILAN_PORT.get(p.servis, "")), "paylasim": p.ad, "baslik": p.baslik, "erisim": p.erisim, "adres": adres(m, p)} for m in makineler for p in m.paylasimlar]
    if bicim == "JSON":
        with open(dosya, "w", encoding="utf-8") as d:
            json.dump(satirlar, d, ensure_ascii=False, indent=2)
        return
    with open(dosya, "w", encoding="utf-8-sig", newline="") as d:
        y = csv.DictWriter(d, ["ip", "ad", "servis", "port", "paylasim", "baslik", "erisim", "adres"])
        y.writeheader()
        for s in satirlar:
            # Uzak makineden gelen ad, tablo programında formül olarak çalışmasın.
            y.writerow({k: "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v for k, v in s.items()})
