"""Tarama motoru: TCP port keşfi + protokol sorgulayıcıları.

Yalnızca yetkili iç testler içindir. Hedefe dosya yazılmaz; her hesap makine
başına bir kez denenir (kilitlenme önlenir); parola diske yazılmaz.
"""
import concurrent.futures
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import threading

from . import ayarlar
from .sonuclar import VERITABANLARI, Makine, Paylasim

# Karşılama (banner) okunan servisler: bağlanır bağlanmaz bir satır gönderirler.
_BANNER = {"SMTP", "SMTPS", "POP3", "POP3S", "IMAP", "IMAPS", "TELNET", "SFTP"}
# Makine başına bir kez sorgulanan servisler (port sayısından bağımsız).
_TEK = {"SMB", "NFS"}
# Servis -> ayar bölümü (bekleme süresi ve seçenekler için).
_BOLUM = {"SMB": "smb", "NFS": "nfs", "FTP": "ftp", "HTTP": "http", "HTTPS": "http", "RSYNC": "rsync",
          "SFTP": "sftp", "RDP": "rdp", "SMTP": "smtp", "SMTPS": "smtp", "POP3": "pop3", "POP3S": "pop3",
          "IMAP": "imap", "IMAPS": "imap", "LDAP": "ldap", "LDAPS": "ldap", "VNC": "vnc", "WINRM": "winrm",
          "TELNET": "telnet", "SNMP": "snmp", "ISCSI": "iscsi", "AFP": "afp", "S3": "s3", "TFTP": "tftp",
          "MSSQL": "db", "MYSQL": "db", "POSTGRESQL": "db", "ORACLE": "db", "MONGODB": "db",
          "REDIS": "db", "ELASTIC": "db"}
# SMB kapsam düzeyi -> smbclient "client min protocol".
_SMB_MIN = {4: "NT1", 3: "SMB2", 2: "SMB3", 1: "SMB3_11"}
_BASLIK = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def port_plani(ayar):
    """Etkin protokollere göre [(servis, port, tls, udp)] üretir; (servis,port) yinelenmez."""
    plan = []

    def ekle(bolum, anahtar, servis, tls=False, udp=False):
        b = ayar.get(bolum, {})
        if not b.get("acik"):
            return
        for p in b.get(anahtar, []):
            try:
                plan.append((servis, int(p), tls, udp))
            except (TypeError, ValueError):
                pass

    ekle("smb", "portlar", "SMB")
    ekle("nfs", "portlar", "NFS")
    ekle("ftp", "portlar", "FTP")
    if ayar.get("ftp", {}).get("acik") and ayar["ftp"].get("ftps"):
        plan.append(("FTP", 990, True, False))  # örtük FTPS
    ekle("http", "portlar", "HTTP")
    ekle("http", "tls_portlar", "HTTPS", tls=True)
    ekle("rsync", "portlar", "RSYNC")
    ekle("sftp", "portlar", "SFTP")
    db = ayar.get("db", {})
    if db.get("acik"):
        for anahtar, servis in (("mssql", "MSSQL"), ("mysql", "MYSQL"), ("postgres", "POSTGRESQL"),
                                ("oracle", "ORACLE"), ("mongo", "MONGODB"), ("redis", "REDIS"),
                                ("elastic", "ELASTIC")):
            for p in db.get(anahtar, []):
                try:
                    plan.append((servis, int(p), False, False))
                except (TypeError, ValueError):
                    pass
    ekle("rdp", "portlar", "RDP")
    ekle("smtp", "portlar", "SMTP")
    ekle("smtp", "tls_portlar", "SMTPS", tls=True)
    ekle("pop3", "portlar", "POP3")
    ekle("pop3", "tls_portlar", "POP3S", tls=True)
    ekle("imap", "portlar", "IMAP")
    ekle("imap", "tls_portlar", "IMAPS", tls=True)
    ekle("ldap", "portlar", "LDAP")
    ekle("ldap", "tls_portlar", "LDAPS", tls=True)
    ekle("ldap", "gc_portlar", "LDAP")
    ekle("vnc", "portlar", "VNC")
    ekle("winrm", "portlar", "WINRM")
    ekle("winrm", "tls_portlar", "WINRM", tls=True)
    ekle("telnet", "portlar", "TELNET")
    ekle("snmp", "portlar", "SNMP", udp=True)
    ekle("iscsi", "portlar", "ISCSI")
    ekle("afp", "portlar", "AFP")
    ekle("s3", "portlar", "S3")
    ekle("tftp", "portlar", "TFTP", udp=True)

    gorulen, benzersiz = set(), []
    for e in plan:
        if (e[0], e[1]) in gorulen:
            continue
        gorulen.add((e[0], e[1]))
        benzersiz.append(e)
    return benzersiz


def _baslik_bul(govde):
    m = _BASLIK.search(govde)
    return m.group(1).strip() if m else ""


def _tcp_acik(ip, port, sure, deneme=0):
    """Açıksa True. Yalnızca YANITSIZ (timeout) portlarda 'deneme' kez tekrar dener;
    'bağlantı reddedildi' kesin kapalıdır, boşuna beklenmez."""
    for _ in range(max(0, int(deneme)) + 1):
        try:
            with socket.create_connection((ip, int(port)), timeout=sure):
                return True
        except (TimeoutError, socket.timeout):
            continue  # yanıt yok: tekrar dene
        except OSError:
            return False  # reddedildi/erişilemez: kesin
    return False


def _banner_oku(ip, port, tls, servis, sure):
    """Açık porta bağlanıp karşılama satırını okur; servis olarak bildirir."""
    try:
        s = socket.create_connection((ip, int(port)), timeout=sure)
        s.settimeout(sure)
        if tls:
            s = ssl._create_unverified_context().wrap_socket(s)
        try:
            veri = s.recv(256)
        except OSError:
            veri = b""
        try:
            s.close()
        except OSError:
            pass
    except OSError:
        return [Paylasim("", servis, "Yanıt veriyor", False, int(port))]
    metin = ""
    if veri:
        satirlar = veri.decode("latin-1", "replace").splitlines()
        metin = (satirlar[0].strip() if satirlar else "")[:80]
    return [Paylasim("", servis, "Yanıt veriyor", False, int(port), baslik=metin)]


def _ad_coz(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


# --- SNMP v2c (asgari BER) ---
_SYSDESCR = bytes([0x2b, 6, 1, 2, 1, 1, 1, 0])  # 1.3.6.1.2.1.1.1.0 gövdesi


def _ber(tag, govde):
    n = len(govde)
    if n < 128:
        uzunluk = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        uzunluk = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + uzunluk + govde


def _ber_int(v):
    b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big") if v else b"\x00"
    return _ber(0x02, b)


def _ber_uzunluk(veri, k):
    """(değer, değerin başladığı indis) — kısa ve uzun biçim."""
    n = veri[k]
    if n < 128:
        return n, k + 1
    bayt = n & 0x7F
    return int.from_bytes(veri[k + 1:k + 1 + bayt], "big"), k + 1 + bayt


def _snmp_paket(topluluk):
    oid = _ber(0x06, _SYSDESCR)
    varbind = _ber(0x30, oid + _ber(0x05, b""))      # OID + NULL
    varbinds = _ber(0x30, varbind)
    pdu = _ber(0xA0, _ber_int(1) + _ber_int(0) + _ber_int(0) + varbinds)  # GetRequest
    return _ber(0x30, _ber_int(1) + _ber(0x04, topluluk.encode()) + pdu)  # version v2c=1


def _snmp_sysdescr(veri):
    """Yanıttan sysDescr metnini çıkarır; bulunamazsa ''."""
    i = veri.find(_SYSDESCR)
    if i < 0:
        return ""
    k = i + len(_SYSDESCR)
    if k < len(veri) and veri[k] == 0x04:  # OCTET STRING
        ln, bas = _ber_uzunluk(veri, k + 1)
        return veri[bas:bas + ln].decode("latin-1", "replace")
    return ""


class Tarama:
    """Arka planda IP listesini tarar; sonuçları geri çağırılarla iletir.

    on_host(Makine), on_ilerleme(tarandi, toplam, yanit), on_bitti(durduruldu_mu)
    geri çağırıları İŞÇİ İŞ PARÇACIĞINDAN çağrılır; GTK'da GLib.idle_add ile sarmalayın.
    """

    def __init__(self, ipler, ayar, kimlik, on_host, on_ilerleme, on_bitti):
        self.ipler = list(ipler)
        self.ayar = ayar
        self.kimlik = kimlik
        self.on_host = on_host
        self.on_ilerleme = on_ilerleme
        self.on_bitti = on_bitti
        self._dur = threading.Event()
        self._is = None
        self._port_ex = None  # paylaşılan port tarama havuzu (_calis kurar)

    def baslat(self):
        self._is = threading.Thread(target=self._calis, daemon=True)
        self._is.start()

    def durdur(self):
        self._dur.set()

    def _sure(self, servis):
        bolum = _BOLUM.get(servis, "genel")
        try:
            return float(self.ayar.get(bolum, {}).get("bekleme", 5)) or 5.0
        except (TypeError, ValueError):
            return 5.0

    def _calis(self):
        plan = port_plani(self.ayar)  # TCP + UDP (SNMP/TFTP) birlikte
        toplam, tarandi, yanit = len(self.ipler), 0, 0
        isci = max(1, int(self.ayar.get("genel", {}).get("eszamanli", 32) or 1))
        bos_goster = bool(self.ayar.get("genel", {}).get("bos_goster", False))
        # Port tarama için paylaşılan tek havuz: toplam iş parçacığı ≈ isci + port_es
        # ile sınırlı kalır (makine başına ayrı havuz açılsa isci×port_es'e çıkardı).
        self._port_ex = concurrent.futures.ThreadPoolExecutor(max_workers=self._port_es())
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=isci)
        try:
            gelecek = {ex.submit(self._host, ip, plan): ip for ip in self.ipler}
            for f in concurrent.futures.as_completed(gelecek):
                if self._dur.is_set():
                    break
                tarandi += 1
                try:
                    m = f.result()
                except Exception:
                    m = None
                if m and (m.paylasimlar or bos_goster):
                    if m.paylasimlar:
                        yanit += 1
                    self.on_host(m)
                self.on_ilerleme(tarandi, toplam, yanit)
        finally:
            ex.shutdown(wait=False, cancel_futures=True)
            self._port_ex.shutdown(wait=False, cancel_futures=True)
        self.on_bitti(self._dur.is_set())

    def _port_es(self):
        try:
            return max(1, int(self.ayar.get("genel", {}).get("port_es", 48) or 1))
        except (TypeError, ValueError):
            return 48

    def _deneme(self, servis):
        bolum = _BOLUM.get(servis, "genel")
        try:
            return max(0, int(self.ayar.get(bolum, {}).get("deneme", 0)))
        except (TypeError, ValueError):
            return 0

    def _host(self, ip, plan):
        yapilan, paylar = set(), []
        if self._dur.is_set():
            return Makine(ip)
        tcp = [e for e in plan if not e[3]]
        udp = [e for e in plan if e[3]]

        def _dene(e):  # tek TCP portu dener; açıksa (servis, port, tls), değilse None
            servis, port, tls, _udp = e
            if self._dur.is_set():
                return None
            return (servis, port, tls) if _tcp_acik(ip, port, self._sure(servis), self._deneme(servis)) else None

        # TCP port tarama fazı: paylaşılan havuzda paralel (asıl darboğaz kapalı/filtreli
        # portları beklemek). Havuz yoksa (doğrudan test çağrısı) seri çalışır.
        if self._port_ex is not None and len(tcp) > 1:
            sonuc = list(self._port_ex.map(_dene, tcp))  # map plan sırasını korur
        else:
            sonuc = [_dene(e) for e in tcp]
        acik = [s for s in sonuc if s]

        # TCP listeleme fazı: makine başına SIRAYLA (kilitlenmeyi önleyen "makine başına tek deneme").
        for servis, port, tls in acik:
            if self._dur.is_set():
                break
            if servis in _TEK:
                if servis in yapilan:
                    continue
                yapilan.add(servis)
            try:
                paylar += self._enum(ip, servis, port, tls)
            except Exception:
                paylar.append(Paylasim("", servis, "Yanıt veriyor", False, int(port)))

        # UDP (SNMP/TFTP): bağlantısız; yalnızca yanıt verirse sonuç eklenir.
        for servis, port, _tls, _udp in udp:
            if self._dur.is_set():
                break
            try:
                paylar += self._enum_udp(ip, servis, port)
            except Exception:
                pass
        return Makine(ip, _ad_coz(ip) if paylar else "", paylar)

    def _enum_udp(self, ip, servis, port):
        if servis == "SNMP":
            return self._snmp(ip, port)
        if servis == "TFTP":
            return self._tftp(ip, port)
        return []

    def _snmp(self, ip, port):
        """Seçili topluluk adlarını dener; yanıt veren = o adla okunuyor (v2c)."""
        snmp = self.ayar.get("snmp", {})
        adlar = [c for c in ("public", "private", "community", "manager") if snmp.get(c, True)]
        sure = self._sure("SNMP")
        for c in adlar:
            if self._dur.is_set():
                break
            yanit = self._snmp_get(ip, port, c, sure)
            if yanit is not None:
                desc = yanit if snmp.get("sysdescr", True) else ""
                baslik = (c + (" · " + desc if desc else ""))[:80]
                return [Paylasim("", "SNMP", "Topluluk adıyla okunuyor", True, int(port), baslik=baslik)]
        return []

    def _tftp(self, ip, port):
        """RRQ ile yanıt verirse TFTP canlıdır; DATA gelirse dosya okunabilir."""
        tftp, sure = self.ayar.get("tftp", {}), self._sure("TFTP")
        sonda = "sharehunt-probe.bin"
        adaylar = (["startup-config", "running-config", "pxelinux.0"] if tftp.get("dosya", False) else []) + [sonda]
        canli = False
        for ad in adaylar:
            if self._dur.is_set():
                break
            op = self._tftp_rrq(ip, port, ad, sure)
            if op is None:
                continue
            canli = True
            if op == 3 and ad != sonda:  # DATA: dosya okunabilir
                return [Paylasim(ad, "TFTP", "Dosya okunabilir", True, int(port))]
        return [Paylasim("", "TFTP", "Yanıt veriyor", True, int(port))] if canli else []

    @staticmethod
    def _tftp_rrq(ip, port, ad, sure):
        """RRQ gönderir; yanıt opcode'u (3=DATA, 5=ERROR) veya None."""
        paket = struct.pack(">H", 1) + ad.encode() + b"\x00octet\x00"
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(sure)
            s.sendto(paket, (ip, int(port)))
            veri, _ = s.recvfrom(516)
        except OSError:
            return None
        finally:
            if s is not None:
                s.close()
        return struct.unpack(">H", veri[:2])[0] if len(veri) >= 2 else None

    @staticmethod
    def _snmp_get(ip, port, topluluk, sure):
        """sysDescr metni (yanıt varsa, boş olabilir) veya None (yanıt yok)."""
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(sure)
            s.sendto(_snmp_paket(topluluk), (ip, int(port)))
            veri, _ = s.recvfrom(2048)
        except OSError:
            return None
        finally:
            if s is not None:
                s.close()
        return _snmp_sysdescr(veri)

    def _enum(self, ip, servis, port, tls):
        if servis == "SMB":
            return self._smb(ip, port)
        if servis == "NFS":
            return self._nfs(ip, port)
        if servis == "FTP":
            return self._ftp(ip, port, tls)
        if servis in ("HTTP", "HTTPS"):
            return self._http(ip, port, tls)
        if servis in VERITABANLARI:
            return self._db(ip, servis, port)
        if servis in ("LDAP", "LDAPS"):
            return self._ldap(ip, port, tls)
        if servis in ("SMTP", "SMTPS"):
            return self._smtp(ip, port, tls)
        if servis in ("POP3", "POP3S", "IMAP", "IMAPS"):
            return self._posta(ip, port, tls, servis)
        if servis == "VNC":
            return self._vnc(ip, port)
        if servis == "RDP":
            return self._rdp(ip, port)
        if servis == "WINRM":
            return self._winrm(ip, port, tls)
        if servis == "RSYNC":
            return self._rsync(ip, port)
        if servis == "S3":
            return self._s3(ip, port)
        if servis == "AFP":
            return self._afp(ip, port)
        if servis in _BANNER:
            return _banner_oku(ip, port, tls, servis, self._sure(servis))
        return [Paylasim("", servis, "Yanıt veriyor", False, int(port))]

    def _db(self, ip, servis, port):
        """Parolasız erişim denetimi (ayar açıksa): Redis, Elasticsearch, MongoDB."""
        if self.ayar.get("db", {}).get("parolasiz", True):
            sure = self._sure(servis)
            if servis == "REDIS":
                return self._redis(ip, port, sure)
            if servis == "ELASTIC":
                return self._elastic(ip, port, sure)
            if servis == "MONGODB":
                return self._mongo(ip, port, sure)
        return [Paylasim("", servis, "Yanıt veriyor", False, int(port))]

    def _redis(self, ip, port, sure):
        try:
            s = socket.create_connection((ip, int(port)), timeout=sure)
            s.settimeout(sure)
            s.sendall(b"PING\r\n")
            veri = s.recv(128)
            s.close()
        except OSError:
            return [Paylasim("", "REDIS", "Yanıt veriyor", False, int(port))]
        t = veri.decode("latin-1", "replace")
        if t.startswith("+PONG"):
            return [Paylasim("", "REDIS", "Parolasız", True, int(port))]
        if "NOAUTH" in t or "WRONGPASS" in t or "auth" in t.lower():
            return [Paylasim("", "REDIS", "Parola gerekli", False, int(port))]
        return [Paylasim("", "REDIS", "Yanıt veriyor", False, int(port))]

    def _elastic(self, ip, port, sure):
        import urllib.error
        import urllib.request
        req = urllib.request.Request("http://%s:%s/" % (ip, int(port)), headers={"User-Agent": "sharehunt"})
        try:
            r = urllib.request.urlopen(req, timeout=sure)
            r.read(200)
            r.close()
            return [Paylasim("", "ELASTIC", "Parolasız", True, int(port))]
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                return [Paylasim("", "ELASTIC", "Parola gerekli", False, int(port))]
            return [Paylasim("", "ELASTIC", "Yanıt veriyor", False, int(port))]
        except OSError:
            return [Paylasim("", "ELASTIC", "Yanıt veriyor", False, int(port))]

    @staticmethod
    def _bson(doc):
        govde = b""
        for k, v in doc.items():
            ad = k.encode() + b"\x00"
            if isinstance(v, int):
                govde += b"\x10" + ad + struct.pack("<i", v)
            else:
                deg = v.encode() + b"\x00"
                govde += b"\x02" + ad + struct.pack("<i", len(deg)) + deg
        govde += b"\x00"
        return struct.pack("<i", 4 + len(govde)) + govde

    def _mongo(self, ip, port, sure):
        # OP_MSG ile listDatabases: yetki istenirse "Parola gerekli", listelenirse "Parolasız".
        belge = self._bson({"listDatabases": 1, "$db": "admin"})
        yuk = struct.pack("<i", 0) + b"\x00" + belge
        msj = struct.pack("<iiii", 16 + len(yuk), 1, 0, 2013) + yuk
        try:
            s = socket.create_connection((ip, int(port)), timeout=sure)
            s.settimeout(sure)
            s.sendall(msj)
            veri = s.recv(4096)
            s.close()
        except OSError:
            return [Paylasim("", "MONGODB", "Yanıt veriyor", False, int(port))]
        low = veri.lower()
        if b"requires authentication" in low or b"unauthorized" in low:
            return [Paylasim("", "MONGODB", "Parola gerekli", False, int(port))]
        if b"databases" in low or b"totalsize" in low:
            return [Paylasim("", "MONGODB", "Parolasız", True, int(port))]
        return [Paylasim("", "MONGODB", "Yanıt veriyor", False, int(port))]

    # Anonim simple bind (LDAPv3): msgID 1, name "", [0] "" — iyi bilinen 14 baytlık istek.
    _LDAP_BIND = bytes.fromhex("300c020101600702010304008000")

    @staticmethod
    def _ldap_sonuc(veri):
        """BindResponse resultCode (0=başarı) veya None."""
        i = veri.find(b"\x61")  # [APPLICATION 1] BindResponse
        if 0 <= i and veri[i + 2:i + 4] == b"\x0a\x01":  # ENUMERATED resultCode
            return veri[i + 4]
        return None

    def _ldap(self, ip, port, tls):
        servis = "LDAPS" if tls else "LDAP"
        if not self.ayar.get("ldap", {}).get("anonim", True):
            return [Paylasim("", servis, "Yanıt veriyor", False, int(port))]
        sure = self._sure(servis)
        try:
            s = socket.create_connection((ip, int(port)), timeout=sure)
            s.settimeout(sure)
            if tls:
                s = ssl._create_unverified_context().wrap_socket(s)
            s.sendall(self._LDAP_BIND)
            veri = s.recv(256)
            s.close()
        except OSError:
            return [Paylasim("", servis, "Yanıt veriyor", False, int(port))]
        rc = self._ldap_sonuc(veri)
        if rc == 0:
            return [Paylasim("", servis, "Anonim bind açık", True, int(port))]
        if rc is not None:
            return [Paylasim("", servis, "Anonim bind kapalı", False, int(port))]
        return [Paylasim("", servis, "Yanıt veriyor", False, int(port))]

    @staticmethod
    def _oku(s):
        try:
            return s.recv(1024).decode("latin-1", "replace")
        except OSError:
            return ""

    def _smtp(self, ip, port, tls):
        smtp = self.ayar.get("smtp", {})
        sure = self._sure("SMTP")
        servis = "SMTPS" if tls else "SMTP"
        banner, ozellikler, relay = "", [], False
        s = None
        try:
            s = socket.create_connection((ip, int(port)), timeout=sure)
            s.settimeout(sure)
            if tls:
                s = ssl._create_unverified_context().wrap_socket(s)
            banner = self._oku(s).strip()
            s.sendall(b"EHLO sharehunt.local\r\n")
            ehlo = self._oku(s)
            if smtp.get("starttls", True) and "STARTTLS" in ehlo.upper():
                ozellikler.append("STARTTLS")
            if smtp.get("relay", False):
                relay = self._smtp_relay(s)
            try:
                s.sendall(b"QUIT\r\n")
            except OSError:
                pass
        except OSError:
            if s is not None:
                s.close()
            return [Paylasim("", servis, "Yanıt veriyor", False, int(port))]
        finally:
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        baslik = banner[:80] if smtp.get("surum", True) else ""
        if ozellikler:
            baslik = (baslik + " · " + ", ".join(ozellikler)).strip(" ·")
        if relay:
            return [Paylasim("", servis, "Hesapsız gönderime açık", True, int(port), baslik=baslik)]
        return [Paylasim("", servis, "Yanıt veriyor", False, int(port), baslik=baslik)]

    def _smtp_relay(self, s):
        """MAIL FROM/RCPT TO ile dış alana geçiş kabul ediliyor mu (DATA GÖNDERİLMEZ)."""
        try:
            s.sendall(b"MAIL FROM:<probe@example.com>\r\n")
            if not self._oku(s).startswith("250"):
                return False
            s.sendall(b"RCPT TO:<probe@example.net>\r\n")
            cevap = self._oku(s)
            s.sendall(b"RSET\r\n")
            self._oku(s)
            return cevap[:3] in ("250", "251")
        except OSError:
            return False

    def _posta(self, ip, port, tls, servis):
        """POP3/IMAP: karşılamadan sürüm, CAPA/CAPABILITY'den STLS/STARTTLS desteği."""
        pop3 = servis in ("POP3", "POP3S")
        bolum = self.ayar.get("pop3" if pop3 else "imap", {})
        sure = self._sure(servis)
        banner, caps = "", ""
        s = None
        try:
            s = socket.create_connection((ip, int(port)), timeout=sure)
            s.settimeout(sure)
            if tls:
                s = ssl._create_unverified_context().wrap_socket(s)
            banner = self._oku(s).strip()
            if not tls:
                s.sendall(b"CAPA\r\n" if pop3 else b"a1 CAPABILITY\r\n")
                caps = self._oku(s)
            try:
                s.sendall(b"QUIT\r\n" if pop3 else b"a2 LOGOUT\r\n")
            except OSError:
                pass
        except OSError:
            if s is not None:
                s.close()
            return [Paylasim("", servis, "Yanıt veriyor", False, int(port))]
        finally:
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        baslik = banner[:80] if bolum.get("surum", True) else ""
        istenen = "STLS" if pop3 else "STARTTLS"
        ayar_ac = bolum.get("stls", True) if pop3 else bolum.get("starttls", True)
        if ayar_ac and istenen in caps.upper():
            baslik = (baslik + " · " + istenen).strip(" ·")
        return [Paylasim("", servis, "Yanıt veriyor", False, int(port), baslik=baslik)]

    def _s3(self, ip, port):
        """S3/MinIO: anonim GET / listeleme açık mı (ListBucketResult) yoksa reddedilmiş mi."""
        import urllib.error
        import urllib.request
        sure = self._sure("S3")
        req = urllib.request.Request("http://%s:%s/" % (ip, int(port)), headers={"User-Agent": "sharehunt"})
        try:
            r = urllib.request.urlopen(req, timeout=sure)
            govde = r.read(2048).decode("latin-1", "replace")
            sunucu = r.headers.get("Server", "")
            r.close()
        except urllib.error.HTTPError as e:
            govde = ""
            try:
                govde = e.read(1024).decode("latin-1", "replace")
            except Exception:
                pass
            if "AccessDenied" in govde or e.code in (401, 403):
                return [Paylasim("", "S3", "Erişim reddedildi", False, int(port))]
            return [Paylasim("", "S3", "Yanıt veriyor", False, int(port))]
        except OSError:
            return [Paylasim("", "S3", "Yanıt veriyor", False, int(port))]
        if "ListBucketResult" in govde or "ListAllMyBucketsResult" in govde:
            return [Paylasim("", "S3", "Anonim listelenebilir", True, int(port), baslik=sunucu[:80])]
        return [Paylasim("", "S3", "Yanıt veriyor", False, int(port), baslik=sunucu[:80])]

    # DSI GetStatus: flags=0(istek) komut=3 requestID=1, kalan uzunluk alanları 0.
    _AFP_GETSTATUS = bytes.fromhex("00030001000000000000000000000000")

    def _afp(self, ip, port):
        """AFP DSIGetStatus: sunucu adı ve AFP sürümlerini okur (kimlik gerektirmez)."""
        sure = self._sure("AFP")
        s = None
        try:
            s = socket.create_connection((ip, int(port)), timeout=sure)
            s.settimeout(sure)
            s.sendall(self._AFP_GETSTATUS)
            veri = s.recv(1024)
        except OSError:
            return [Paylasim("", "AFP", "Yanıt veriyor", False, int(port))]
        finally:
            if s is not None:
                s.close()
        # Yanıttaki okunur ASCII dizilerinden ilk anlamlıyı başlık yap.
        metin = re.sub(rb"[^\x20-\x7e]+", b" ", veri[16:]).decode("latin-1", "replace").strip()
        baslik = metin[:80]
        return [Paylasim("", "AFP", "Yanıt veriyor", False, int(port), baslik=baslik)]

    def _vnc(self, ip, port):
        """RFB el sıkışması: güvenlik türü 1 (None) → kimliksiz erişim."""
        vnc = self.ayar.get("vnc", {})
        sure = self._sure("VNC")
        s = None
        try:
            s = socket.create_connection((ip, int(port)), timeout=sure)
            s.settimeout(sure)
            selam = s.recv(12)  # "RFB 003.008\n"
            if not selam.startswith(b"RFB"):
                return [Paylasim("", "VNC", "Yanıt veriyor", False, int(port))]
            s.sendall(selam)
            n = s.recv(1)
            turler = s.recv(n[0]) if n and n[0] else b""
        except OSError:
            return [Paylasim("", "VNC", "Yanıt veriyor", False, int(port))]
        finally:
            if s is not None:
                s.close()
        surum = selam.decode("latin-1", "replace").strip()
        baslik = surum if vnc.get("yontem", True) else ""
        if vnc.get("parolasiz", True) and 1 in turler:
            return [Paylasim("", "VNC", "Kimliksiz erişim", True, int(port), baslik=baslik)]
        if turler:
            return [Paylasim("", "VNC", "Parola gerekli", False, int(port), baslik=baslik)]
        return [Paylasim("", "VNC", "Yanıt veriyor", False, int(port), baslik=baslik)]

    # X.224 Connection Request + RDP Negotiation (SSL|HYBRID istenir)
    _RDP_CR = bytes.fromhex("030000130ee00000000000010008000300000000")

    def _rdp(self, ip, port):
        rdp = self.ayar.get("rdp", {})
        sure = self._sure("RDP")
        s = None
        try:
            s = socket.create_connection((ip, int(port)), timeout=sure)
            s.settimeout(sure)
            s.sendall(self._RDP_CR)
            veri = s.recv(64)
        except OSError:
            return [Paylasim("", "RDP", "Yanıt veriyor", False, int(port))]
        finally:
            if s is not None:
                s.close()
        if not rdp.get("nla", True):
            return [Paylasim("", "RDP", "Yanıt veriyor", False, int(port))]
        i = veri.find(b"\x02\x00\x08\x00")  # RDP_NEG_RSP başlığı
        if 0 <= i and i + 8 <= len(veri):
            secilen = int.from_bytes(veri[i + 4:i + 8], "little")
            if secilen & 0x02:
                return [Paylasim("", "RDP", "NLA zorunlu", False, int(port))]
            if secilen & 0x01:
                return [Paylasim("", "RDP", "TLS, NLA yok", False, int(port))]
            return [Paylasim("", "RDP", "Şifresiz RDP", True, int(port))]
        return [Paylasim("", "RDP", "Yanıt veriyor", False, int(port))]

    def _winrm(self, ip, port, tls):
        winrm = self.ayar.get("winrm", {})
        sure = self._sure("WINRM")
        s = None
        try:
            s = socket.create_connection((ip, int(port)), timeout=sure)
            s.settimeout(sure)
            if tls:
                s = ssl._create_unverified_context().wrap_socket(s)
            istek = ("POST /wsman HTTP/1.1\r\nHost: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" % ip)
            s.sendall(istek.encode())
            veri = s.recv(2048).decode("latin-1", "replace")
        except OSError:
            return [Paylasim("", "WINRM", "Yanıt veriyor", False, int(port))]
        finally:
            if s is not None:
                s.close()
        durum = veri.split("\r\n", 1)[0]
        yontemler = []
        if winrm.get("yontem", True):
            for satir in veri.split("\r\n"):
                if satir.lower().startswith("www-authenticate:"):
                    yontemler.append(satir.split(":", 1)[1].strip())
        baslik = "; ".join(yontemler)[:80]
        if " 401" in durum:
            return [Paylasim("", "WINRM", "Kimlik doğrulama gerekli", False, int(port), baslik=baslik)]
        return [Paylasim("", "WINRM", "Yanıt veriyor", False, int(port), baslik=baslik)]

    def _smb(self, ip, port):
        if not shutil.which("smbclient"):
            return [Paylasim("", "SMB", "Port açık (smbclient yok)", False, int(port))]
        smb, sure = self.ayar.get("smb", {}), self._sure("SMB")
        duzey = ayarlar.SMB_KAPSAM.get(smb.get("en_eski"), 4)
        minp = _SMB_MIN.get(duzey, "NT1")
        # Oturum türü makine başına tek seçilir: hesap > anonim > misafir (kilitlenme/iz en az).
        kimlik_arg, ortam = None, None
        hesap = self.kimlik.hesap("smb") if self.kimlik else None
        if hesap and smb.get("hesap", True) and getattr(hesap, "kullanici", ""):
            isim = f"{hesap.alan}\\{hesap.kullanici}" if hesap.alan else hesap.kullanici
            # Parola komut satırına değil, PASSWD ortam değişkenine (ps'te görünmez, diske yazılmaz).
            kimlik_arg = ["-U", isim]
            ortam = {**os.environ, "PASSWD": hesap.parola}
        elif smb.get("anonim", True):
            kimlik_arg = ["-N"]
        elif smb.get("misafir", True):
            kimlik_arg = ["-U", "guest", "-N"]
        else:
            return [Paylasim("", "SMB", "Oturum denenmedi (anonim ve misafir kapalı)", False, int(port))]
        korumalar = []
        if smb.get("koruma") == "İmzalama zorunlu":
            korumalar.append("--option=client signing=required")
        elif smb.get("koruma") == "Şifreleme zorunlu":
            korumalar.append("--option=client smb encrypt=required")
        ortak = ["-t", str(int(sure)), "-p", str(int(port)), "--option=client min protocol=%s" % minp] + korumalar
        try:
            r = subprocess.run(["smbclient", "-g"] + kimlik_arg + ["-L", "//%s" % ip] + ortak,
                               capture_output=True, text=True, timeout=sure + 6, env=ortam)
        except Exception:
            return [Paylasim("", "SMB", "Yanıt veriyor", False, int(port))]
        paylar = []
        for satir in r.stdout.splitlines():
            parts = satir.split("|")
            if len(parts) < 2:
                continue
            tur, ad = parts[0], parts[1]
            if tur not in ("Disk", "Printer"):
                continue
            if tur == "Printer" and not smb.get("yazici", False):
                continue
            if ad.endswith("$") and not smb.get("yonetim", True):
                continue
            oku = self._smb_oku(ip, ad, kimlik_arg, ortak, sure, ortam)
            paylar.append(Paylasim(ad, "SMB", "Okuma" if oku else "Reddedildi", oku, int(port)))
        if not paylar:
            return [Paylasim("", "SMB", "Liste alınamadı", False, int(port), baslik="Oturum gerekli")]
        return paylar

    def _smb_oku(self, ip, ad, kimlik_arg, ortak, sure, ortam=None):
        # Salt okuma testi: 'ls'. Hedefe YAZILMAZ.
        try:
            r = subprocess.run(["smbclient", "-g"] + kimlik_arg + ["//%s/%s" % (ip, ad), "-c", "ls"] + ortak,
                               capture_output=True, text=True, timeout=sure + 6, env=ortam)
            return r.returncode == 0
        except Exception:
            return False

    def _nfs(self, ip, port):
        if not shutil.which("showmount"):
            return [Paylasim("", "NFS", "Port açık (showmount yok)", False, int(port))]
        sure, nfs = self._sure("NFS"), self.ayar.get("nfs", {})
        try:
            r = subprocess.run(["showmount", "-e", ip], capture_output=True, text=True, timeout=sure + 4)
        except Exception:
            return [Paylasim("", "NFS", "Yanıt veriyor", False, int(port))]
        paylar = []
        for satir in r.stdout.splitlines():
            if satir.startswith("Export list"):
                continue
            p = satir.split()
            if not p:
                continue
            yol, cl = p[0], " ".join(p[1:])
            herkese = ("*" in cl) or (cl == "") or ("everyone" in cl.lower())
            if not herkese and not nfs.get("kisitli", True):
                continue
            # vurgula: herkese açık export'u yeşille öne çıkar (kapalıysa yalnız listele)
            one_cikar = herkese and nfs.get("vurgula", True)
            paylar.append(Paylasim(yol, "NFS", "Herkese açık" if herkese else cl, one_cikar, int(port)))
        return paylar or [Paylasim("", "NFS", "Export yok", False, int(port))]

    def _rsync(self, ip, port):
        """rsync daemon modüllerini (anonim listelenebilen paylaşımlar) sıralar."""
        sure = self._sure("RSYNC")
        rsync = self.ayar.get("rsync", {})
        s = None
        try:
            s = socket.create_connection((ip, int(port)), timeout=sure)
            s.settimeout(sure)
            selam = self._oku(s).strip()
            if not selam.startswith("@RSYNCD"):
                return [Paylasim("", "RSYNC", "Yanıt veriyor", False, int(port))]
            if not rsync.get("moduller", True):
                return [Paylasim("", "RSYNC", "Yanıt veriyor", False, int(port), baslik=selam[:80])]
            s.sendall((selam + "\n").encode())  # aynı sürümle anlaş
            s.sendall(b"\n")                     # boş modül = liste iste
            liste = ""
            for _ in range(8):
                parca = self._oku(s)
                if not parca:
                    break
                liste += parca
                if "@RSYNCD: EXIT" in parca:
                    break
        except OSError:
            return [Paylasim("", "RSYNC", "Yanıt veriyor", False, int(port))]
        finally:
            if s is not None:
                s.close()
        paylar = []
        for satir in liste.splitlines():
            satir = satir.strip()
            if not satir or satir.startswith("@RSYNCD"):
                continue
            ad = satir.split("\t")[0].split()[0]
            paylar.append(Paylasim(ad, "RSYNC", "Listelenebilir", True, int(port), baslik=selam[:80]))
        return paylar or [Paylasim("", "RSYNC", "Yanıt veriyor", False, int(port), baslik=selam[:80])]

    def _ftp(self, ip, port, tls=False):
        if tls:  # örtük FTPS (990): şifreli, yalnızca varlığı bildirilir
            sure = self._sure("FTP")
            s = None
            try:
                s = socket.create_connection((ip, int(port)), timeout=sure)
                s.settimeout(sure)
                s = ssl._create_unverified_context().wrap_socket(s)
                banner = self._oku(s).strip()[:80]
            except OSError:
                return [Paylasim("", "FTP", "Yanıt veriyor", False, int(port))]
            finally:
                if s is not None:
                    s.close()
            return [Paylasim("/", "FTP", "Şifreli (FTPS)", False, int(port), baslik=banner)]
        import ftplib
        ftp, sure = self.ayar.get("ftp", {}), self._sure("FTP")
        denemeler = []
        if ftp.get("anonim", True):
            denemeler.append(("anonymous", "anonymous@example.com"))
        hesap = self.kimlik.hesap("ftp") if self.kimlik else None
        if hesap and getattr(hesap, "kullanici", ""):
            denemeler.append((hesap.kullanici, hesap.parola))
        banner = ""
        for user, pw in denemeler:
            if self._dur.is_set():
                break
            f = None
            try:
                f = ftplib.FTP()
                f.connect(ip, int(port), timeout=sure)
                hos = f.getwelcome() or ""
                banner = (hos.splitlines()[0] if hos else "")[:80]
                f.set_pasv(ftp.get("pasif", True))
                f.login(user, pw)
                f.quit()
                erisim = "Anonim" if user == "anonymous" else "Giriş: %s" % user
                return [Paylasim("/", "FTP", erisim, True, int(port), baslik=banner)]
            except ftplib.error_perm:
                try:
                    f.close()
                except Exception:
                    pass
                continue
            except Exception:
                break
        return [Paylasim("/", "FTP", "Hesap gerekli", False, int(port), baslik=banner)]

    def _http(self, ip, port, tls):
        import urllib.error
        import urllib.request
        servis = "HTTPS" if tls else "HTTP"
        sure, hcfg = self._sure(servis), self.ayar.get("http", {})
        url = "%s://%s:%s/" % ("https" if tls else "http", ip, int(port))
        ctx = None
        if tls:
            ctx = ssl.create_default_context()
            if hcfg.get("sertifika", True):
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE

        class _Y(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None  # yönlendirme izleme

        islemler = [_Y()]
        if ctx is not None:
            islemler.append(urllib.request.HTTPSHandler(context=ctx))
        opener = urllib.request.build_opener(*islemler)
        req = urllib.request.Request(url, method="GET", headers={"User-Agent": "sharehunt"})
        govde, server, kod = "", "", 0
        try:
            r = opener.open(req, timeout=sure)
            govde = r.read(20000).decode("utf-8", "replace")
            server = r.headers.get("Server", "") or ""
            kod = getattr(r, "status", 0) or r.getcode()
            r.close()
        except urllib.error.HTTPError as e:
            kod = e.code
            server = (e.headers.get("Server", "") if e.headers else "") or ""
            try:
                govde = e.read(20000).decode("utf-8", "replace")
            except Exception:
                govde = ""
        except Exception:
            return [Paylasim("/", servis, "Yanıt veriyor", False, int(port))]
        baslik = (_baslik_bul(govde) or server or "")[:80]
        gl = govde.lower()
        dizin = hcfg.get("dizin", True) and ("index of /" in gl or ">parent directory<" in gl
                                             or 'id="indexlist"' in gl or "directory listing for" in gl)
        webdav = hcfg.get("webdav", True) and self._webdav(opener, url, sure)
        if dizin:
            erisim, eris = "Açık dizin", True
        elif webdav:
            erisim, eris = "WebDAV açık", True
        else:
            erisim, eris = ("HTTP %s" % kod if kod else "Yanıt veriyor"), False
        return [Paylasim("/", servis, erisim, eris, int(port), baslik=baslik)]

    def _webdav(self, opener, url, sure):
        import urllib.request
        req = urllib.request.Request(url, method="OPTIONS", headers={"User-Agent": "sharehunt"})
        try:
            r = opener.open(req, timeout=sure)
            dav = bool(r.headers.get("DAV"))
            r.close()
            return dav
        except Exception:
            return False
