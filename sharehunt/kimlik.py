"""Protokol bazlı hesaplar. Yalnızca bellekte durur, diske yazılmaz."""
from dataclasses import dataclass, field, replace

from . import dil

HESAPSIZ, ORTAK, OZEL = "Hesapsız", "Ortak hesap", "Özel hesap"
KIPLER = (HESAPSIZ, ORTAK, OZEL)
DOGRULAMA = ("Otomatik", "Yalnızca Kerberos", "Yalnızca NTLMv2")

# (anahtar, ek alanlar, not). NFS hesap kullanmadığı için listede yok.
PROTOKOLLER = [
    ("smb", ("alan", "dogrulama"), "Hesapsızken Seçenekler'deki misafir ve anonim ayarları geçerlidir."),
    ("ftp", (), "FTP parolayı şifrelemeden gönderir."),
    ("http", (), "Hesap, bulunan her web sunucusuna gönderilir; HTTP'de şifresizdir."),
    ("rsync", (), "Yalnızca parola isteyen modüllerde kullanılır."),
    ("sftp", ("anahtar",), "Hesap, bulunan her SSH sunucusunda denenir."),
]


@dataclass
class Hesap:
    kullanici: str = ""
    parola: str = field(default="", repr=False)
    alan: str = ""
    dogrulama: str = DOGRULAMA[0]
    anahtar: str = ""  # SSH özel anahtar dosyası


class Kimlikler:
    def __init__(self):
        self.ortak = Hesap()
        self.ozel = {p[0]: Hesap() for p in PROTOKOLLER}
        # Ortak hesap yanlışlıkla şifresiz protokollere gitmesin diye yalnızca SMB'de açık.
        self.kip = {p[0]: ORTAK if p[0] == "smb" else HESAPSIZ for p in PROTOKOLLER}

    def hesap(self, protokol):
        """Kullanılacak hesap; hesapsız denenecekse None."""
        kip = self.kip.get(protokol, HESAPSIZ)
        h = self.ozel.get(protokol) if kip == OZEL else None
        if kip == ORTAK:  # doğrulama türü ortak hesapta da protokole özeldir
            h = replace(self.ortak, dogrulama=self.ozel[protokol].dogrulama)
        return h if h and h.kullanici else None

    def hata(self):
        """(protokol, mesaj) veya None."""
        for p, _ek, _n in PROTOKOLLER:
            if self.kip[p] == OZEL and not self.ozel[p].kullanici:
                return p, "kullanıcı adı yaz veya hesapsız seç"
            if self.kip[p] == ORTAK and p != "smb" and not self.ortak.kullanici:
                return p, "ortak hesap boş"
        return None

    def ozet(self):
        d = [f"{p.upper()}: {self.hesap(p).kullanici}" for p, _e, _n in PROTOKOLLER if self.hesap(p)]
        return dil.C("Hesaplar: ") + ", ".join(d) if d else dil.C("Hesap yok, anonim denenecek")
