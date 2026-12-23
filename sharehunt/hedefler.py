"""IP, subnet, aralık ve makine adı listelerini okur."""
import ipaddress
import re
from dataclasses import dataclass, field

_AD = re.compile(r"(?=.{1,253}$)(?!-)[A-Za-z0-9_-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9_-]{1,63}(?<!-))*\.?$")


@dataclass
class Hedefler:
    araliklar: list = field(default_factory=list)  # birleştirilmiş (ilk, son) sayıları
    adlar: list = field(default_factory=list)
    girdiler: list = field(default_factory=list)  # geçerli yazımlar, sırasıyla
    hatalar: list = field(default_factory=list)  # (satır no, metin)

    @property
    def adet(self):
        return sum(son - ilk + 1 for ilk, son in self.araliklar) + len(self.adlar)


def _aralik(metin):
    """(ilk, son) döndürür; metin adres değilse None, bozuksa ValueError."""
    if "/" in metin:
        ag = ipaddress.IPv4Network(metin, strict=False)
        ilk, son = int(ag.network_address), int(ag.broadcast_address)
        return (ilk + 1, son - 1) if ag.prefixlen < 31 else (ilk, son)
    if re.fullmatch(r"[\d.]+-[\d.]+", metin):
        bas, bit = metin.split("-")
        ilk = ipaddress.IPv4Address(bas)
        if "." not in bit:
            bit = bas.rsplit(".", 1)[0] + "." + bit
        son = ipaddress.IPv4Address(bit)
        if son < ilk:
            raise ValueError(metin)
        return int(ilk), int(son)
    if re.fullmatch(r"[\d.]+", metin):
        ip = int(ipaddress.IPv4Address(metin))
        return ip, ip
    return None


def oku(metin):
    sonuc, ham, gorulen = Hedefler(), [], set()
    for no, satir in enumerate(metin.splitlines(), 1):
        satir = re.sub(r"\s*-\s*", "-", satir.split("#", 1)[0])
        for parca in filter(None, re.split(r"[\s,;]+", satir)):
            if parca.lower() in gorulen:
                continue
            try:
                aralik = _aralik(parca)
                if aralik is None and not _AD.match(parca):
                    raise ValueError(parca)
            except ValueError:
                sonuc.hatalar.append((no, parca))
                continue
            gorulen.add(parca.lower())
            sonuc.girdiler.append(parca)
            if aralik:
                ham.append(aralik)
            else:
                sonuc.adlar.append(parca)
    for ilk, son in sorted(ham):
        if sonuc.araliklar and ilk <= sonuc.araliklar[-1][1] + 1:
            sonuc.araliklar[-1] = (sonuc.araliklar[-1][0], max(son, sonuc.araliklar[-1][1]))
        else:
            sonuc.araliklar.append((ilk, son))
    return sonuc


def genislet(hedefler, ad_coz=True):
    """Aralıkları ve adları IP dizisine çevirir; (ipler, cozulmeyen) döndürür.

    ipler sırayı korur ve yinelenmez. ad_coz=False ad çözmeyi atlar (test için).
    """
    import socket
    ipler, gorulen, cozulmeyen = [], set(), []
    for ilk, son in hedefler.araliklar:
        for n in range(ilk, son + 1):
            ip = str(ipaddress.IPv4Address(n))
            if ip not in gorulen:
                gorulen.add(ip)
                ipler.append(ip)
    for ad in hedefler.adlar:
        if not ad_coz:
            cozulmeyen.append(ad)
            continue
        try:
            ip = socket.gethostbyname(ad)
        except OSError:
            cozulmeyen.append(ad)
            continue
        if ip not in gorulen:
            gorulen.add(ip)
            ipler.append(ip)
    return ipler, cozulmeyen


def dosyadan_oku(yol):
    with open(yol, "rb") as d:
        veri = d.read()
    # Windows Not Defteri UTF-16 veya BOM'lu UTF-8 kaydedebilir.
    kod = "utf-16" if veri[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    return oku(veri.decode(kod, errors="replace"))
