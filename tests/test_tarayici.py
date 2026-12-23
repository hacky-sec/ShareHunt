"""Tarama motorunun ağ gerektirmeyen parçaları için testler."""
from sharehunt import ayarlar, hedefler, kimlik, tarayici


def test_port_plani_etkin_protokolleri_kapsar():
    plan = tarayici.port_plani(ayarlar.varsayilanlar())
    cift = {(s, p) for s, p, _tls, _udp in plan}
    assert ("SMB", 445) in cift and ("SMB", 139) in cift
    assert ("HTTP", 8080) in cift
    assert ("HTTPS", 443) in cift
    assert ("MYSQL", 3306) in cift and ("REDIS", 6379) in cift
    assert ("LDAP", 3268) in cift  # global catalog LDAP sayılır


def test_port_plani_tls_ve_udp_isaretli():
    plan = tarayici.port_plani(ayarlar.varsayilanlar())
    bak = {(s, p): (tls, udp) for s, p, tls, udp in plan}
    assert bak[("HTTPS", 443)] == (True, False)
    assert bak[("SNMP", 161)] == (False, True)
    assert bak[("TFTP", 69)] == (False, True)
    assert bak[("SMB", 445)] == (False, False)


def test_port_plani_kapali_protokol_cikmaz():
    v = ayarlar.varsayilanlar()
    v["smb"]["acik"] = False
    v["db"]["acik"] = False
    plan = tarayici.port_plani(v)
    servisler = {s for s, _p, _t, _u in plan}
    assert "SMB" not in servisler
    assert "MYSQL" not in servisler
    assert "NFS" in servisler  # diğerleri etkilenmez


def test_port_plani_ayni_port_yinelenmez():
    plan = tarayici.port_plani(ayarlar.varsayilanlar())
    cift = [(s, p) for s, p, _t, _u in plan]
    assert len(cift) == len(set(cift))


def test_genislet_araligi_ip_dizisine_cevirir():
    ipler, coz = hedefler.genislet(hedefler.oku("10.0.0.1-3"), ad_coz=False)
    assert ipler == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    assert coz == []


def test_genislet_yinelenen_ip_bir_kez():
    ipler, _ = hedefler.genislet(hedefler.oku("10.0.0.5\n10.0.0.4-6"), ad_coz=False)
    assert ipler == ["10.0.0.4", "10.0.0.5", "10.0.0.6"]


def test_genislet_ad_cozulmezse_listede():
    ipler, coz = hedefler.genislet(hedefler.oku("sunucu.local"), ad_coz=False)
    assert ipler == [] and coz == ["sunucu.local"]


def test_baslik_bulucu():
    assert tarayici._baslik_bul("<html><TITLE> NAS\nPanel </TITLE></html>") == "NAS\nPanel"
    assert tarayici._baslik_bul("<html>başlık yok</html>") == ""


def test_smb_min_protokol_esleme():
    # Kapsam düzeyi -> smbclient en düşük protokolü; "Tümü" SMB1'i kapsar.
    assert tarayici._SMB_MIN[ayarlar.SMB_KAPSAM["Tümü (SMB1 - 3.1.1)"]] == "NT1"
    assert tarayici._SMB_MIN[ayarlar.SMB_KAPSAM["2016 ve sonrası (SMB 3.1.1)"]] == "SMB3_11"


def _bos_tarama():
    return tarayici.Tarama([], ayarlar.varsayilanlar(), None, lambda *a: None, lambda *a: None, lambda *a: None)


class _Sahte:
    def __init__(self, stdout="", rc=0, stderr=""):
        self.stdout, self.returncode, self.stderr = stdout, rc, stderr


def test_smb_ciktisi_ayristirilir(monkeypatch):
    liste = "Disk|Muhasebe|\nDisk|ADMIN$|Remote Admin\nPrinter|HPLaser|\nIPC|IPC$|\n"

    def sahte_run(cmd, **k):
        # -L liste komutu; diğerleri salt okuma testi (başarılı).
        return _Sahte(stdout=liste) if "-L" in cmd else _Sahte(rc=0)

    monkeypatch.setattr(tarayici.subprocess, "run", sahte_run)
    monkeypatch.setattr(tarayici.shutil, "which", lambda ad: "/usr/bin/" + ad)
    paylar = _bos_tarama()._smb("1.2.3.4", 445)
    adlar = {p.ad: p for p in paylar}
    assert "Muhasebe" in adlar and adlar["Muhasebe"].erisilebilir  # okunabilir
    assert "ADMIN$" in adlar  # yönetim paylaşımı varsayılan açık
    assert "HPLaser" not in adlar  # yazıcı varsayılan kapalı
    assert all(p.servis == "SMB" for p in paylar)


def test_smb_liste_alinamazsa_bildirir(monkeypatch):
    monkeypatch.setattr(tarayici.subprocess, "run", lambda cmd, **k: _Sahte(stdout="", stderr="NT_STATUS_ACCESS_DENIED"))
    monkeypatch.setattr(tarayici.shutil, "which", lambda ad: "/usr/bin/" + ad)
    paylar = _bos_tarama()._smb("1.2.3.4", 445)
    assert len(paylar) == 1 and not paylar[0].erisilebilir
    assert "alınamadı" in paylar[0].erisim.lower()


def test_nfs_ciktisi_ayristirilir(monkeypatch):
    cikti = "Export list for 1.2.3.4:\n/export/ortak *\n/export/db 10.0.0.5\n"
    monkeypatch.setattr(tarayici.subprocess, "run", lambda cmd, **k: _Sahte(stdout=cikti))
    monkeypatch.setattr(tarayici.shutil, "which", lambda ad: "/usr/bin/" + ad)
    paylar = {p.ad: p for p in _bos_tarama()._nfs("1.2.3.4", 2049)}
    assert paylar["/export/ortak"].erisilebilir  # * herkese açık
    assert not paylar["/export/db"].erisilebilir  # tek istemciyle sınırlı
    assert paylar["/export/db"].erisim == "10.0.0.5"


def _tarama(ayar):
    return tarayici.Tarama(["10.0.0.9"], ayar, None,
                           on_host=lambda m: None, on_ilerleme=lambda *a: None, on_bitti=lambda d: None)


def test_port_es_varsayilani():
    assert ayarlar.varsayilanlar()["genel"]["port_es"] == 48


def test_host_acik_portlari_plan_sirasinda_dondurur(monkeypatch):
    # Yalnızca birkaç portu "açık" say; paralel tarama sonrası sıra plan sırasını korumalı.
    acik = {445, 80, 3306}
    monkeypatch.setattr(tarayici, "_tcp_acik", lambda ip, port, sure, deneme=0: port in acik)
    monkeypatch.setattr(tarayici, "_ad_coz", lambda ip: "h")
    gorulen = []
    # _enum'u yakala: her açık servis için bir işaret paylaşımı döndür
    def sahte_enum(self, ip, servis, port, tls):
        gorulen.append((servis, port))
        return [tarayici.Paylasim("", servis, "Yanıt veriyor", False, int(port))]
    monkeypatch.setattr(tarayici.Tarama, "_enum", sahte_enum)
    t = _tarama(_hizli_ayar())
    plan = [e for e in tarayici.port_plani(t.ayar) if not e[3]]
    m = t._host("10.0.0.9", plan)
    portlar = [p.port for p in m.paylasimlar]
    plan_portlari = [p for _s, p, _t, _u in plan if p in acik]
    assert portlar == plan_portlari  # sıra korunur (SMB 445+139 tek sayılır → sadece ilk)


def test_host_smb_makine_basina_tek_denenir(monkeypatch):
    # 445 ve 139 ikisi de açık; SMB (_TEK) yalnızca bir kez listelenmeli.
    monkeypatch.setattr(tarayici, "_tcp_acik", lambda ip, port, sure, deneme=0: port in (445, 139))
    monkeypatch.setattr(tarayici, "_ad_coz", lambda ip: "h")
    sayac = {"smb": 0}
    def sahte_enum(self, ip, servis, port, tls):
        if servis == "SMB":
            sayac["smb"] += 1
        return [tarayici.Paylasim("x", servis, "Okuma", True, int(port))]
    monkeypatch.setattr(tarayici.Tarama, "_enum", sahte_enum)
    t = _tarama(_hizli_ayar())
    plan = [e for e in tarayici.port_plani(t.ayar) if not e[3]]
    t._host("10.0.0.9", plan)
    assert sayac["smb"] == 1


def test_host_port_es_bir_olunca_da_calisir(monkeypatch):
    # port_es=1 (seri) yolu da aynı sonucu vermeli.
    monkeypatch.setattr(tarayici, "_tcp_acik", lambda ip, port, sure, deneme=0: port == 21)
    monkeypatch.setattr(tarayici, "_ad_coz", lambda ip: "h")
    monkeypatch.setattr(tarayici.Tarama, "_enum",
                        lambda self, ip, s, p, tls: [tarayici.Paylasim("/", s, "Anonim", True, int(p))])
    ayar = _hizli_ayar(); ayar["genel"]["port_es"] = 1
    t = _tarama(ayar)
    plan = [e for e in tarayici.port_plani(t.ayar) if not e[3]]
    m = t._host("10.0.0.9", plan)
    assert any(p.servis == "FTP" and p.port == 21 for p in m.paylasimlar)


def test_bos_goster_portsuz_makineyi_de_yayar(monkeypatch):
    monkeypatch.setattr(tarayici, "_tcp_acik", lambda ip, port, sure, deneme=0: False)
    for deger, bekle in ((True, True), (False, False)):
        a = _hizli_ayar(); a["genel"]["bos_goster"] = deger
        gelen = []
        t = tarayici.Tarama(["192.0.2.1"], a, None,
                            on_host=lambda m: gelen.append(m), on_ilerleme=lambda *x: None, on_bitti=lambda d: None)
        t._calis()
        assert bool(gelen) is bekle


class _Yakala:
    def __init__(self): self.cmd, self.env = None, None
    def __call__(self, cmd, **k):
        self.cmd, self.env = cmd, k.get("env")
        return _Sahte(stdout="Muhasebe|Disk|", stderr="")


def test_smb_parola_argvde_degil_envde(monkeypatch):
    y = _Yakala()
    monkeypatch.setattr(tarayici.subprocess, "run", y)
    monkeypatch.setattr(tarayici.shutil, "which", lambda ad: "/usr/bin/" + ad)
    monkeypatch.setattr(tarayici.Tarama, "_smb_oku", lambda *a, **k: True)
    k = kimlik.Kimlikler(); k.ortak = kimlik.Hesap(kullanici="can", parola="gizli123")
    t = tarayici.Tarama(["10.0.0.9"], ayarlar.varsayilanlar(), k, lambda m: None, lambda *x: None, lambda d: None)
    t._smb("10.0.0.9", 445)
    assert "gizli123" not in " ".join(y.cmd)              # parola komut satırında YOK
    assert y.env and y.env.get("PASSWD") == "gizli123"    # ortam değişkeninde VAR


def test_smb_koruma_zorunlu_secenek_ekler(monkeypatch):
    y = _Yakala()
    monkeypatch.setattr(tarayici.subprocess, "run", y)
    monkeypatch.setattr(tarayici.shutil, "which", lambda ad: "/usr/bin/" + ad)
    monkeypatch.setattr(tarayici.Tarama, "_smb_oku", lambda *a, **k: False)
    a = ayarlar.varsayilanlar(); a["smb"]["koruma"] = "İmzalama zorunlu"
    t = tarayici.Tarama(["10.0.0.9"], a, None, lambda m: None, lambda *x: None, lambda d: None)
    t._smb("10.0.0.9", 445)
    assert any("signing=required" in c for c in y.cmd)


def test_smb_anonim_ve_misafir_kapaliysa_denemez(monkeypatch):
    monkeypatch.setattr(tarayici.shutil, "which", lambda ad: "/usr/bin/" + ad)
    cagri = {"n": 0}
    monkeypatch.setattr(tarayici.subprocess, "run", lambda *a, **k: cagri.__setitem__("n", cagri["n"] + 1) or _Sahte())
    a = ayarlar.varsayilanlar(); a["smb"]["anonim"] = False; a["smb"]["misafir"] = False
    t = tarayici.Tarama(["10.0.0.9"], a, None, lambda m: None, lambda *x: None, lambda d: None)
    p = t._smb("10.0.0.9", 445)
    assert cagri["n"] == 0 and "denenmedi" in p[0].erisim


def test_tcp_acik_yalniz_timeoutta_tekrar_dener(monkeypatch):
    import socket as _s
    sayac = {"n": 0}
    def sahte_conn(adr, timeout):
        sayac["n"] += 1
        raise TimeoutError()
    monkeypatch.setattr(tarayici.socket, "create_connection", sahte_conn)
    assert tarayici._tcp_acik("1.2.3.4", 80, 0.01, deneme=2) is False
    assert sayac["n"] == 3  # 1 ilk + 2 tekrar

    sayac["n"] = 0
    def sahte_red(adr, timeout):
        sayac["n"] += 1
        raise ConnectionRefusedError()
    monkeypatch.setattr(tarayici.socket, "create_connection", sahte_red)
    assert tarayici._tcp_acik("1.2.3.4", 80, 0.01, deneme=2) is False
    assert sayac["n"] == 1  # reddedildi: tekrar yok


def _hizli_ayar():
    """Testler için: tüm bekleme süreleri kısa, UDP (SNMP/TFTP) varsayılan kapalı."""
    a = ayarlar.varsayilanlar()
    for b in a.values():
        if "bekleme" in b:
            b["bekleme"] = 1
    a["snmp"]["acik"] = a["tftp"]["acik"] = False
    return a


def _t(ayar=None, k=None):
    return tarayici.Tarama(["127.0.0.1"], ayar or _hizli_ayar(), k,
                           lambda m: None, lambda *x: None, lambda d: None)


def _yerel_sunucu(yanit_fn):
    """Tek bağlantıya yanit_fn(veri)->bytes döndüren kısa ömürlü TCP sunucu; (port, kapat)."""
    import socket as s, threading as th
    srv = s.socket(s.AF_INET, s.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0)); srv.listen(1)
    port = srv.getsockname()[1]
    def calis():
        try:
            c, _ = srv.accept()
            veri = c.recv(256)
            c.sendall(yanit_fn(veri)); c.close()
        except OSError:
            pass
    th.Thread(target=calis, daemon=True).start()
    return port, srv.close


def test_redis_parolasiz_ve_parolali():
    port, kapat = _yerel_sunucu(lambda v: b"+PONG\r\n")
    p = _t()._redis("127.0.0.1", port, 2.0); kapat()
    assert p[0].erisim == "Parolasız" and p[0].erisilebilir
    port, kapat = _yerel_sunucu(lambda v: b"-NOAUTH Authentication required.\r\n")
    p = _t()._redis("127.0.0.1", port, 2.0); kapat()
    assert p[0].erisim == "Parola gerekli" and not p[0].erisilebilir


def test_mongo_parolasiz_ve_yetki(monkeypatch):
    port, kapat = _yerel_sunucu(lambda v: b"\x00" * 20 + b'...databases...totalSize...')
    p = _t()._mongo("127.0.0.1", port, 2.0); kapat()
    assert p[0].erisim == "Parolasız"
    port, kapat = _yerel_sunucu(lambda v: b"\x00" * 20 + b'errmsg: command requires authentication')
    p = _t()._mongo("127.0.0.1", port, 2.0); kapat()
    assert p[0].erisim == "Parola gerekli"


def test_db_parolasiz_kapaliysa_genel_yanit():
    a = ayarlar.varsayilanlar(); a["db"]["parolasiz"] = False
    p = _t(a)._db("127.0.0.1", "REDIS", 6379)
    assert p[0].erisim == "Yanıt veriyor"


def test_ldap_anonim_bind_acik_ve_kapali():
    acik = b"\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x00\x04\x00\x04\x00"   # resultCode 0
    port, kapat = _yerel_sunucu(lambda v: acik)
    p = _t()._ldap("127.0.0.1", port, False); kapat()
    assert p[0].erisim == "Anonim bind açık" and p[0].erisilebilir
    kapali = b"\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x31\x04\x00\x04\x00"  # resultCode 49
    port, kapat = _yerel_sunucu(lambda v: kapali)
    p = _t()._ldap("127.0.0.1", port, False); kapat()
    assert p[0].erisim == "Anonim bind kapalı" and not p[0].erisilebilir


def test_ldap_anonim_kapaliysa_denemez():
    a = ayarlar.varsayilanlar(); a["ldap"]["anonim"] = False
    p = _t(a)._ldap("127.0.0.1", 389, False)
    assert p[0].erisim == "Yanıt veriyor"


def _udp_sunucu(yanit_fn):
    """Tek UDP isteğine yanit_fn(veri)->bytes (None=sus) döndüren sunucu; (port, kapat)."""
    import socket as s, threading as th
    srv = s.socket(s.AF_INET, s.SOCK_DGRAM); srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    def calis():
        try:
            srv.settimeout(3)
            veri, adr = srv.recvfrom(2048)
            y = yanit_fn(veri)
            if y is not None:
                srv.sendto(y, adr)
        except OSError:
            pass
    th.Thread(target=calis, daemon=True).start()
    return port, srv.close


def test_snmp_paket_ve_sysdescr_cozumu():
    # Kendi ürettiğimiz pakete sysDescr eklenmiş bir yanıt kurgula ve geri oku.
    govde = tarayici._SYSDESCR
    oid = tarayici._ber(0x06, govde)
    val = tarayici._ber(0x04, b"Linux nas 5.15")
    yanit = tarayici._ber(0x30, oid + val)  # sadece parser için yeterli
    assert tarayici._snmp_sysdescr(yanit) == "Linux nas 5.15"
    assert tarayici._snmp_paket("public").startswith(b"\x30")


def test_snmp_dogru_toplulukla_okur():
    desc_val = tarayici._ber(0x06, tarayici._SYSDESCR) + tarayici._ber(0x04, b"HP LaserJet")
    port, kapat = _udp_sunucu(lambda v: b"\x30\x05" + desc_val)  # başlık önemsiz, parser OID'i buluyor
    p = _t()._snmp("127.0.0.1", port, )  # port arg
    kapat()
    assert p and p[0].erisim == "Topluluk adıyla okunuyor"
    assert "public" in p[0].baslik and "HP LaserJet" in p[0].baslik


def test_snmp_yanit_yoksa_bos():
    port, kapat = _udp_sunucu(lambda v: None)
    p = _t()._snmp("127.0.0.1", port)
    kapat()
    assert p == []


def test_tftp_canli_ve_dosya():
    import struct as st
    port, kapat = _udp_sunucu(lambda v: st.pack(">H", 5) + b"\x00\x01not found\x00")  # ERROR
    p = _t()._tftp("127.0.0.1", port)
    kapat()
    assert p and p[0].erisim == "Yanıt veriyor"
    a = ayarlar.varsayilanlar(); a["tftp"]["dosya"] = True
    port, kapat = _udp_sunucu(lambda v: st.pack(">HH", 3, 1) + b"veri")  # DATA
    p = _t(a)._tftp("127.0.0.1", port)
    kapat()
    assert p and p[0].erisim == "Dosya okunabilir" and p[0].erisilebilir


def _konusan_sunucu(karsilama, kurallar):
    """Bağlanınca karşılama gönderir; sonra her satıra kurallar(ilk_sozcuk)->yanıt verir.
    kurallar None dönerse bağlantı kapatılır."""
    import socket as s, threading as th
    srv = s.socket(s.AF_INET, s.SOCK_STREAM); srv.bind(("127.0.0.1", 0)); srv.listen(1)
    port = srv.getsockname()[1]
    def calis():
        try:
            c, _ = srv.accept(); c.settimeout(3)
            if karsilama:
                c.sendall(karsilama)
            while True:
                veri = c.recv(256)
                if not veri:
                    break
                y = kurallar(veri.split()[0].upper() if veri.split() else b"")
                if y is None:
                    break
                c.sendall(y)
            c.close()
        except OSError:
            pass
    th.Thread(target=calis, daemon=True).start()
    return port, srv.close


def test_smtp_acik_relay_tespiti():
    def kural(sz):
        return {b"EHLO": b"250-mail.test\r\n250 STARTTLS\r\n", b"MAIL": b"250 ok\r\n",
                b"RCPT": b"250 ok\r\n", b"RSET": b"250 ok\r\n", b"QUIT": None}.get(sz, b"250 ok\r\n")
    port, kapat = _konusan_sunucu(b"220 mail.test ESMTP\r\n", kural)
    a = ayarlar.varsayilanlar(); a["smtp"]["relay"] = True
    for b in a.values():
        if "bekleme" in b:
            b["bekleme"] = 1
    p = tarayici.Tarama(["127.0.0.1"], a, None, lambda m: None, lambda *x: None, lambda d: None)._smtp("127.0.0.1", port, False)
    kapat()
    assert p[0].erisim == "Hesapsız gönderime açık" and p[0].erisilebilir
    assert "STARTTLS" in p[0].baslik and "ESMTP" in p[0].baslik


def test_smtp_kapali_relay():
    def kural(sz):
        return {b"EHLO": b"250 mail.test\r\n", b"MAIL": b"250 ok\r\n",
                b"RCPT": b"554 relay denied\r\n", b"RSET": b"250 ok\r\n", b"QUIT": None}.get(sz, b"250 ok\r\n")
    port, kapat = _konusan_sunucu(b"220 mail.test ESMTP\r\n", kural)
    a = ayarlar.varsayilanlar(); a["smtp"]["relay"] = True
    for b in a.values():
        if "bekleme" in b:
            b["bekleme"] = 1
    p = tarayici.Tarama(["127.0.0.1"], a, None, lambda m: None, lambda *x: None, lambda d: None)._smtp("127.0.0.1", port, False)
    kapat()
    assert p[0].erisim == "Yanıt veriyor" and not p[0].erisilebilir


def test_pop3_stls_tespiti():
    def kural(sz):
        return {b"CAPA": b"+OK\r\nSTLS\r\nUSER\r\n.\r\n", b"QUIT": None}.get(sz, b"+OK\r\n")
    port, kapat = _konusan_sunucu(b"+OK Dovecot ready\r\n", kural)
    p = _t()._posta("127.0.0.1", port, False, "POP3")
    kapat()
    assert p[0].erisim == "Yanıt veriyor" and "STLS" in p[0].baslik and "Dovecot" in p[0].baslik


def test_imap_starttls_tespiti():
    def kural(sz):
        return {b"A1": b"* CAPABILITY IMAP4rev1 STARTTLS\r\na1 OK\r\n", b"A2": None}.get(sz, b"a OK\r\n")
    port, kapat = _konusan_sunucu(b"* OK IMAP ready\r\n", kural)
    p = _t()._posta("127.0.0.1", port, False, "IMAP")
    kapat()
    assert "STARTTLS" in p[0].baslik


def test_vnc_kimliksiz_ve_parolali():
    port, kapat = _konusan_sunucu(b"RFB 003.008\n", lambda sz: b"\x01\x01")  # 1 tür: None(1)
    p = _t()._vnc("127.0.0.1", port); kapat()
    assert p[0].erisim == "Kimliksiz erişim" and p[0].erisilebilir and "RFB 003.008" in p[0].baslik
    port, kapat = _konusan_sunucu(b"RFB 003.008\n", lambda sz: b"\x01\x02")  # 1 tür: VNC auth(2)
    p = _t()._vnc("127.0.0.1", port); kapat()
    assert p[0].erisim == "Parola gerekli"


def test_rdp_nla_ve_tls_ve_sifresiz():
    for sec, bekle, erisilebilir in ((b"\x02\x00\x00\x00", "NLA zorunlu", False),
                                     (b"\x01\x00\x00\x00", "TLS, NLA yok", False),
                                     (b"\x00\x00\x00\x00", "Şifresiz RDP", True)):
        govde = b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00" + b"\x02\x00\x08\x00" + sec
        port, kapat = _konusan_sunucu(None, lambda sz, g=govde: g)
        p = _t()._rdp("127.0.0.1", port); kapat()
        assert p[0].erisim == bekle and p[0].erisilebilir is erisilebilir


def test_winrm_401_ve_yontem():
    yanit = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n"
    port, kapat = _konusan_sunucu(None, lambda sz: yanit)
    p = _t()._winrm("127.0.0.1", port, False); kapat()
    assert p[0].erisim == "Kimlik doğrulama gerekli" and "Negotiate" in p[0].baslik


def test_rsync_modulleri_listeler():
    port, kapat = _konusan_sunucu(b"@RSYNCD: 31.0\n",
                                  lambda sz: b"data\tYedekler\npub\n@RSYNCD: EXIT\n")
    p = _t()._rsync("127.0.0.1", port); kapat()
    adlar = [x.ad for x in p]
    assert "data" in adlar and "pub" in adlar and all(x.erisilebilir for x in p)
    assert "31.0" in p[0].baslik


def test_rsync_moduller_kapaliysa_sadece_yanit():
    a = _hizli_ayar(); a["rsync"]["moduller"] = False
    port, kapat = _konusan_sunucu(b"@RSYNCD: 31.0\n", lambda sz: b"x\n@RSYNCD: EXIT\n")
    p = tarayici.Tarama(["127.0.0.1"], a, None, lambda m: None, lambda *x: None, lambda d: None)._rsync("127.0.0.1", port)
    kapat()
    assert len(p) == 1 and p[0].erisim == "Yanıt veriyor"


def test_nfs_vurgula_erisilebilir_bayragini_kontrol_eder(monkeypatch):
    class R:
        stdout = "Export list for h:\n/pub *\n/home 10.0.0.0/24\n"
    monkeypatch.setattr(tarayici.shutil, "which", lambda ad: "/usr/sbin/showmount")
    monkeypatch.setattr(tarayici.subprocess, "run", lambda *a, **k: R())
    p = _t()._nfs("10.0.0.1", 2049)
    pub = [x for x in p if x.ad == "/pub"][0]
    assert pub.erisim == "Herkese açık" and pub.erisilebilir  # vurgula açık
    a = _hizli_ayar(); a["nfs"]["vurgula"] = False
    p = tarayici.Tarama(["10.0.0.1"], a, None, lambda m: None, lambda *x: None, lambda d: None)._nfs("10.0.0.1", 2049)
    pub = [x for x in p if x.ad == "/pub"][0]
    assert pub.erisim == "Herkese açık" and not pub.erisilebilir  # vurgula kapalı: öne çıkarma yok


def test_ftps_portu_ayara_bagli():
    a = ayarlar.varsayilanlar(); a["ftp"]["ftps"] = True
    assert ("FTP", 990, True, False) in tarayici.port_plani(a)
    a["ftp"]["ftps"] = False
    assert ("FTP", 990, True, False) not in tarayici.port_plani(a)


def test_s3_anonim_listeleme_ve_reddedilmis():
    govde = b"<ListAllMyBucketsResult></ListAllMyBucketsResult>"
    resp = (b"HTTP/1.1 200 OK\r\nServer: MinIO\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(govde)) + govde
    port, kapat = _konusan_sunucu(None, lambda sz: resp)
    p = _t()._s3("127.0.0.1", port); kapat()
    assert p[0].erisim == "Anonim listelenebilir" and p[0].erisilebilir and "MinIO" in p[0].baslik
    hata = b"<Error><Code>AccessDenied</Code></Error>"
    resp = (b"HTTP/1.1 403 Forbidden\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(hata)) + hata
    port, kapat = _konusan_sunucu(None, lambda sz: resp)
    p = _t()._s3("127.0.0.1", port); kapat()
    assert p[0].erisim == "Erişim reddedildi" and not p[0].erisilebilir


def test_afp_getstatus_sunucu_adini_okur():
    yanit = b"\x00" * 16 + b"\x00\x0bMyMacServer\x00Netatalk3.1AFP3.4"
    port, kapat = _konusan_sunucu(None, lambda sz: yanit)
    p = _t()._afp("127.0.0.1", port); kapat()
    assert p[0].servis == "AFP" and "MyMacServer" in p[0].baslik
