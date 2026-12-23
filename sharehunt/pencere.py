"""Ana pencere."""
import os

from gi.repository import Gdk, Gio, GLib, GObject, Gtk, Pango

from . import SURUM, ayarlar, dil, hedefler, sonuclar, tarayici
from .dil import C
from .kimlik import Kimlikler
from .kimlik_penceresi import KimlikPenceresi
from .secenekler import Secenekler

CSS = """
.sik { font-size: 0.95em; }
.sik entry, .sik spinbutton, .sik button, .sik checkbutton { min-height: 26px; }
.sik button { padding-top: 0; padding-bottom: 0; }
.kategori row { padding: 4px 8px; min-height: 22px; }
.sonuclar header button { padding: 4px 8px; }
.sonuclar cell { padding: 1px 8px; min-height: 30px; }
.sonuclar button { min-height: 24px; min-width: 24px; padding: 2px; }
.durum { padding: 6px 12px; }
"""
EYLEMLER = (("ac", "folder-open-symbolic", "Dosya yöneticisinde aç"), ("adres", "edit-copy-symbolic", "Adresi kopyala"),
            ("komut", "utilities-terminal-symbolic", "Komutu kopyala"))


class Satir(GObject.Object):
    """Ağacın bir satırı: alt ağ grubu, makine ya da paylaşım."""

    def __init__(self, grup=None, makine=None, paylasim=None):
        super().__init__()
        self.grup, self.makine, self.paylasim = grup, makine, paylasim

    def anahtar(self):
        """Daralt/genişlet durumunu saklamak için kararlı anahtar."""
        if self.grup:
            return ("g", self.grup[0])
        return ("m", self.makine.ip)

    def metin(self, sutun):
        if self.grup:
            etiket, uyeler = self.grup
            toplam = [p for m in uyeler for p in m.paylasimlar]
            say = f"{len(uyeler)} " + C("makine") + " · " + sonuclar.ozet(toplam)
            return {"ad": "", "servis": "", "erisim": say}.get(sutun, etiket)
        m, p = self.makine, self.paylasim
        if p:
            if sutun == "erisim":
                return C("Giriş: ") + p.erisim[7:] if p.erisim.startswith("Giriş: ") else C(p.erisim)
            return {"ad": "", "servis": p.servis}.get(sutun, p.gorunen_ad)
        return {"ad": m.ad, "servis": "", "erisim": sonuclar.ozet(m.paylasimlar)}.get(sutun, m.ip)


class AnaPencere(Gtk.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="ShareHunt", default_width=860, default_height=580)
        self.ayar, self.kimlik = ayarlar.yukle(), Kimlikler()
        self.makineler, self.ornek, self.kapali = sonuclar.ORNEK, True, set()
        self.tarama = None
        stil = Gtk.CssProvider()
        stil.load_from_data(CSS.encode())
        Gtk.StyleContext.add_provider_for_display(self.get_display(), stil, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        for ad, islem in (("dosyadan", self._dosyadan), ("aktar", self._aktar), ("secenekler", self._secenekler),
                          ("kimlik", self._kimlik), ("hakkinda", self._hakkinda), ("tara", self._tara),
                          ("ac", self._ac), ("adres", self._adres), ("komut", self._komut)):
            e = Gio.SimpleAction.new(ad, None)
            e.connect("activate", lambda _e, _p, f=islem: f())
            self.add_action(e)
        for tus, ad in (("<Control>o", "dosyadan"), ("<Control>s", "aktar"), ("<Control>comma", "secenekler"), ("F5", "tara")):
            app.set_accels_for_action("win." + ad, [tus])
        self.set_title("ShareHunt")
        self._insa()

    def _insa(self):
        dis = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        menu = Gio.Menu()
        for baslik, ogeler in (("Dosya", (("Hedefleri dosyadan al…", "win.dosyadan"), ("Dışa aktar…", "win.aktar"), ("Çık", "app.cik"))),
                               ("Seçenekler", (("Seçenekler…", "win.secenekler"), ("Kimlik bilgileri…", "win.kimlik"))),
                               ("Yardım", (("Hakkında", "win.hakkinda"),))):
            alt = Gio.Menu()
            for o in ogeler:
                alt.append(C(o[0]), o[1])
            menu.append_submenu(C(baslik), alt)
        dis.append(Gtk.PopoverMenuBar.new_from_model(menu))
        dis.append(Gtk.Separator())

        ust = self._cubuk()
        self.giris = Gtk.Entry(hexpand=True, placeholder_text="10.0.0.0/24, 10.0.5.10-50")
        self.giris.connect("activate", lambda _g: self._tara())
        self.giris.connect("changed", lambda g: g.remove_css_class("error"))
        ust.append(Gtk.Label(label=C("IP aralığı"), mnemonic_widget=self.giris))
        ust.append(self.giris)
        ust.append(self._dugme("document-open-symbolic", C("Hedefleri dosyadan al"), "win.dosyadan"))
        self.tara_dugme = Gtk.Button(action_name="win.tara")
        ic = Gtk.Box(spacing=6)
        self.tara_simge = Gtk.Image(icon_name="media-playback-start-symbolic")
        self.tara_etiket = Gtk.Label(label=C("Taramayı başlat"))
        ic.append(self.tara_simge)
        ic.append(self.tara_etiket)
        self.tara_dugme.set_child(ic)
        ust.append(self.tara_dugme)
        ust.append(self._dugme("dialog-password-symbolic", C("Kimlik bilgileri"), "win.kimlik"))
        ust.append(self._dugme("document-save-symbolic", C("Dışa aktar"), "win.aktar"))
        dis.append(ust)
        dis.append(Gtk.Separator())

        filtre = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        ustf = Gtk.Box(spacing=8, margin_top=8, margin_bottom=8, margin_start=12, margin_end=12)
        self.filtre_dugme = Gtk.ToggleButton(tooltip_text=C("Protokol filtrelerini aç/kapat"))
        fi = Gtk.Box(spacing=6)
        self.filtre_ok = Gtk.Image(icon_name="pan-end-symbolic")
        self.filtre_say = Gtk.Label()
        self.filtre_say.add_css_class("dim-label")
        fi.append(self.filtre_ok)
        fi.append(Gtk.Label(label=C("Protokoller")))
        fi.append(self.filtre_say)
        self.filtre_dugme.set_child(fi)
        self.filtre_dugme.connect("toggled", self._filtre_ac)
        self.erisilebilir = Gtk.CheckButton(label=C("Sadece erişilebilir"), hexpand=True)
        self.erisilebilir.connect("toggled", lambda _c: self.yenile())
        self.daralt = Gtk.Button()
        self.daralt.connect("clicked", self._daralt)
        ustf.append(self.filtre_dugme)
        ustf.append(self.erisilebilir)
        ustf.append(self.daralt)
        akis = Gtk.FlowBox(selection_mode=Gtk.SelectionMode.NONE, hexpand=True, column_spacing=14, row_spacing=4,
                           margin_top=2, margin_bottom=8, margin_start=12, margin_end=12, max_children_per_line=40)
        self.servisler = {}
        for b in ayarlar.SEMA[1:]:
            c = Gtk.CheckButton(label=b[1], active=True)
            c.connect("toggled", lambda _c: self.yenile())
            self.servisler[b[0]] = c
            akis.append(c)
        self.filtre_goster = Gtk.Revealer(child=akis, transition_type=Gtk.RevealerTransitionType.SLIDE_DOWN)
        filtre.append(ustf)
        filtre.append(self.filtre_goster)
        dis.append(filtre)
        dis.append(Gtk.Separator())

        self.tablo = Gtk.ColumnView(show_row_separators=True, reorderable=False)
        self.tablo.add_css_class("sonuclar")
        self.tablo.connect("activate", lambda _t, i: self._etkin(i))
        for baslik, sutun, en in ((C("IP adresi / paylaşım"), "yer", 0), (C("Ad"), "ad", 150), (C("Servis"), "servis", 90),
                                  (C("Erişim"), "erisim", 180), ("", "eylem", 116)):
            f = Gtk.SignalListItemFactory()
            f.connect("setup", self._kur, sutun)
            f.connect("bind", self._bagla, sutun)
            f.connect("unbind", self._coz, sutun)
            k = Gtk.ColumnViewColumn(title=baslik, factory=f, resizable=sutun != "eylem", expand=not en)
            if en:
                k.set_fixed_width(en)
            self.tablo.append_column(k)
        dis.append(Gtk.ScrolledWindow(child=self.tablo, vexpand=True))
        dis.append(Gtk.Separator())

        alt = Gtk.Box()
        alt.add_css_class("durum")
        self.durum = Gtk.Label(label=C("Hazır (örnek veri)"), xalign=0, hexpand=True, ellipsize=Pango.EllipsizeMode.END)
        self.sayac = Gtk.Label()
        for e in (self.durum, self.sayac):
            e.add_css_class("dim-label")
            alt.append(e)
        dis.append(alt)
        self.set_child(dis)
        self.yenile()

    # --- yapı taşları
    @staticmethod
    def _cubuk():
        return Gtk.Box(spacing=8, margin_top=8, margin_bottom=8, margin_start=12, margin_end=12)

    @staticmethod
    def _dugme(simge, ipucu, eylem=None):
        d = Gtk.Button(icon_name=simge, tooltip_text=ipucu, action_name=eylem)
        d.update_property([Gtk.AccessibleProperty.LABEL], [ipucu])
        return d

    def _kur(self, _f, oge, sutun):
        if sutun == "eylem":
            icerik = Gtk.Box(spacing=2, halign=Gtk.Align.END)
            for ad, simge, ipucu in EYLEMLER:
                d = self._dugme(simge, C(ipucu))
                d.add_css_class("flat")
                d.connect("clicked", lambda _d, a=ad: (self.secim.set_selected(oge.get_position()), self.activate_action("win." + a)))
                icerik.append(d)
        else:
            icerik = Gtk.Label(xalign=0, ellipsize=Pango.EllipsizeMode.END)
            if sutun == "yer":
                kutu = Gtk.Box(spacing=6)
                kutu.append(Gtk.Image(icon_name="folder-symbolic"))
                kutu.append(icerik)
                icerik = Gtk.TreeExpander(child=kutu)
        sag = Gtk.GestureClick(button=Gdk.BUTTON_SECONDARY)
        sag.connect("pressed", lambda g, _n, x, y: self._sag_tik(g.get_widget(), oge, x, y))
        icerik.add_controller(sag)
        oge.set_child(icerik)

    def _bagla(self, _f, oge, sutun):
        dal, w = oge.get_item(), oge.get_child()
        s = dal.get_item()
        if sutun == "eylem":
            w.set_visible(s.paylasim is not None)
            if s.paylasim:
                d, ipucu = w.get_first_child(), self._ac_yazisi(s.paylasim)
                d.set_visible(ipucu is not None)
                d.set_tooltip_text(ipucu)
                d.update_property([Gtk.AccessibleProperty.LABEL], [ipucu or ""])
            return
        if sutun == "yer":
            w.set_list_row(dal)
            simge = w.get_child().get_first_child()
            simge.set_visible(True)
            simge.set_from_icon_name(self._satir_simge(s))
            w = simge.get_next_sibling()
        w.set_text(s.metin(sutun))
        if sutun == "erisim":
            iyi = bool(s.paylasim and s.paylasim.erisilebilir)
            w.set_css_classes(["success"] if iyi else ["dim-label"])

    _SIMGE = {"RDP": "video-display-symbolic", "VNC": "video-display-symbolic", "ISCSI": "drive-multidisk-symbolic",
              "LDAP": "system-users-symbolic", "LDAPS": "system-users-symbolic", "SNMP": "network-wired-symbolic",
              "TELNET": "utilities-terminal-symbolic", "WINRM": "system-run-symbolic", "S3": "network-server-symbolic",
              "AFP": "folder-remote-symbolic", "TFTP": "folder-download-symbolic"}

    @staticmethod
    def _satir_simge(s):
        if s.grup:
            return "network-workgroup-symbolic"
        if not s.paylasim:
            return "computer-symbolic"
        return AnaPencere._simge(s.paylasim)

    @staticmethod
    def _simge(p):
        if not p:
            return "folder-symbolic"
        if p.web:
            return "web-browser-symbolic"
        if p.posta:
            return "mail-unread-symbolic"
        if p.db:
            return "drive-harddisk-symbolic"
        return AnaPencere._SIMGE.get(p.servis, "folder-symbolic")

    @staticmethod
    def _ac_yazisi(p):
        """Uzak masaüstü ve dosya paylaşımları açılır; diğer servisler yalnızca komutla kullanılır."""
        if p.servis in ("RDP", "VNC"):
            return C("Uzak masaüstünde aç")
        if p.web:
            return C("Tarayıcıda aç")
        if p.tur == "paylaşım" and p.servis not in ("S3", "TFTP", "RSYNC"):
            return C("Dosya yöneticisinde aç")
        return None

    @staticmethod
    def _coz(_f, oge, sutun):
        if sutun == "yer":
            oge.get_child().set_list_row(None)

    # --- tablo
    def yenile(self):
        acik = set()
        for b in ayarlar.SEMA[1:]:
            c = self.servisler[b[0]]
            gorunur = self.ayar[b[0]]["acik"]
            c.get_parent().set_visible(gorunur)
            if gorunur and c.get_active():
                acik.add(b[0].upper())
        self.filtre_say.set_text(f"({len(acik)}/{sum(self.ayar[b[0]]['acik'] for b in ayarlar.SEMA[1:])})")
        self.gorunen = sonuclar.suz(self.makineler, acik, self.erisilebilir.get_active())
        self.grupli = sonuclar.grupla(self.gorunen)
        kok = Gio.ListStore(item_type=Satir)
        for g in self.grupli:
            kok.append(Satir(grup=g))
        self.agac = Gtk.TreeListModel.new(kok, False, True, self._cocuklar)
        # autoexpand tüm satırları açar; kapalı olması gerekenleri kapat ve dinle.
        # Referans tutulmazsa GTK satırları bırakır, expanded bildirimi kaybolur.
        self.dallar, i = [], 0
        while i < self.agac.get_n_items():
            dal = self.agac.get_row(i)
            self.dallar.append(dal)
            s = dal.get_item()
            if s.grup or not s.paylasim:  # yalnızca açılabilen satırlar
                dal.connect("notify::expanded", self._acildi)
                if s.anahtar() in self.kapali:
                    dal.set_expanded(False)  # altındaki satırları listeden çıkarır
            i += 1
        self.secim = Gtk.SingleSelection(model=self.agac, autoselect=False, can_unselect=True)
        self.tablo.set_model(self.secim)
        self.sayac.set_text(f"{len(self.gorunen)} " + C("makine") + ", "
                            + sonuclar.ozet([p for m in self.gorunen for p in m.paylasimlar]))
        self._daralt_yazisi()

    @staticmethod
    def _cocuklar(s):
        if s.grup:
            l = Gio.ListStore(item_type=Satir)
            for m in s.grup[1]:
                l.append(Satir(makine=m))
            return l
        if s.makine and not s.paylasim:
            l = Gio.ListStore(item_type=Satir)
            for p in s.makine.paylasimlar:
                l.append(Satir(makine=s.makine, paylasim=p))
            return l
        return None

    def _acildi(self, dal, _p):
        s = dal.get_item()
        if s:
            (self.kapali.discard if dal.get_expanded() else self.kapali.add)(s.anahtar())
            self._daralt_yazisi()

    def _hepsi_kapali(self):
        return bool(self.grupli) and all(("g", etiket) in self.kapali for etiket, _ in self.grupli)

    def _daralt_yazisi(self):
        self.daralt.set_label(C("Tümünü genişlet") if self._hepsi_kapali() else C("Tümünü daralt"))

    def _filtre_ac(self, dugme):
        acik = dugme.get_active()
        self.filtre_goster.set_reveal_child(acik)
        self.filtre_ok.set_from_icon_name("pan-down-symbolic" if acik else "pan-end-symbolic")

    def _daralt(self, _d):
        ac = self._hepsi_kapali()  # hepsi kapalıysa aç, değilse grupları kapat
        for dal in self.dallar:
            if dal.get_item().grup:
                dal.set_expanded(ac)

    def _etkin(self, i):
        dal = self.secim.get_item(i)
        if dal.get_item().paylasim:
            self._ac()
        else:
            dal.set_expanded(not dal.get_expanded())

    def _sag_tik(self, w, oge, x, y):
        p = oge.get_item().get_item().paylasim
        if not p:
            return
        self.secim.set_selected(oge.get_position())
        menu = Gio.Menu()
        for ad, _s, etiket in EYLEMLER:
            if yazi := self._ac_yazisi(p) if ad == "ac" else C(etiket):
                menu.append(yazi, "win." + ad)
        p = Gtk.PopoverMenu.new_from_model(menu)
        p.set_parent(w)
        r = Gdk.Rectangle()
        r.x, r.y, r.width, r.height = int(x), int(y), 1, 1
        p.set_pointing_to(r)
        # Kapanışta hemen ayrılırsa seçilen eylem çalışmadan kaybolur.
        p.connect("closed", lambda q: GLib.idle_add(lambda: q.unparent() or False))
        p.popup()

    # --- eylemler
    def _secili(self):
        dal = self.secim.get_selected_item()
        s = dal.get_item() if dal else None
        return (s.makine, s.paylasim) if s and s.paylasim else None

    def _ac(self):
        if not (s := self._secili()):
            return
        if self._ac_yazisi(s[1]) is None:
            self.durum.set_text(C("Bu servis buradan açılmaz, komutu kopyalayıp terminalde kullan"))
            return
        if self.ornek:
            self.durum.set_text(C("Örnek veri olduğu için açılmadı: ") + sonuclar.adres(*s))
            return
        Gio.AppInfo.launch_default_for_uri_async(sonuclar.adres(*s), None, None, self._ac_bitti)

    def _ac_bitti(self, _k, sonuc):
        try:
            Gio.AppInfo.launch_default_for_uri_finish(sonuc)
        except GLib.Error as h:
            self.durum.set_text(C("Açılamadı: ") + h.message)

    def _kopyala(self, uret):
        if s := self._secili():
            self.get_clipboard().set(uret(*s))
            self.durum.set_text(C("Kopyalandı: ") + uret(*s))

    def _adres(self):
        self._kopyala(sonuclar.adres)

    def _komut(self):
        self._kopyala(sonuclar.komut)

    def _hedef_bildir(self, h, kaynak=""):
        mesaj = f"{kaynak}{h.adet} " + C("hedef hazır")
        if h.hatalar:
            mesaj += f", {len(h.hatalar)} " + C("hatalı girdi") + ": " \
                + ", ".join(f"{C('satır')} {n}: {m}" for n, m in h.hatalar[:3])
            if len(h.hatalar) > 3:
                mesaj += "…"
        self.durum.set_text(mesaj)
        self.durum.set_tooltip_text("\n".join(f"{C('satır')} {n}: {m}" for n, m in h.hatalar[:50]) or None)

    def _tara(self):
        if self.tarama is not None:  # tarama sürüyor: durdur
            self.tarama.durdur()
            self.durum.set_text(C("Durduruluyor…"))
            return
        h = hedefler.oku(self.giris.get_text())
        if not h.adet or h.hatalar:
            self.giris.add_css_class("error")
            if h.adet:
                self._hedef_bildir(h)
            else:
                self.durum.set_text(C("Geçerli bir IP, subnet veya aralık yaz"))
            return
        ipler, cozulmeyen = hedefler.genislet(h)
        if not ipler:
            self.durum.set_text(C("Çözülebilen hedef yok: ") + ", ".join(cozulmeyen[:5]))
            return
        self.makineler, self.ornek, self.kapali = [], False, set()
        self.yenile()
        self._not = ("" if not cozulmeyen else f" ({len(cozulmeyen)} " + C("ad çözülemedi") + ")")
        self._tara_dugme_ayarla(True)
        self.tarama = tarayici.Tarama(
            ipler, self.ayar, self.kimlik,
            on_host=lambda m: GLib.idle_add(self._tarama_host, m),
            on_ilerleme=lambda t, top, y: GLib.idle_add(self._tarama_ilerleme, t, top, y),
            on_bitti=lambda durdu: GLib.idle_add(self._tarama_bitti, durdu))
        self.durum.set_text(C("Taranıyor: ") + f"0/{len(ipler)} " + C("makine") + self._not)
        self.tarama.baslat()

    def _tara_dugme_ayarla(self, calisiyor):
        self.tara_simge.set_from_icon_name("media-playback-stop-symbolic" if calisiyor else "media-playback-start-symbolic")
        self.tara_etiket.set_text(C("Durdur") if calisiyor else C("Taramayı başlat"))

    def _tarama_host(self, makine):
        self.makineler = self.makineler + [makine]
        self.yenile()
        return False

    def _tarama_ilerleme(self, tarandi, toplam, yanit):
        self.durum.set_text(C("Taranıyor: ") + f"{tarandi}/{toplam} " + C("makine")
                            + f", {yanit} " + C("yanıt verdi") + self._not)
        return False

    def _tarama_bitti(self, durduruldu):
        self.tarama = None
        self._tara_dugme_ayarla(False)
        n = len(self.makineler)
        bas = C("Tarama durduruldu") if durduruldu else C("Tarama bitti")
        self.durum.set_text(f"{bas}: {n} " + C("makinede sonuç bulundu") + self._not)
        return False

    def _dosyadan(self):
        self.secici = Gtk.FileChooserNative(title=C("Hedef dosyası seç"), transient_for=self, action=Gtk.FileChooserAction.OPEN)
        f = Gtk.FileFilter()
        f.set_name(C("Metin dosyaları"))
        f.add_pattern("*.txt")
        self.secici.add_filter(f)
        self.secici.connect("response", lambda d, r: r == Gtk.ResponseType.ACCEPT and self.dosya_yukle(d.get_file().get_path()))
        self.secici.show()

    def dosya_yukle(self, yol):
        try:
            h = hedefler.dosyadan_oku(yol)
        except (OSError, TypeError) as e:
            self.durum.set_text(C("Dosya okunamadı: ") + str(e))
            return
        if h.adet:
            self.giris.set_text(", ".join(h.girdiler))
        self._hedef_bildir(h, os.path.basename(yol) + ": ")

    def _aktar(self):
        bicim = self.ayar["genel"]["bicim"]
        self.secici = Gtk.FileChooserNative(title=C("Dışa aktar"), transient_for=self, action=Gtk.FileChooserAction.SAVE)
        self.secici.set_current_name("paylasimlar." + bicim.lower())
        self.secici.connect("response", lambda d, r: r == Gtk.ResponseType.ACCEPT and self._aktar_yaz(d.get_file().get_path(), bicim))
        self.secici.show()

    def _aktar_yaz(self, yol, bicim):
        try:
            sonuclar.disa_aktar(self.gorunen, yol, bicim)
            self.durum.set_text(C("Dışa aktarıldı: ") + yol)
        except (OSError, TypeError) as e:
            self.durum.set_text(C("Dışa aktarılamadı: ") + str(e))

    def _secenekler(self):
        Secenekler(self, self.ayar, self._ayar_uygula).present()

    def _ayar_uygula(self, yeni):
        dil_degisti = yeni["genel"]["dil"] != self.ayar["genel"]["dil"]
        self.ayar = yeni
        try:
            ayarlar.kaydet(yeni)
            mesaj = C("Seçenekler kaydedildi")
        except OSError as e:
            mesaj = C("Seçenekler kaydedilemedi: ") + str(e)
        if dil_degisti:
            dil.ayarla(yeni["genel"]["dil"])
            self.set_title("ShareHunt")
            self._insa()  # tüm arayüzü yeni dille yeniden kur (sonuçlar korunur)
        else:
            self.yenile()
        self.durum.set_text(mesaj)

    def _kimlik(self):
        KimlikPenceresi(self, self.kimlik, self.ayar, self._kimlik_uygula).present()

    def _kimlik_uygula(self, yeni):
        self.kimlik = yeni
        self.durum.set_text(yeni.ozet())

    def _hakkinda(self):
        Gtk.AboutDialog(transient_for=self, modal=True, program_name="ShareHunt", version=SURUM,
                        comments=C("İç ağdaki açık paylaşımları bulur. Yalnızca yetkili olduğun ağlarda kullan.")).present()
