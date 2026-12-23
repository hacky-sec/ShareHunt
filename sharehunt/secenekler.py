"""SoftPerfect düzeninde Seçenekler penceresi: solda kategoriler, sağda gruplar."""
import copy

from gi.repository import Gtk

from . import ayarlar
from .dil import C


class Secenekler(Gtk.Window):
    def __init__(self, ust, ayar, uygula):
        super().__init__(title=C("Seçenekler"), transient_for=ust, modal=True, resizable=False,
                         default_width=600, default_height=460)
        self.ayar, self.uygula, self.alanlar, self.bolum = copy.deepcopy(ayar), uygula, {}, ayarlar.SEMA[0]
        self.add_css_class("sik")
        dis = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        govde = Gtk.Box(spacing=10, margin_top=10, margin_bottom=10, margin_start=10, margin_end=10, vexpand=True)
        self.liste = Gtk.ListBox(width_request=150)
        self.liste.add_css_class("kategori")
        cerceve = Gtk.Frame(child=self.liste)
        self.yigin = Gtk.Stack(hexpand=True)
        self.etiketler = {}
        for b in ayarlar.SEMA:
            kutu = Gtk.Box(spacing=8)
            self.etiketler[b[0]] = Gtk.Label(xalign=0)
            kutu.append(Gtk.Image(icon_name=b[2]))
            kutu.append(self.etiketler[b[0]])
            self.liste.append(kutu)
            self.yigin.add_named(self._sayfa(b), b[0])
        self.liste.connect("row-selected", self._secildi)
        govde.append(cerceve)
        govde.append(self.yigin)
        dis.append(govde)
        dis.append(Gtk.Separator())
        alt = Gtk.Box(spacing=6, margin_top=8, margin_bottom=8, margin_start=10, margin_end=10)
        self.mesaj = Gtk.Label(xalign=0, hexpand=True, wrap=True)
        for ad, islem in (("Varsayılan", self._varsayilan), (None, None), ("Vazgeç", lambda *_: self.close()),
                          ("Tamam", self._tamam)):
            if ad is None:
                alt.append(self.mesaj)
                continue
            d = Gtk.Button(label=C(ad))
            d.connect("clicked", islem)
            if ad == "Tamam":
                d.add_css_class("suggested-action")
                self.set_default_widget(d)
            alt.append(d)
        dis.append(alt)
        self.set_child(dis)
        tus = Gtk.ShortcutController()
        tus.add_shortcut(Gtk.Shortcut.new(Gtk.ShortcutTrigger.parse_string("Escape"),
                                          Gtk.CallbackAction.new(lambda *_: self.close() or True)))
        self.add_controller(tus)
        self.alanlar["smb", "portlar"].connect("changed", self._kapsam_yaz)
        for a in ("en_eski", "koruma"):
            self.alanlar["smb", a].connect("notify::selected", self._kapsam_yaz)
        for b in ayarlar.SEMA:
            self._doldur(b)
        self._kapsam_yaz()
        self.liste.select_row(self.liste.get_row_at_index(0))

    def _sayfa(self, b):
        kutu = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        gruplar = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        if b[0] != "genel":
            acik = Gtk.CheckButton(label=C("{} taramasını etkinleştir").format(C(b[1])))
            acik.connect("toggled", lambda c: (gruplar.set_sensitive(c.get_active()), self._etiket(b, c.get_active())))
            self.alanlar[b[0], "acik"] = acik
            kutu.append(acik)
        self._etiket(b, True)
        for baslik, alanlar in b[4]:
            ic = Gtk.Grid(row_spacing=4, column_spacing=12, margin_top=6, margin_bottom=8, margin_start=10, margin_end=10)
            for i, a in enumerate(alanlar):
                if a.tur == "bool":
                    w = Gtk.CheckButton(label=C(a.etiket))
                    ic.attach(w, 0, i, 2, 1)
                else:
                    if a.tur == "sayi":
                        w = Gtk.SpinButton.new_with_range(a.alt, a.ust, 1)
                    elif a.tur == "secim":
                        w = Gtk.DropDown.new_from_strings([C(o) for o in a.secenekler])
                    else:
                        w = Gtk.Entry(width_chars=20, activates_default=True)
                        w.connect("changed", lambda e: (e.remove_css_class("error"), self.mesaj.set_text("")))
                    w.set_halign(Gtk.Align.END)
                    ic.attach(Gtk.Label(label=C(a.etiket), xalign=0, hexpand=True, mnemonic_widget=w), 0, i, 1, 1)
                    ic.attach(w, 1, i, 1, 1)
                self.alanlar[b[0], a.anahtar] = w
            if any(a.anahtar == "en_eski" for a in alanlar):
                self.kapsam = Gtk.Label(xalign=0, wrap=True, width_chars=46, max_width_chars=46)
                ic.attach(self.kapsam, 0, len(alanlar), 2, 1)
            gruplar.append(Gtk.Frame(label=C(baslik), child=ic))
        kutu.append(gruplar)
        return kutu

    def _kapsam_yaz(self, *_):
        sec = [list(a.secenekler)[self.alanlar["smb", a.anahtar].get_selected()]
               for a in ayarlar.alanlar(ayarlar.SEMA[1]) if a.tur == "secim"]
        try:
            tam, metin = ayarlar.smb_kapsam(*sec, ayarlar.port_oku(self.alanlar["smb", "portlar"].get_text()))
        except ValueError:
            tam, metin = False, C("Portları düzeltince kapsam görünür.")
        self.kapsam.set_text(metin)
        self.kapsam.set_css_classes(["success" if tam else "warning"])

    def _etiket(self, b, acik):
        self.etiketler[b[0]].set_text(C(b[1]) if acik else C("{} (kapalı)").format(C(b[1])))

    def _secildi(self, _l, satir):
        if satir:
            self.bolum = ayarlar.SEMA[satir.get_index()]
            self.yigin.set_visible_child_name(self.bolum[0])

    def _doldur(self, b):
        d = self.ayar[b[0]]
        if b[0] != "genel":
            w = self.alanlar[b[0], "acik"]
            w.set_active(d["acik"])
            w.emit("toggled")
        for a in ayarlar.alanlar(b):
            w, v = self.alanlar[b[0], a.anahtar], d[a.anahtar]
            if a.tur == "bool":
                w.set_active(v)
            elif a.tur == "sayi":
                w.set_value(v)
            elif a.tur == "secim":
                w.set_selected(a.secenekler.index(v))
            else:
                w.set_text(", ".join(map(str, v)))

    def _varsayilan(self, _d):
        self.ayar[self.bolum[0]] = ayarlar.varsayilan_bolum(self.bolum)
        self._doldur(self.bolum)
        self.mesaj.set_text(C("{} varsayılana döndü").format(C(self.bolum[1])))

    def _tamam(self, _d):
        yeni = ayarlar.varsayilanlar()
        for i, b in enumerate(ayarlar.SEMA):
            if b[0] != "genel":
                yeni[b[0]]["acik"] = self.alanlar[b[0], "acik"].get_active()
            for a in ayarlar.alanlar(b):
                w = self.alanlar[b[0], a.anahtar]
                if a.tur == "bool":
                    v = w.get_active()
                elif a.tur == "sayi":
                    w.update()
                    v = w.get_value_as_int()
                elif a.tur == "secim":
                    v = a.secenekler[w.get_selected()]
                else:
                    try:
                        v = ayarlar.port_oku(w.get_text(), a.bos)
                    except ValueError as h:
                        self.liste.select_row(self.liste.get_row_at_index(i))
                        w.add_css_class("error")
                        w.grab_focus()
                        self.mesaj.set_text(C(b[1]) + ", " + C(a.etiket) + ": " + str(h))
                        return
                yeni[b[0]][a.anahtar] = v
        self.uygula(yeni)
        self.close()
