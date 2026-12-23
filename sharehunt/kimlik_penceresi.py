"""Kimlik bilgileri penceresi: solda protokoller, sağda o protokolün hesabı."""
import copy

from gi.repository import Gtk

from . import ayarlar, kimlik
from .dil import C


class KimlikPenceresi(Gtk.Window):
    def __init__(self, ust, kimlikler, ayar, uygula):
        super().__init__(title=C("Kimlik bilgileri"), transient_for=ust, modal=True, resizable=False,
                         default_width=600, default_height=380)
        self.k, self.ayar, self.uygula = copy.deepcopy(kimlikler), ayar, uygula
        self.alanlar, self.kipler, self.sayfalar = {}, {}, ["ortak"] + [p[0] for p in kimlik.PROTOKOLLER]
        self.basliklar = {b[0]: b for b in ayarlar.SEMA}
        self.add_css_class("sik")
        dis = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        govde = Gtk.Box(spacing=10, margin_top=10, margin_bottom=10, margin_start=10, margin_end=10, vexpand=True)
        self.liste = Gtk.ListBox(width_request=150)
        self.liste.add_css_class("kategori")
        self.yigin = Gtk.Stack(hexpand=True)
        self._ekle("ortak", C("Ortak hesap"), "dialog-password-symbolic", self._ortak_sayfa())
        for p, ek, aciklama in kimlik.PROTOKOLLER:
            self._ekle(p, C(self.basliklar[p][1]), self.basliklar[p][2], self._sayfa(p, ek, aciklama))
        self.liste.connect("row-selected", lambda _l, r: r and self.yigin.set_visible_child_name(self.sayfalar[r.get_index()]))
        govde.append(Gtk.Frame(child=self.liste))
        govde.append(self.yigin)
        dis.append(govde)
        dis.append(Gtk.Separator())
        alt = Gtk.Box(spacing=6, margin_top=8, margin_bottom=8, margin_start=10, margin_end=10)
        self.mesaj = Gtk.Label(xalign=0, hexpand=True, wrap=True)
        temizle, vazgec, tamam = (Gtk.Button(label=C(x)) for x in ("Tümünü temizle", "Vazgeç", "Tamam"))
        temizle.connect("clicked", self._temizle)
        vazgec.connect("clicked", lambda _d: self.close())
        tamam.connect("clicked", self._tamam)
        tamam.add_css_class("suggested-action")
        for w in (temizle, self.mesaj, vazgec, tamam):
            alt.append(w)
        dis.append(alt)
        self.set_child(dis)
        self.set_default_widget(tamam)
        tus = Gtk.ShortcutController()
        tus.add_shortcut(Gtk.Shortcut.new(Gtk.ShortcutTrigger.parse_string("Escape"),
                                          Gtk.CallbackAction.new(lambda *_: self.close() or True)))
        self.add_controller(tus)
        self._doldur()
        self._sec("ortak")

    def _ekle(self, ad, baslik, simge, sayfa):
        kutu = Gtk.Box(spacing=8)
        kutu.append(Gtk.Image(icon_name=simge))
        kutu.append(Gtk.Label(label=baslik, xalign=0))
        self.liste.append(kutu)
        self.yigin.add_named(sayfa, ad)

    def _sec(self, ad):
        self.liste.select_row(self.liste.get_row_at_index(self.sayfalar.index(ad)))

    @staticmethod
    def _not(metin):
        n = Gtk.Label(label=metin, xalign=0, wrap=True, width_chars=48, max_width_chars=48)
        n.add_css_class("dim-label")
        return n

    def _form(self, ad, ek):
        g = Gtk.Grid(row_spacing=4, column_spacing=12, margin_top=6, margin_bottom=8, margin_start=10, margin_end=10)
        satirlar = [("kullanici", "Kullanıcı"), ("parola", "Anahtar parolası veya parola" if "anahtar" in ek else "Parola")]
        satirlar += [x for x in (("alan", "Etki alanı"), ("dogrulama", "Kimlik doğrulama"), ("anahtar", "Özel anahtar")) if x[0] in ek]
        for i, (alan, etiket) in enumerate(satirlar):
            if alan == "parola":
                w = Gtk.PasswordEntry(show_peek_icon=True, activates_default=True)
            elif alan == "dogrulama":
                w = Gtk.DropDown.new_from_strings([C(x) for x in kimlik.DOGRULAMA])
            else:
                w = Gtk.Entry(activates_default=True, placeholder_text="" if alan == "kullanici" else C("İsteğe bağlı"))
            if alan != "dogrulama":
                w.set_size_request(210, -1)
                w.connect("changed", lambda e: (e.remove_css_class("error"), self.mesaj.set_text("")))
            w.set_halign(Gtk.Align.END)
            self.alanlar[ad, alan] = w
            g.attach(Gtk.Label(label=C(etiket), xalign=0, hexpand=True, mnemonic_widget=w), 0, i, 1, 1)
            if alan == "anahtar":
                kutu = Gtk.Box(spacing=4, halign=Gtk.Align.END)
                w.set_size_request(170, -1)
                d = Gtk.Button(icon_name="document-open-symbolic", tooltip_text=C("Anahtar dosyası seç"))
                d.connect("clicked", lambda _d, e=w: self._anahtar_sec(e))
                kutu.append(w)
                kutu.append(d)
                w = kutu
            g.attach(w, 1, i, 1, 1)
        return Gtk.Frame(label=C("Hesap"), child=g)

    def _ortak_sayfa(self):
        kutu = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        kutu.append(self._form("ortak", ("alan",)))
        kutu.append(self._not(C("Yalnızca \"Ortak hesap\" seçili protokollerde kullanılır. Başlangıçta bu sadece SMB'dir.")))
        kutu.append(self._not(C("Parolalar diske kaydedilmez, uygulama kapanınca silinir.")))
        return kutu

    def _sayfa(self, p, ek, aciklama):
        kutu = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        ust = Gtk.Box(spacing=12)
        kip = Gtk.DropDown.new_from_strings([C(x) for x in kimlik.KIPLER])
        ust.append(Gtk.Label(label=C("{} için").format(C(self.basliklar[p][1])), xalign=0, hexpand=True, mnemonic_widget=kip))
        ust.append(kip)
        form = self._form(p, ek)
        kip.connect("notify::selected", lambda *_: self._etkinlik(p))
        self.kipler[p] = kip
        self._etkinlik(p)
        for w in (ust, form, self._not(C(aciklama))):
            kutu.append(w)
        if not self.ayar[p]["acik"]:
            kutu.append(self._not(C("{} taraması Seçenekler'de kapalı.").format(C(self.basliklar[p][1]))))
        elif p in ("smb", "sftp") and not self.ayar[p]["hesap"]:
            kutu.append(self._not(C("Seçenekler'de verilen hesabın kullanımı kapalı.")))
        return kutu

    def _etkinlik(self, p):
        kip = kimlik.KIPLER[self.kipler[p].get_selected()]
        for (ad, alan), w in self.alanlar.items():
            if ad == p:
                w = w.get_parent() if alan == "anahtar" else w
                w.set_sensitive(kip != kimlik.HESAPSIZ if alan == "dogrulama" else kip == kimlik.OZEL)
        if hasattr(self, "mesaj"):
            self.mesaj.set_text("")

    def _anahtar_sec(self, giris):
        self.secici = Gtk.FileChooserNative(title=C("Özel anahtar seç"), transient_for=self, action=Gtk.FileChooserAction.OPEN)
        self.secici.connect("response", lambda d, r: r == Gtk.ResponseType.ACCEPT and giris.set_text(d.get_file().get_path() or ""))
        self.secici.show()

    def _hesap(self, ad):
        return self.k.ortak if ad == "ortak" else self.k.ozel[ad]

    def _doldur(self):
        for (ad, alan), w in self.alanlar.items():
            v = getattr(self._hesap(ad), alan)
            if alan == "dogrulama":
                w.set_selected(kimlik.DOGRULAMA.index(v))
            else:
                w.set_text(v)
        for p, w in self.kipler.items():
            w.set_selected(kimlik.KIPLER.index(self.k.kip[p]))

    def _temizle(self, _d):
        self.k = kimlik.Kimlikler()
        self._doldur()
        self.mesaj.set_text(C("Tamam deyince hepsi silinir"))

    def _tamam(self, _d):
        for (ad, alan), w in self.alanlar.items():
            v = kimlik.DOGRULAMA[w.get_selected()] if alan == "dogrulama" else w.get_text()
            setattr(self._hesap(ad), alan, v if alan == "parola" else v.strip())
        for p, w in self.kipler.items():
            self.k.kip[p] = kimlik.KIPLER[w.get_selected()]
        if h := self.k.hata():
            ad = "ortak" if self.k.kip[h[0]] == kimlik.ORTAK else h[0]
            self._sec(ad)
            self.alanlar[ad, "kullanici"].add_css_class("error")
            self.alanlar[ad, "kullanici"].grab_focus()
            self.mesaj.set_text(C(self.basliklar[h[0]][1]) + ": " + C(h[1]))
            return
        self.uygula(self.k)
        self.close()
