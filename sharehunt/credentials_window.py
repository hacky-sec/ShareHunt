"""Credentials window: protocols on the left, that protocol's account on the right."""
import copy

from gi.repository import Gtk

from . import credentials, settings
from .i18n import t


class CredentialsWindow(Gtk.Window):
    def __init__(self, parent, creds, cfg, apply_):
        super().__init__(title=t("Credentials"), transient_for=parent, modal=True, resizable=False,
                         default_width=600, default_height=380)
        self.c, self.cfg, self.apply_ = copy.deepcopy(creds), cfg, apply_
        self.fields, self.modes, self.pages = {}, {}, ["shared"] + [p[0] for p in credentials.PROTOCOLS]
        self.titles = {b[0]: b for b in settings.SCHEMA}
        self.add_css_class("compact")
        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        body = Gtk.Box(spacing=10, margin_top=10, margin_bottom=10, margin_start=10, margin_end=10, vexpand=True)
        self.listbox = Gtk.ListBox(width_request=150)
        self.listbox.add_css_class("category")
        self.stack = Gtk.Stack(hexpand=True)
        self._add("shared", t("Shared account"), "dialog-password-symbolic", self._shared_page())
        for p, extra, note in credentials.PROTOCOLS:
            self._add(p, t(self.titles[p][1]), self.titles[p][2], self._page(p, extra, note))
        self.listbox.connect("row-selected", lambda _l, r: r and self.stack.set_visible_child_name(self.pages[r.get_index()]))
        body.append(Gtk.Frame(child=self.listbox))
        body.append(self.stack)
        outer.append(body)
        outer.append(Gtk.Separator())
        bottom = Gtk.Box(spacing=6, margin_top=8, margin_bottom=8, margin_start=10, margin_end=10)
        self.message = Gtk.Label(xalign=0, hexpand=True, wrap=True)
        clear, cancel, ok = (Gtk.Button(label=t(x)) for x in ("Clear all", "Cancel", "OK"))
        clear.connect("clicked", self._clear)
        cancel.connect("clicked", lambda _b: self.close())
        ok.connect("clicked", self._ok)
        ok.add_css_class("suggested-action")
        for w in (clear, self.message, cancel, ok):
            bottom.append(w)
        outer.append(bottom)
        self.set_child(outer)
        self.set_default_widget(ok)
        keys = Gtk.ShortcutController()
        keys.add_shortcut(Gtk.Shortcut.new(Gtk.ShortcutTrigger.parse_string("Escape"),
                                           Gtk.CallbackAction.new(lambda *_: self.close() or True)))
        self.add_controller(keys)
        self._fill()
        self._select("shared")

    def _add(self, name, title, icon, page):
        box = Gtk.Box(spacing=8)
        box.append(Gtk.Image(icon_name=icon))
        box.append(Gtk.Label(label=title, xalign=0))
        self.listbox.append(box)
        self.stack.add_named(page, name)

    def _select(self, name):
        self.listbox.select_row(self.listbox.get_row_at_index(self.pages.index(name)))

    @staticmethod
    def _note(text):
        n = Gtk.Label(label=text, xalign=0, wrap=True, width_chars=48, max_width_chars=48)
        n.add_css_class("dim-label")
        return n

    def _form(self, name, extra):
        g = Gtk.Grid(row_spacing=4, column_spacing=12, margin_top=6, margin_bottom=8, margin_start=10, margin_end=10)
        rows = [("username", "Username"), ("password", "Key passphrase or password" if "key" in extra else "Password")]
        rows += [x for x in (("domain", "Domain"), ("auth", "Authentication"), ("key", "Private key")) if x[0] in extra]
        for i, (fld, label) in enumerate(rows):
            if fld == "password":
                w = Gtk.PasswordEntry(show_peek_icon=True, activates_default=True)
            elif fld == "auth":
                w = Gtk.DropDown.new_from_strings([t(x) for x in credentials.AUTH])
            else:
                w = Gtk.Entry(activates_default=True, placeholder_text="" if fld == "username" else t("Optional"))
            if fld != "auth":
                w.set_size_request(210, -1)
                w.connect("changed", lambda e: (e.remove_css_class("error"), self.message.set_text("")))
            w.set_halign(Gtk.Align.END)
            self.fields[name, fld] = w
            g.attach(Gtk.Label(label=t(label), xalign=0, hexpand=True, mnemonic_widget=w), 0, i, 1, 1)
            if fld == "key":
                box = Gtk.Box(spacing=4, halign=Gtk.Align.END)
                w.set_size_request(170, -1)
                b = Gtk.Button(icon_name="document-open-symbolic", tooltip_text=t("Select key file"))
                b.connect("clicked", lambda _b, e=w: self._pick_key(e))
                box.append(w)
                box.append(b)
                w = box
            g.attach(w, 1, i, 1, 1)
        return Gtk.Frame(label=t("Account"), child=g)

    def _shared_page(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        box.append(self._form("shared", ("domain",)))
        box.append(self._note(t("Used only on protocols set to \"Shared account\". Initially that is SMB only.")))
        box.append(self._note(t("Passwords aren't saved to disk; they're cleared when the app closes.")))
        return box

    def _page(self, p, extra, note):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        top = Gtk.Box(spacing=12)
        mode = Gtk.DropDown.new_from_strings([t(x) for x in credentials.MODES])
        top.append(Gtk.Label(label=t("For {}").format(t(self.titles[p][1])), xalign=0, hexpand=True, mnemonic_widget=mode))
        top.append(mode)
        form = self._form(p, extra)
        mode.connect("notify::selected", lambda *_: self._sensitivity(p))
        self.modes[p] = mode
        self._sensitivity(p)
        for w in (top, form, self._note(t(note))):
            box.append(w)
        if not self.cfg[p]["enabled"]:
            box.append(self._note(t("{} scanning is off in Settings.").format(t(self.titles[p][1]))))
        elif p in ("smb", "sftp") and not self.cfg[p]["account"]:
            box.append(self._note(t("Use of the provided account is off in Settings.")))
        return box

    def _sensitivity(self, p):
        mode = credentials.MODES[self.modes[p].get_selected()]
        for (name, fld), w in self.fields.items():
            if name == p:
                w = w.get_parent() if fld == "key" else w
                w.set_sensitive(mode != credentials.NO_ACCOUNT if fld == "auth" else mode == credentials.CUSTOM)
        if hasattr(self, "message"):
            self.message.set_text("")

    def _pick_key(self, entry):
        self.picker = Gtk.FileChooserNative(title=t("Select private key"), transient_for=self, action=Gtk.FileChooserAction.OPEN)
        self.picker.connect("response", lambda d, r: r == Gtk.ResponseType.ACCEPT and entry.set_text(d.get_file().get_path() or ""))
        self.picker.show()

    def _account(self, name):
        return self.c.shared if name == "shared" else self.c.custom[name]

    def _fill(self):
        for (name, fld), w in self.fields.items():
            v = getattr(self._account(name), fld)
            if fld == "auth":
                w.set_selected(credentials.AUTH.index(v))
            else:
                w.set_text(v)
        for p, w in self.modes.items():
            w.set_selected(credentials.MODES.index(self.c.mode[p]))

    def _clear(self, _b):
        self.c = credentials.Credentials()
        self._fill()
        self.message.set_text(t("All will be cleared on OK"))

    def _ok(self, _b):
        for (name, fld), w in self.fields.items():
            v = credentials.AUTH[w.get_selected()] if fld == "auth" else w.get_text()
            setattr(self._account(name), fld, v if fld == "password" else v.strip())
        for p, w in self.modes.items():
            self.c.mode[p] = credentials.MODES[w.get_selected()]
        if err := self.c.error():
            name = "shared" if self.c.mode[err[0]] == credentials.SHARED else err[0]
            self._select(name)
            self.fields[name, "username"].add_css_class("error")
            self.fields[name, "username"].grab_focus()
            self.message.set_text(t(self.titles[err[0]][1]) + ": " + t(err[1]))
            return
        self.apply_(self.c)
        self.close()
