import sys

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio  # noqa: E402

from .pencere import AnaPencere  # noqa: E402


class Uygulama(Adw.Application):  # Adw, açık/koyu tema takibi için
    def __init__(self):
        super().__init__(application_id="com.sharehunt.App", flags=Gio.ApplicationFlags(0))

    def do_startup(self):
        Adw.Application.do_startup(self)
        cik = Gio.SimpleAction.new("cik", None)
        cik.connect("activate", lambda *_: self.quit())
        self.add_action(cik)
        self.set_accels_for_action("app.cik", ["<Control>q"])

    def do_activate(self):
        (self.get_active_window() or AnaPencere(self)).present()


if __name__ == "__main__":
    sys.exit(Uygulama().run(sys.argv))
