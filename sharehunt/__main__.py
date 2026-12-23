import sys

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio  # noqa: E402

from .window import MainWindow  # noqa: E402


class Application(Adw.Application):  # Adw, to follow the light/dark theme
    def __init__(self):
        super().__init__(application_id="com.sharehunt.App", flags=Gio.ApplicationFlags(0))

    def do_startup(self):
        Adw.Application.do_startup(self)
        quit_ = Gio.SimpleAction.new("quit", None)
        quit_.connect("activate", lambda *_: self.quit())
        self.add_action(quit_)
        self.set_accels_for_action("app.quit", ["<Control>q"])

    def do_activate(self):
        (self.get_active_window() or MainWindow(self)).present()


if __name__ == "__main__":
    sys.exit(Application().run(sys.argv))
