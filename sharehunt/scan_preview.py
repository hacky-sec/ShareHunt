"""Confirmation dialog for the configured scan plan."""
from gi.repository import Gtk, Pango

from .credentials import scan_account
from .i18n import t


class ScanPreview(Gtk.Dialog):
    def __init__(self, parent, targets, plan, cfg, creds):
        super().__init__(title=t("Scan preview"), transient_for=parent, modal=True,
                         destroy_with_parent=True, default_width=640, default_height=510)
        self.add_button(t("Cancel"), Gtk.ResponseType.CANCEL)
        start = self.add_button(t("Start scan"), Gtk.ResponseType.ACCEPT)
        start.add_css_class("suggested-action")
        self.set_default_response(Gtk.ResponseType.CANCEL)

        body = self.get_content_area()
        body.set_spacing(12)
        body.set_margin_top(16)
        body.set_margin_bottom(12)
        body.set_margin_start(16)
        body.set_margin_end(16)

        body.append(Gtk.Label(label=t("Targets ({})").format(targets.count), xalign=0,
                              css_classes=["heading"]))
        entries = Gtk.Label(label=", ".join(targets.entries), xalign=0, selectable=True,
                            wrap=True, wrap_mode=Pango.WrapMode.WORD_CHAR)
        body.append(Gtk.ScrolledWindow(child=entries, hscrollbar_policy=Gtk.PolicyType.NEVER,
                                       propagate_natural_height=True, max_content_height=72))
        if targets.names:
            body.append(Gtk.Label(label=t("Hostnames are resolved after you start the scan."),
                                  xalign=0, wrap=True, css_classes=["dim-label"]))

        ports_by_check = {}
        for service, port, tls, udp in plan:
            ports_by_check.setdefault((service, tls, udp), []).append(port)

        grid = Gtk.Grid(column_spacing=18, row_spacing=8, margin_top=8, margin_bottom=8,
                        margin_start=8, margin_end=8)
        for col, label in enumerate(("Protocol", "Ports", "Configured account")):
            grid.attach(Gtk.Label(label=t(label), xalign=0, css_classes=["heading"]), col, 0, 1, 1)
        for row, ((service, tls, udp), ports) in enumerate(ports_by_check.items(), start=1):
            protocol = "FTPS" if service == "FTP" and tls else service
            transport = "UDP" if udp else "TLS" if tls else "TCP"
            ports_text = ", ".join(map(str, ports))
            account_text = "—"
            if scan_account(cfg, creds, service, tls):
                account_text = t(creds.mode[service.lower()])
                if service == "FTP":
                    account_text = t("{} over plain FTP").format(account_text)
            grid.attach(Gtk.Label(label=f"{protocol} · {transport}", xalign=0, valign=Gtk.Align.START),
                        0, row, 1, 1)
            grid.attach(Gtk.Label(label=ports_text, xalign=0, hexpand=True, wrap=True,
                                  wrap_mode=Pango.WrapMode.WORD_CHAR, max_width_chars=34,
                                  valign=Gtk.Align.START), 1, row, 1, 1)
            grid.attach(Gtk.Label(label=account_text, xalign=0, wrap=True, max_width_chars=22,
                                  valign=Gtk.Align.START), 2, row, 1, 1)
        body.append(Gtk.ScrolledWindow(child=grid, vexpand=True, hscrollbar_policy=Gtk.PolicyType.NEVER,
                                       min_content_height=180))
