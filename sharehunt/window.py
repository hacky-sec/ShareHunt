"""Main window."""
import os
from copy import deepcopy

from gi.repository import Gdk, Gio, GLib, GObject, Gtk, Pango

from . import VERSION, i18n, results, scanner, settings, targets
from .credentials import Credentials
from .credentials_window import CredentialsWindow
from .i18n import t
from .options import Options
from .scan_preview import ScanPreview

CSS = """
.compact { font-size: 0.95em; }
.compact entry, .compact spinbutton, .compact button, .compact checkbutton { min-height: 26px; }
.compact button { padding-top: 0; padding-bottom: 0; }
.category row { padding: 4px 8px; min-height: 22px; }
.results header button { padding: 4px 8px; }
.results cell { padding: 1px 8px; min-height: 30px; }
.results button { min-height: 24px; min-width: 24px; padding: 2px; }
.status { padding: 6px 12px; }
"""
ACTIONS = (("open", "folder-open-symbolic", "Open in file manager"), ("address", "edit-copy-symbolic", "Copy address"),
           ("command", "utilities-terminal-symbolic", "Copy command"))


class Row(GObject.Object):
    """A row in the tree: a subnet group, a host or a share."""

    def __init__(self, group=None, host=None, share=None):
        super().__init__()
        self.group, self.host, self.share = group, host, share

    def key(self):
        """Stable key for remembering collapse/expand state."""
        if self.group:
            return ("g", self.group[0])
        return ("h", self.host.ip)

    def text(self, column):
        if self.group:
            label, members = self.group
            total = [s for h in members for s in h.shares]
            count = f"{len(members)} " + t("hosts") + " · " + results.summary(total)
            return {"name": "", "service": "", "access": count}.get(column, label)
        h, s = self.host, self.share
        if s:
            if column == "access":
                return t("Login: ") + s.access[7:] if s.access.startswith("Login: ") else t(s.access)
            return {"name": "", "service": s.service}.get(column, s.display_name)
        return {"name": h.name, "service": "", "access": results.summary(h.shares)}.get(column, h.ip)


class MainWindow(Gtk.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="ShareHunt", default_width=860, default_height=580)
        self.cfg, self.creds = settings.load(), Credentials()
        self.hosts, self.collapsed = [], set()
        self.scan = None
        self.scan_preview = None
        self._scan_refresh_id = 0
        style = Gtk.CssProvider()
        style.load_from_data(CSS.encode())
        Gtk.StyleContext.add_provider_for_display(self.get_display(), style, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        for name, handler in (("from_file", self._from_file), ("export", self._export), ("settings", self._settings_dialog),
                              ("credentials", self._credentials_dialog), ("about", self._about), ("scan", self._scan),
                              ("save_results", self._save_results), ("open_results", self._open_results),
                              ("open", self._open), ("address", self._address), ("command", self._command)):
            a = Gio.SimpleAction.new(name, None)
            a.connect("activate", lambda _a, _p, f=handler: f())
            self.add_action(a)
        for accel, name in (("<Control>o", "from_file"), ("<Control>s", "export"), ("<Control>comma", "settings"), ("F5", "scan")):
            app.set_accels_for_action("win." + name, [accel])
        self.set_title("ShareHunt")
        self._build()

    def _build(self):
        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        menu = Gio.Menu()
        for title, items in (("File", (("Load targets from file…", "win.from_file"), ("Open results…", "win.open_results"),
                                       ("Save results…", "win.save_results"), ("Export…", "win.export"), ("Quit", "app.quit"))),
                             ("Settings", (("Settings…", "win.settings"), ("Credentials…", "win.credentials"))),
                             ("Help", (("About", "win.about"),))):
            sub = Gio.Menu()
            for o in items:
                sub.append(t(o[0]), o[1])
            menu.append_submenu(t(title), sub)
        outer.append(Gtk.PopoverMenuBar.new_from_model(menu))
        outer.append(Gtk.Separator())

        top = self._bar()
        self.entry = Gtk.Entry(hexpand=True, placeholder_text="10.0.0.0/24, 10.0.5.10-50")
        self.entry.connect("activate", lambda _g: self._scan())
        self.entry.connect("changed", lambda g: g.remove_css_class("error"))
        top.append(Gtk.Label(label=t("IP range"), mnemonic_widget=self.entry))
        top.append(self.entry)
        top.append(self._button("document-open-symbolic", t("Load targets from file"), "win.from_file"))
        self.scan_button = Gtk.Button(action_name="win.scan")
        ic = Gtk.Box(spacing=6)
        self.scan_icon = Gtk.Image(icon_name="media-playback-start-symbolic")
        self.scan_label = Gtk.Label(label=t("Start scan"))
        ic.append(self.scan_icon)
        ic.append(self.scan_label)
        self.scan_button.set_child(ic)
        self._set_scan_button(self.scan is not None)
        top.append(self.scan_button)
        top.append(self._button("dialog-password-symbolic", t("Credentials"), "win.credentials"))
        top.append(self._button("document-save-symbolic", t("Export"), "win.export"))
        outer.append(top)
        outer.append(Gtk.Separator())

        filt = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        topf = Gtk.Box(spacing=8, margin_top=8, margin_bottom=8, margin_start=12, margin_end=12)
        self.filter_button = Gtk.ToggleButton(tooltip_text=t("Toggle protocol filters"))
        fi = Gtk.Box(spacing=6)
        self.filter_arrow = Gtk.Image(icon_name="pan-end-symbolic")
        self.filter_count = Gtk.Label()
        self.filter_count.add_css_class("dim-label")
        fi.append(self.filter_arrow)
        fi.append(Gtk.Label(label=t("Protocols")))
        fi.append(self.filter_count)
        self.filter_button.set_child(fi)
        self.filter_button.connect("toggled", self._toggle_filter)
        self.search = Gtk.SearchEntry(hexpand=True, placeholder_text=t("Search host, share, service…"))
        self.search.connect("search-changed", lambda _e: self.refresh())
        self.accessible = Gtk.CheckButton(label=t("Only accessible"))
        self.accessible.connect("toggled", lambda _c: self.refresh())
        self.collapse = Gtk.Button()
        self.collapse.connect("clicked", self._collapse)
        topf.append(self.filter_button)
        topf.append(self.search)
        topf.append(self.accessible)
        topf.append(self.collapse)
        flow = Gtk.FlowBox(selection_mode=Gtk.SelectionMode.NONE, hexpand=True, column_spacing=14, row_spacing=4,
                           margin_top=2, margin_bottom=8, margin_start=12, margin_end=12, max_children_per_line=40)
        self.services = {}
        for b in settings.SCHEMA[1:]:
            c = Gtk.CheckButton(label=b[1], active=True)
            c.connect("toggled", lambda _c: self.refresh())
            self.services[b[0]] = c
            flow.append(c)
        self.filter_reveal = Gtk.Revealer(child=flow, transition_type=Gtk.RevealerTransitionType.SLIDE_DOWN)
        filt.append(topf)
        filt.append(self.filter_reveal)
        outer.append(filt)
        outer.append(Gtk.Separator())

        self.table = Gtk.ColumnView(show_row_separators=True, reorderable=False)
        self.table.add_css_class("results")
        self.table.connect("activate", lambda _t, i: self._activate_row(i))
        for title, column, width in ((t("IP address / share"), "place", 0), (t("Name"), "name", 150), (t("Service"), "service", 90),
                                     (t("Access"), "access", 180), ("", "action", 116)):
            f = Gtk.SignalListItemFactory()
            f.connect("setup", self._setup, column)
            f.connect("bind", self._bind, column)
            f.connect("unbind", self._unbind, column)
            k = Gtk.ColumnViewColumn(title=title, factory=f, resizable=column != "action", expand=not width)
            if width:
                k.set_fixed_width(width)
            if column != "action":
                # Sorting applies within each level (subnet rows, machines, shares).
                k.set_sorter(Gtk.CustomSorter.new(self._sorter_for(column)))
            self.table.append_column(k)
        # Wrap the clicked-column sorter so it sorts the tree level by level.
        self.row_sorter = Gtk.TreeListRowSorter.new(self.table.get_sorter())
        outer.append(Gtk.ScrolledWindow(child=self.table, vexpand=True))
        outer.append(Gtk.Separator())

        bottom = Gtk.Box()
        bottom.add_css_class("status")
        self.status = Gtk.Label(label=t("Ready — enter an IP range and start a scan"), xalign=0, hexpand=True, ellipsize=Pango.EllipsizeMode.END)
        self.counter = Gtk.Label()
        for e in (self.status, self.counter):
            e.add_css_class("dim-label")
            bottom.append(e)
        outer.append(bottom)
        self.set_child(outer)
        self.refresh()

    # --- building blocks
    @staticmethod
    def _bar():
        return Gtk.Box(spacing=8, margin_top=8, margin_bottom=8, margin_start=12, margin_end=12)

    @staticmethod
    def _button(icon, tip, action=None):
        b = Gtk.Button(icon_name=icon, tooltip_text=tip, action_name=action)
        b.update_property([Gtk.AccessibleProperty.LABEL], [tip])
        return b

    def _setup(self, _f, item, column):
        if column == "action":
            content = Gtk.Box(spacing=2, halign=Gtk.Align.END)
            for name, icon, tip in ACTIONS:
                b = self._button(icon, t(tip))
                b.add_css_class("flat")
                b.connect("clicked", lambda _b, a=name: (self.selection.set_selected(item.get_position()), self.activate_action("win." + a)))
                content.append(b)
        else:
            content = Gtk.Label(xalign=0, ellipsize=Pango.EllipsizeMode.END)
            if column == "place":
                box = Gtk.Box(spacing=6)
                box.append(Gtk.Image(icon_name="folder-symbolic"))
                box.append(content)
                content = Gtk.TreeExpander(child=box)
        right = Gtk.GestureClick(button=Gdk.BUTTON_SECONDARY)
        right.connect("pressed", lambda g, _n, x, y: self._right_click(g.get_widget(), item, x, y))
        content.add_controller(right)
        item.set_child(content)

    def _bind(self, _f, item, column):
        branch, w = item.get_item(), item.get_child()
        s = branch.get_item()
        if column == "action":
            w.set_visible(s.share is not None)
            if s.share:
                b, tip = w.get_first_child(), self._open_label(s.share)
                b.set_visible(tip is not None)
                b.set_tooltip_text(tip)
                b.update_property([Gtk.AccessibleProperty.LABEL], [tip or ""])
            return
        if column == "place":
            w.set_list_row(branch)
            icon = w.get_child().get_first_child()
            icon.set_visible(True)
            icon.set_from_icon_name(self._row_icon(s))
            w = icon.get_next_sibling()
        w.set_text(s.text(column))
        if column == "access":
            good = bool(s.share and s.share.accessible)
            if s.share and s.share.service == "NFS" and not self.cfg["nfs"]["highlight"]:
                good = False
            w.set_css_classes(["success"] if good else ["dim-label"])

    _ICON = {"RDP": "video-display-symbolic", "VNC": "video-display-symbolic", "ISCSI": "drive-multidisk-symbolic",
             "LDAP": "system-users-symbolic", "LDAPS": "system-users-symbolic", "SNMP": "network-wired-symbolic",
             "TELNET": "utilities-terminal-symbolic", "WINRM": "system-run-symbolic", "S3": "network-server-symbolic",
             "AFP": "folder-remote-symbolic", "TFTP": "folder-download-symbolic"}

    @staticmethod
    def _row_icon(s):
        if s.group:
            return "network-workgroup-symbolic"
        if not s.share:
            return "computer-symbolic"
        return MainWindow._icon(s.share)

    @staticmethod
    def _icon(s):
        if not s:
            return "folder-symbolic"
        if s.web:
            return "web-browser-symbolic"
        if s.mail:
            return "mail-unread-symbolic"
        if s.db:
            return "drive-harddisk-symbolic"
        return MainWindow._ICON.get(s.service, "folder-symbolic")

    @staticmethod
    def _open_label(s):
        """Remote desktop and file shares can be opened; other services are used via the command only."""
        if s.service in ("RDP", "VNC"):
            return t("Open in remote desktop")
        if s.web:
            return t("Open in browser")
        if s.kind == "share" and s.service not in ("S3", "TFTP", "RSYNC"):
            return t("Open in file manager")
        return None

    @staticmethod
    def _unbind(_f, item, column):
        if column == "place":
            item.get_child().set_list_row(None)

    # --- table
    def refresh(self):
        enabled = set()
        for b in settings.SCHEMA[1:]:
            c = self.services[b[0]]
            visible = self.cfg[b[0]]["enabled"]
            c.get_parent().set_visible(visible)
            if visible and c.get_active():
                enabled.add(b[0].upper())
        self.filter_count.set_text(f"({len(enabled)}/{sum(self.cfg[b[0]]['enabled'] for b in settings.SCHEMA[1:])})")
        self.visible = results.filter_results(self.hosts, enabled, self.accessible.get_active(),
                                              show_empty=self.cfg["general"]["show_empty"])
        self.visible = results.search(self.visible, self.search.get_text())
        self.groups = results.group_by(self.visible)
        root = Gio.ListStore(item_type=Row)
        for g in self.groups:
            root.append(Row(group=g))
        self.tree = Gtk.TreeListModel.new(root, False, True, self._children)
        # Drop the previous rows' expand handlers first: when old rows are freed they emit
        # notify::expanded(False), which would otherwise pollute self.collapsed.
        for row, hid in getattr(self, "_handlers", []):
            row.disconnect(hid)
        # autoexpand opens all rows; collapse the ones that should be closed and listen.
        # Without a kept reference GTK drops rows and the expanded notification is lost.
        self.rows_ref, self._handlers, i = [], [], 0
        while i < self.tree.get_n_items():
            branch = self.tree.get_row(i)
            self.rows_ref.append(branch)
            s = branch.get_item()
            if s.group or not s.share:  # only expandable rows
                self._handlers.append((branch, branch.connect("notify::expanded", self._expanded)))
                if s.key() in self.collapsed:
                    branch.set_expanded(False)  # removes the rows beneath it from the list
            i += 1
        # Column sorting reorders the display; the tree above keeps the expand/collapse state.
        sort_model = Gtk.SortListModel.new(self.tree, self.row_sorter)
        self.selection = Gtk.SingleSelection(model=sort_model, autoselect=False, can_unselect=True)
        self.table.set_model(self.selection)
        self.counter.set_text(f"{len(self.visible)} " + t("hosts") + ", "
                              + results.summary([s for h in self.visible for s in h.shares]))
        self._collapse_label()

    def _sorter_for(self, column):
        """Returns a compare(a, b) for two Row items; used per tree level."""
        def key(r):
            if column == "place":
                if r.group:
                    return results._ip_key(r.group[0].split("/")[0])
                if r.host and not r.share:
                    return results._ip_key(r.host.ip)
                return (2, (r.share.display_name or "").lower())
            return (r.text(column) or "").lower()

        def compare(a, b, _user=None):
            ka, kb = key(a), key(b)
            return (ka > kb) - (ka < kb)
        return compare

    @staticmethod
    def _children(s):
        if s.group:
            store = Gio.ListStore(item_type=Row)
            for h in s.group[1]:
                store.append(Row(host=h))
            return store
        if s.host and not s.share:
            store = Gio.ListStore(item_type=Row)
            for sh in s.host.shares:
                store.append(Row(host=s.host, share=sh))
            return store
        return None

    def _expanded(self, branch, _p):
        s = branch.get_item()
        if s:
            (self.collapsed.discard if branch.get_expanded() else self.collapsed.add)(s.key())
            self._collapse_label()

    def _all_groups_collapsed(self):
        return bool(self.groups) and all(("g", label) in self.collapsed for label, _ in self.groups)

    def _all_hosts_collapsed(self):
        hosts = [h for _label, members in self.groups for h in members]
        return bool(hosts) and all(("h", h.ip) in self.collapsed for h in hosts)

    def _collapse_label(self):
        if self._all_groups_collapsed():
            self.collapse.set_label(t("Expand all"))        # next click opens everything
        elif self._all_hosts_collapsed():
            self.collapse.set_label(t("Collapse subnets"))  # next click folds the subnets too
        else:
            self.collapse.set_label(t("Collapse machines"))  # next click folds the machines

    def _toggle_filter(self, button):
        on = button.get_active()
        self.filter_reveal.set_reveal_child(on)
        self.filter_arrow.set_from_icon_name("pan-down-symbolic" if on else "pan-end-symbolic")

    def _collapse(self, _b):
        # Cascade: machines -> subnets -> everything open.
        if self._all_groups_collapsed():
            self.collapsed = set()                           # open every level
        elif self._all_hosts_collapsed():
            for label, _members in self.groups:              # fold the subnets too
                self.collapsed.add(("g", label))
        else:
            for _label, members in self.groups:              # fold the machines, keep subnets open
                for h in members:
                    self.collapsed.add(("h", h.ip))
        self.refresh()

    def _activate_row(self, i):
        branch = self.selection.get_item(i)
        if branch.get_item().share:
            self._open()
        else:
            branch.set_expanded(not branch.get_expanded())

    def _right_click(self, w, item, x, y):
        s = item.get_item().get_item().share
        if not s:
            return
        self.selection.set_selected(item.get_position())
        menu = Gio.Menu()
        for name, _icon, label in ACTIONS:
            if text := self._open_label(s) if name == "open" else t(label):
                menu.append(text, "win." + name)
        pop = Gtk.PopoverMenu.new_from_model(menu)
        pop.set_parent(w)
        r = Gdk.Rectangle()
        r.x, r.y, r.width, r.height = int(x), int(y), 1, 1
        pop.set_pointing_to(r)
        # If it unparents immediately on close, the chosen action is lost before it runs.
        pop.connect("closed", lambda q: GLib.idle_add(lambda: q.unparent() or False))
        pop.popup()

    # --- actions
    def _selected(self):
        branch = self.selection.get_selected_item()
        s = branch.get_item() if branch else None
        return (s.host, s.share) if s and s.share else None

    def _open(self):
        if not (s := self._selected()):
            return
        if self._open_label(s[1]) is None:
            self.status.set_text(t("This service can't be opened here; copy the command and use it in a terminal"))
            return
        Gio.AppInfo.launch_default_for_uri_async(results.address(*s), None, None, self._open_done)

    def _open_done(self, _k, result):
        try:
            Gio.AppInfo.launch_default_for_uri_finish(result)
        except GLib.Error as err:
            self.status.set_text(t("Couldn't open: ") + err.message)

    def _copy(self, produce):
        if s := self._selected():
            self.get_clipboard().set(produce(*s))
            self.status.set_text(t("Copied: ") + produce(*s))

    def _address(self):
        self._copy(results.address)

    def _command(self):
        self._copy(results.command)

    def _report_targets(self, h, source=""):
        msg = f"{source}{h.count} " + t("targets ready")
        if h.errors:
            msg += f", {len(h.errors)} " + t("invalid entries") + ": " \
                + ", ".join(f"{t('line')} {n}: {m}" for n, m in h.errors[:3])
            if len(h.errors) > 3:
                msg += "…"
        self.status.set_text(msg)
        self.status.set_tooltip_text("\n".join(f"{t('line')} {n}: {m}" for n, m in h.errors[:50]) or None)

    def _scan(self):
        if self.scan is not None:  # a scan is running: stop it
            self.scan.stop()
            self.status.set_text(t("Stopping…"))
            return
        if self.scan_preview is not None:
            self.scan_preview.present()
            return
        h = targets.parse(self.entry.get_text())
        if not h.count or h.errors:
            self.entry.add_css_class("error")
            if h.count:
                self._report_targets(h)
            else:
                self.status.set_text(t("Enter a valid IP, subnet or range"))
            return
        if h.count > targets.MAX_TARGETS:
            self.status.set_text(t("{} targets exceed the per-scan limit of {}.").format(h.count, targets.MAX_TARGETS))
            return
        cfg, creds = deepcopy(self.cfg), deepcopy(self.creds)
        plan = scanner.port_plan(cfg)
        if not plan:
            self.status.set_text(t("Enable at least one protocol with ports in Settings."))
            return
        self.scan_preview = ScanPreview(self, h, plan, cfg, creds)
        self.scan_preview.connect("response", self._confirm_scan, h, cfg, creds)
        self.scan_preview.present()

    def _confirm_scan(self, preview, response, targets, cfg, creds):
        self.scan_preview = None
        preview.destroy()
        if response == Gtk.ResponseType.ACCEPT and self.scan is None:
            self._start_scan(targets, cfg, creds)

    def _start_scan(self, targets, cfg, creds):
        self._tail, self._unresolved, self._scan_has_targets = "", [], False
        self._set_scan_button(True)
        self.scan = scanner.Scan(
            targets, cfg, creds,
            on_host=lambda m: GLib.idle_add(self._scan_host, m),
            on_progress=lambda s, tot, r: GLib.idle_add(self._scan_progress, s, tot, r),
            on_done=lambda stopped: GLib.idle_add(self._scan_done, stopped),
            on_ready=lambda total, unresolved: GLib.idle_add(self._scan_ready, total, unresolved))
        self.status.set_text(t("Preparing targets…"))
        self.scan.start()

    def _scan_ready(self, total, unresolved):
        self._unresolved = unresolved
        if total:
            self._scan_has_targets = True
            self.hosts, self.collapsed = [], set()
            self.refresh()
            self._tail = "" if not unresolved else f" ({len(unresolved)} " + t("names unresolved") + ")"
            self._scan_progress(0, total, 0)
        return False

    def _set_scan_button(self, running):
        self.scan_icon.set_from_icon_name("media-playback-stop-symbolic" if running else "media-playback-start-symbolic")
        self.scan_label.set_text(t("Stop") if running else t("Start scan"))

    def _scan_host(self, host):
        self.hosts.append(host)
        if not self._scan_refresh_id:
            self._scan_refresh_id = GLib.timeout_add(100, self._refresh_scan_results)
        return False

    def _refresh_scan_results(self):
        self._scan_refresh_id = 0
        self.refresh()
        return False

    def _scan_progress(self, scanned, total, responded):
        if not self.scan.stopping:
            self.status.set_text(t("Scanning: ") + f"{scanned}/{total} " + t("hosts")
                                 + f", {responded} " + t("responded") + self._tail)
        return False

    def _scan_done(self, stopped):
        self.scan = None
        self._set_scan_button(False)
        if self._scan_refresh_id:
            GLib.source_remove(self._scan_refresh_id)
            self._refresh_scan_results()
        if not stopped and self._unresolved and not self._scan_has_targets:
            self.status.set_text(t("No resolvable targets: ") + ", ".join(self._unresolved[:5]))
            return False
        n = sum(bool(host.shares) for host in self.hosts) if self._scan_has_targets else 0
        head = t("Scan stopped") if stopped else t("Scan finished")
        self.status.set_text(f"{head}: {n} " + t("hosts returned results") + self._tail)
        return False

    def _from_file(self):
        self.picker = Gtk.FileChooserNative(title=t("Select target file"), transient_for=self, action=Gtk.FileChooserAction.OPEN)
        f = Gtk.FileFilter()
        f.set_name(t("Text files"))
        f.add_pattern("*.txt")
        self.picker.add_filter(f)
        self.picker.connect("response", lambda d, r: r == Gtk.ResponseType.ACCEPT and self.load_file(d.get_file().get_path()))
        self.picker.show()

    def load_file(self, path):
        try:
            h = targets.read_file(path)
        except (OSError, TypeError) as e:
            self.status.set_text(t("Couldn't read file: ") + str(e))
            return
        if h.count:
            self.entry.set_text(", ".join(h.entries))
        self._report_targets(h, os.path.basename(path) + ": ")

    def _export(self):
        fmt = self.cfg["general"]["export_format"]
        self.picker = Gtk.FileChooserNative(title=t("Export"), transient_for=self, action=Gtk.FileChooserAction.SAVE)
        self.picker.set_current_name("shares." + fmt.lower())
        self.picker.connect("response", lambda d, r: r == Gtk.ResponseType.ACCEPT and self._write_export(d.get_file().get_path(), fmt))
        self.picker.show()

    def _write_export(self, path, fmt):
        try:
            results.export_(self.visible, path, fmt)
            self.status.set_text(t("Exported: ") + path)
        except (OSError, TypeError) as e:
            self.status.set_text(t("Export failed: ") + str(e))

    def _save_results(self):
        self.picker = Gtk.FileChooserNative(title=t("Save results"), transient_for=self, action=Gtk.FileChooserAction.SAVE)
        self.picker.set_current_name("scan.sharehunt.json")
        self.picker.connect("response", lambda d, r: r == Gtk.ResponseType.ACCEPT and self._write_results(d.get_file().get_path()))
        self.picker.show()

    def _write_results(self, path):
        try:
            results.save_hosts(self.hosts, path)
            self.status.set_text(t("Results saved: ") + path)
        except (OSError, TypeError) as e:
            self.status.set_text(t("Couldn't save results: ") + str(e))

    def _open_results(self):
        self.picker = Gtk.FileChooserNative(title=t("Open results"), transient_for=self, action=Gtk.FileChooserAction.OPEN)
        f = Gtk.FileFilter()
        f.set_name("ShareHunt JSON")
        f.add_pattern("*.json")
        self.picker.add_filter(f)
        self.picker.connect("response", lambda d, r: r == Gtk.ResponseType.ACCEPT and self._read_results(d.get_file().get_path()))
        self.picker.show()

    def _read_results(self, path):
        try:
            hosts = results.load_hosts(path)
        except (OSError, ValueError, KeyError, TypeError) as e:
            self.status.set_text(t("Couldn't open results: ") + str(e))
            return
        self.hosts, self.collapsed = hosts, set()
        self.refresh()
        self.status.set_text(t("Results loaded: ") + f"{len(hosts)} " + t("hosts") + f" ({os.path.basename(path)})")

    def _settings_dialog(self):
        Options(self, self.cfg, self._apply_settings).present()

    def _apply_settings(self, new):
        language_changed = new["general"]["language"] != self.cfg["general"]["language"]
        self.cfg = new
        try:
            settings.save(new)
            msg = t("Settings saved")
        except OSError as e:
            msg = t("Couldn't save settings: ") + str(e)
        if language_changed:
            i18n.set_language(new["general"]["language"])
            self.set_title("ShareHunt")
            self._build()  # rebuild the whole UI in the new language (results are kept)
        else:
            self.refresh()
        self.status.set_text(msg)

    def _credentials_dialog(self):
        CredentialsWindow(self, self.creds, self.cfg, self._apply_credentials).present()

    def _apply_credentials(self, new):
        self.creds = new
        self.status.set_text(new.summary())

    def _about(self):
        Gtk.AboutDialog(transient_for=self, modal=True, program_name="ShareHunt", version=VERSION,
                        comments=t("Finds open shares on the internal network. Use only on networks you're authorized to test.")).present()
