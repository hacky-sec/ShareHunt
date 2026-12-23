"""Settings window in SoftPerfect layout: categories on the left, groups on the right."""
import copy

from gi.repository import Gtk, Pango

from . import settings
from .i18n import t


class Options(Gtk.Window):
    def __init__(self, parent, cfg, apply_):
        super().__init__(title=t("Settings"), transient_for=parent, modal=True, resizable=False,
                         default_width=600, default_height=460)
        self.cfg, self.apply_, self.fields, self.section = copy.deepcopy(cfg), apply_, {}, settings.SCHEMA[0]
        self.add_css_class("compact")
        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        body = Gtk.Box(spacing=10, margin_top=10, margin_bottom=10, margin_start=10, margin_end=10, vexpand=True)
        self.listbox = Gtk.ListBox(width_request=150)
        self.listbox.add_css_class("category")
        frame = Gtk.Frame(child=self.listbox)
        self.stack = Gtk.Stack(hexpand=True, vhomogeneous=False)
        self.labels = {}
        for b in settings.SCHEMA:
            box = Gtk.Box(spacing=8)
            self.labels[b[0]] = Gtk.Label(xalign=0)
            box.append(Gtk.Image(icon_name=b[2]))
            box.append(self.labels[b[0]])
            self.listbox.append(box)
            self.stack.add_named(self._page(b), b[0])
        self.listbox.connect("row-selected", self._selected)
        body.append(frame)
        body.append(Gtk.ScrolledWindow(child=self.stack, hexpand=True, vexpand=True,
                                       hscrollbar_policy=Gtk.PolicyType.NEVER))
        outer.append(body)
        outer.append(Gtk.Separator())
        bottom = Gtk.Box(spacing=6, margin_top=8, margin_bottom=8, margin_start=10, margin_end=10)
        self.message = Gtk.Label(xalign=0, hexpand=True, wrap=True)
        for lbl, handler in (("Default", self._default), (None, None), ("Cancel", lambda *_: self.close()),
                             ("OK", self._ok)):
            if lbl is None:
                bottom.append(self.message)
                continue
            b = Gtk.Button(label=t(lbl))
            b.connect("clicked", handler)
            if lbl == "OK":
                b.add_css_class("suggested-action")
                self.set_default_widget(b)
            bottom.append(b)
        outer.append(bottom)
        self.set_child(outer)
        keys = Gtk.ShortcutController()
        keys.add_shortcut(Gtk.Shortcut.new(Gtk.ShortcutTrigger.parse_string("Escape"),
                                           Gtk.CallbackAction.new(lambda *_: self.close() or True)))
        self.add_controller(keys)
        self.fields["smb", "ports"].get_buffer().connect("changed", self._write_coverage)
        for a in ("min_version", "protection"):
            self.fields["smb", a].connect("notify::selected", self._write_coverage)
        for b in settings.SCHEMA:
            self._fill(b)
        self._write_coverage()
        self.listbox.select_row(self.listbox.get_row_at_index(0))

    def _page(self, b):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        groups = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        if b[0] != "general":
            enabled = Gtk.CheckButton(label=t("Enable {} scan").format(t(b[1])))
            enabled.connect("toggled", lambda c: (groups.set_sensitive(c.get_active()), self._label(b, c.get_active())))
            self.fields[b[0], "enabled"] = enabled
            box.append(enabled)
        self._label(b, True)
        for title, flds in b[4]:
            grid = Gtk.Grid(row_spacing=4, column_spacing=12, margin_top=6, margin_bottom=8, margin_start=10, margin_end=10)
            row = 0
            for a in flds:
                if a.kind == "bool":
                    w = Gtk.CheckButton(label=t(a.label))
                    grid.attach(w, 0, row, 2, 1)
                elif a.kind == "port":
                    w = Gtk.TextView(wrap_mode=Gtk.WrapMode.WORD_CHAR, accepts_tab=False,
                                     left_margin=8, right_margin=8, top_margin=4, bottom_margin=4)
                    # A text view can scroll internally, so size the field to its wrapped content.
                    sizing = Gtk.Label(label=" ", wrap=True, wrap_mode=Pango.WrapMode.WORD_CHAR,
                                       width_chars=1, max_width_chars=28, opacity=0, can_target=False,
                                       accessible_role=Gtk.AccessibleRole.PRESENTATION,
                                       margin_start=8, margin_end=8, margin_top=4, margin_bottom=4)
                    overlay = Gtk.Overlay(child=sizing)
                    overlay.add_overlay(w)
                    field = Gtk.Frame(child=overlay, hexpand=True)
                    w.get_buffer().connect("changed", self._port_changed, field, sizing)
                    grid.attach(Gtk.Label(label=t(a.label), xalign=0, mnemonic_widget=w), 0, row, 2, 1)
                    row += 1
                    grid.attach(field, 0, row, 2, 1)
                else:
                    if a.kind == "number":
                        w = Gtk.SpinButton.new_with_range(a.lo, a.hi, 1)
                    else:
                        w = Gtk.DropDown.new_from_strings([t(o) for o in a.choices])
                    w.set_halign(Gtk.Align.END)
                    grid.attach(Gtk.Label(label=t(a.label), xalign=0, hexpand=True, mnemonic_widget=w), 0, row, 1, 1)
                    grid.attach(w, 1, row, 1, 1)
                self.fields[b[0], a.key] = w
                row += 1
            if any(a.key == "min_version" for a in flds):
                self.coverage = Gtk.Label(xalign=0, wrap=True, width_chars=46, max_width_chars=46)
                grid.attach(self.coverage, 0, row, 2, 1)
            groups.append(Gtk.Frame(label=t(title), child=grid))
        box.append(groups)
        return box

    def _port_changed(self, buffer, field, sizing):
        sizing.set_text(buffer.get_text(*buffer.get_bounds(), False) or " ")
        field.remove_css_class("error")
        self.message.set_text("")

    @staticmethod
    def _port_text(editor):
        buffer = editor.get_buffer()
        return buffer.get_text(*buffer.get_bounds(), False)

    def _write_coverage(self, *_):
        sel = [list(a.choices)[self.fields["smb", a.key].get_selected()]
               for a in settings.fields(settings.SCHEMA[1]) if a.kind == "choice"]
        try:
            complete, text = settings.smb_coverage(*sel, settings.parse_ports(self._port_text(self.fields["smb", "ports"])))
        except ValueError:
            complete, text = False, t("Fix the ports to see coverage.")
        self.coverage.set_text(text)
        self.coverage.set_css_classes(["success" if complete else "warning"])

    def _label(self, b, on):
        self.labels[b[0]].set_text(t(b[1]) if on else t("{} (off)").format(t(b[1])))

    def _selected(self, _l, row):
        if row:
            self.section = settings.SCHEMA[row.get_index()]
            self.stack.set_visible_child_name(self.section[0])

    def _fill(self, b):
        d = self.cfg[b[0]]
        if b[0] != "general":
            w = self.fields[b[0], "enabled"]
            w.set_active(d["enabled"])
            w.emit("toggled")
        for a in settings.fields(b):
            w, v = self.fields[b[0], a.key], d[a.key]
            if a.kind == "bool":
                w.set_active(v)
            elif a.kind == "number":
                w.set_value(v)
            elif a.kind == "choice":
                w.set_selected(a.choices.index(v))
            else:
                w.get_buffer().set_text(", ".join(map(str, v)))

    def _default(self, _b):
        self.cfg[self.section[0]] = settings.section_defaults(self.section)
        self._fill(self.section)
        self.message.set_text(t("{} reset to default").format(t(self.section[1])))

    def _ok(self, _b):
        new = settings.defaults()
        for i, b in enumerate(settings.SCHEMA):
            if b[0] != "general":
                new[b[0]]["enabled"] = self.fields[b[0], "enabled"].get_active()
            for a in settings.fields(b):
                w = self.fields[b[0], a.key]
                if a.kind == "bool":
                    v = w.get_active()
                elif a.kind == "number":
                    w.update()
                    v = w.get_value_as_int()
                elif a.kind == "choice":
                    v = a.choices[w.get_selected()]
                else:
                    try:
                        v = settings.parse_ports(self._port_text(w), a.blank)
                    except ValueError as err:
                        self.listbox.select_row(self.listbox.get_row_at_index(i))
                        w.get_ancestor(Gtk.Frame).add_css_class("error")
                        w.grab_focus()
                        self.message.set_text(t(b[1]) + ", " + t(a.label) + ": " + str(err))
                        return
                new[b[0]][a.key] = v
        self.apply_(new)
        self.close()
