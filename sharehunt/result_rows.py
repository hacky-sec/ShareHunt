"""Persistent rows and list stores for the results tree."""
from collections import Counter
from difflib import SequenceMatcher

from gi.repository import Gio, GObject

from . import results
from .i18n import t


class RowStore:
    def __init__(self):
        self.model = Gio.ListStore(item_type=Row)
        self.rows = {}

    def sync(self, items, key_for, create, update):
        """Keep matching rows and splice only added, removed, or reordered ranges."""
        occurrences = Counter()
        next_rows = {}
        changed = False
        for item in items:
            key = key_for(item)
            # Saved results can contain duplicate hosts or shares.
            identity = (key, occurrences[key])
            occurrences[key] += 1
            row = self.rows.get(identity)
            if row is None:
                row = create(item)
            elif update(row, item):
                changed = True
            next_rows[identity] = row

        before, after = tuple(self.rows), tuple(next_rows)
        if not before and after:
            self.model.splice(0, 0, list(next_rows.values()))
            changed = True
        elif before != after:
            for action, start, stop, first, last in reversed(SequenceMatcher(None, before, after).get_opcodes()):
                if action != "equal":
                    self.model.splice(start, stop - start, [next_rows[key] for key in after[first:last]])
            changed = True
        self.rows = next_rows
        return changed


class Row(GObject.Object):
    """One subnet, host, or service row."""

    __gsignals__ = {"changed": (GObject.SignalFlags.RUN_LAST, None, ())}

    def __init__(self, *, group=None, host=None, share=None, highlight_nfs=True):
        super().__init__()
        self.group, self.host, self.share = None, None, share
        self.children = RowStore() if share is None else None
        self.access = ""
        self.highlight_nfs = highlight_nfs
        if group is not None:
            self.update_group(group, highlight_nfs)
        elif share is None:
            self.update_host(host, highlight_nfs)
        else:
            self.host = host

    def update_group(self, group, highlight_nfs):
        self.group = group
        members = group[1]
        changed = self.children.sync(members, lambda host: host.ip,
                                     lambda host: Row(host=host, highlight_nfs=highlight_nfs),
                                     lambda row, host: row.update_host(host, highlight_nfs))
        if changed or not self.access:
            summary = results.summary(share for host in members for share in host.shares)
            self._update_access(f"{len(members)} {t('hosts')} · {summary}")
        return changed

    def update_host(self, host, highlight_nfs):
        if self.host == host and self.highlight_nfs == highlight_nfs:
            return False
        old_name = self.host.name if self.host else None
        self.host, self.highlight_nfs = host, highlight_nfs
        changed = self.children.sync(host.shares, lambda share: (share.service, share.port, share.name),
                                     lambda share: Row(host=host, share=share, highlight_nfs=highlight_nfs),
                                     lambda row, share: row.update_share(host, share, highlight_nfs))
        return self._update_access(results.summary(host.shares), old_name != host.name) or changed

    def update_share(self, host, share, highlight_nfs):
        changed = self.share != share or (share.service == "NFS" and self.highlight_nfs != highlight_nfs)
        self.host, self.share, self.highlight_nfs = host, share, highlight_nfs
        if changed:
            self.emit("changed")
        return changed

    def _update_access(self, value, other_changed=False):
        changed = self.access != value or other_changed
        initialized = bool(self.access)
        self.access = value
        if changed and initialized:
            self.emit("changed")
        return changed

    def key(self):
        if self.group:
            return ("g", self.group[0])
        return ("h", self.host.ip)

    def text(self, column):
        if self.group:
            return {"name": "", "service": "", "access": self.access}.get(column, self.group[0])
        if self.share:
            share = self.share
            if column == "access":
                return t("Login: ") + share.access[7:] if share.access.startswith("Login: ") else t(share.access)
            return {"name": "", "service": share.service}.get(column, share.display_name)
        return {"name": self.host.name, "service": "", "access": self.access}.get(column, self.host.ip)
