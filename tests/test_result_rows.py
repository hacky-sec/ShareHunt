from dataclasses import replace

import pytest

pytest.importorskip("gi")

from sharehunt import results
from sharehunt.result_rows import Row, RowStore


def sync(store, hosts, highlight=True):
    return store.sync(results.group_by(hosts), lambda group: group[0],
                      lambda group: Row(group=group, highlight_nfs=highlight),
                      lambda row, group: row.update_group(group, highlight))


def test_edit_notifies_only_changed_share_without_replacing_rows():
    store = RowStore()
    host = results.Host("192.0.2.1", shares=[
        results.Share("Files", "SMB", "Listed", False, 445),
        results.Share("/", "HTTPS", "HTTP 200", False, 443, "Original title"),
    ])
    sync(store, [host])
    group = store.model.get_item(0)
    host_row = group.children.model.get_item(0)
    shares = host_row.children.model
    first, edited = shares.get_item(0), shares.get_item(1)
    events = []
    for model in (store.model, group.children.model, shares):
        model.connect("items-changed", lambda *_: events.append("splice"))
    for row in (group, host_row, first, edited):
        row.connect("changed", events.append)

    sync(store, [replace(host, shares=[host.shares[0], replace(host.shares[1], title="Updated title")])])

    assert events == [edited]
    assert shares.get_item(1) is edited
    assert edited.text("place") == ":443  Updated title"


def test_insert_and_remove_keep_unaffected_host_rows():
    store = RowStore()
    a, b, c = [results.Host(f"192.0.2.{number}") for number in range(1, 4)]
    sync(store, [a, c])
    hosts = store.model.get_item(0).children.model
    first, last = hosts.get_item(0), hosts.get_item(1)
    events = []
    hosts.connect("items-changed", lambda _model, pos, removed, added: events.append((pos, removed, added)))

    sync(store, [a, b, c])
    sync(store, [a, c])

    assert events == [(1, 0, 1), (1, 1, 0)]
    assert hosts.get_item(0) is first and hosts.get_item(1) is last


def test_duplicate_shares_stay_distinct_when_highlight_changes():
    store = RowStore()
    share = results.Share("/data", "NFS", "Public", True, 2049)
    host = results.Host("192.0.2.1", shares=[share, share])
    sync(store, [host])
    rows = store.model.get_item(0).children.model.get_item(0).children.model
    first, second = rows.get_item(0), rows.get_item(1)
    assert first is not second

    sync(store, [host], highlight=False)

    assert rows.get_item(0) is first and rows.get_item(1) is second
    assert not first.highlight_nfs and first.share.accessible
