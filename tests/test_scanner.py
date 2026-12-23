"""Tests for the network-free parts of the scan engine."""
from email.message import Message
from ftplib import FTP, error_perm
from io import BytesIO
from threading import Event
from unittest.mock import Mock
from urllib import error as urlerror, request, response

import pytest

from sharehunt import credentials, protocols, results, scanner, settings, targets


def test_port_plan_covers_enabled_protocols():
    plan = scanner.port_plan(settings.defaults())
    pairs = {(s, p) for s, p, _tls, _udp in plan}
    assert ("SMB", 445) in pairs and ("SMB", 139) in pairs
    assert ("HTTP", 8080) in pairs
    assert ("HTTPS", 443) in pairs
    assert ("MYSQL", 3306) in pairs and ("REDIS", 6379) in pairs
    assert ("LDAP", 3268) in pairs  # global catalog counts as LDAP


def test_port_plan_marks_tls_and_udp():
    cfg = settings.defaults()
    cfg["snmp"]["enabled"] = cfg["tftp"]["enabled"] = True
    plan = scanner.port_plan(cfg)
    look = {(s, p): (tls, udp) for s, p, tls, udp in plan}
    assert look[("HTTPS", 443)] == (True, False)
    assert look[("SNMP", 161)] == (False, True)
    assert look[("TFTP", 69)] == (False, True)
    assert look[("SMB", 445)] == (False, False)


def test_udp_checks_are_opt_in():
    cfg = settings.defaults()
    plan = scanner.port_plan(cfg)
    assert all(service not in {"SNMP", "TFTP"} for service, *_ in plan)
    assert cfg["tftp"]["files"] is False


def test_port_plan_drops_disabled_protocol():
    v = settings.defaults()
    v["smb"]["enabled"] = False
    v["db"]["enabled"] = False
    plan = scanner.port_plan(v)
    services = {s for s, _p, _t, _u in plan}
    assert "SMB" not in services
    assert "MYSQL" not in services
    assert "NFS" in services  # others unaffected


def test_port_plan_no_duplicate_ports():
    plan = scanner.port_plan(settings.defaults())
    pairs = [(s, p) for s, p, _t, _u in plan]
    assert len(pairs) == len(set(pairs))


@pytest.mark.parametrize("section,expected", [
    ("smb", {"SMB": [445, 139]}),
    ("nfs", {"NFS": [111, 2049]}),
    ("ftp", {"FTP": [21, 2121, 990]}),
    ("http", {"HTTP": [80, 8080, 8000, 3000, 5000, 8888], "HTTPS": [443, 8443, 9443]}),
    ("rsync", {"RSYNC": [873]}),
    ("sftp", {"SFTP": [22, 2222]}),
    ("db", {"MSSQL": [1433], "MYSQL": [3306], "POSTGRESQL": [5432], "ORACLE": [1521],
            "MONGODB": [27017], "REDIS": [6379], "ELASTIC": [9200]}),
    ("rdp", {"RDP": [3389]}),
    ("smtp", {"SMTP": [25, 587], "SMTPS": [465]}),
    ("pop3", {"POP3": [110], "POP3S": [995]}),
    ("imap", {"IMAP": [143], "IMAPS": [993]}),
    ("ldap", {"LDAP": [389, 3268], "LDAPS": [636, 3269]}),
    ("vnc", {"VNC": [5900, 5901, 5902, 5903, 5904, 5905]}),
    ("winrm", {"WINRM": [5985, 5986]}),
    ("telnet", {"TELNET": [23, 2323]}),
    ("snmp", {"SNMP": [161]}),
    ("iscsi", {"ISCSI": [3260]}),
    ("afp", {"AFP": [548]}),
    ("s3", {"S3": [9000, 9001]}),
    ("tftp", {"TFTP": [69]}),
])
def test_each_protocol_group_has_expected_plan_and_filter(section, expected):
    cfg = settings.defaults()
    for value in cfg.values():
        value["enabled"] = False
    cfg[section]["enabled"] = True
    plan = scanner.port_plan(cfg)

    actual = {}
    for service, port, tls, udp in plan:
        assert results.Share("", service, "Responding", False, port).group == section.upper()
        actual.setdefault(service, []).append(port)
        assert udp == (section in {"snmp", "tftp"})
        assert tls == (service in {"HTTPS", "SMTPS", "POP3S", "IMAPS", "LDAPS"} or port in {990, 5986})
    assert actual == expected


def test_global_catalog_3269_uses_ldaps():
    cfg = settings.defaults()
    cfg["ldap"]["tls_ports"].append(3269)
    entries = [entry for entry in scanner.port_plan(cfg) if entry[1] == 3269]
    assert entries == [("LDAPS", 3269, True, False)]


@pytest.mark.parametrize("section,tls_key,service", [
    ("ftp", "ftps_ports", "FTP"), ("http", "tls_ports", "HTTPS"), ("winrm", "tls_ports", "WINRM"),
])
def test_custom_port_prefers_tls_within_protocol(section, tls_key, service):
    cfg = settings.defaults()
    cfg[section]["ports"] = [14430]
    cfg[section][tls_key] = [14430]
    entries = [entry for entry in scanner.port_plan(cfg) if entry[1] == 14430]
    assert entries == [(service, 14430, True, False)]


@pytest.mark.parametrize("service,tls,method,extra", [
    ("SMB", False, "_smb", ()),
    ("FTP", True, "_ftp", (True,)),
    ("LDAPS", True, "_ldap", (True,)),
    ("POP3S", True, "_mail", (True, "POP3S")),
    ("REDIS", False, "_redis", (7,)),
    ("SNMP", False, "_snmp", ()),
])
def test_catalog_dispatch_passes_transport_service_and_timeout(monkeypatch, service, tls, method, extra):
    cfg = settings.defaults()
    cfg["db"]["timeout"] = 7
    scan = _s(cfg)
    expected = [results.Share("", service, "Responding", False, 15432)]
    handler = Mock(return_value=expected)
    monkeypatch.setattr(scan, method, handler)

    assert scan._enum("192.0.2.1", service, 15432, tls) is expected
    handler.assert_called_once_with("192.0.2.1", 15432, *extra)


def test_catalog_covers_settings_sections_and_defined_handlers():
    assert {section[0] for section in settings.SCHEMA[1:]} == set(protocols.GROUP_BY_SECTION)
    for service, (group, protocol) in protocols.BY_SERVICE.items():
        assert results.Share("", service, "Responding", False).group == group.filter_key
        if protocol.handler:
            assert callable(getattr(scanner.Scan, "_" + protocol.handler))


def test_expand_turns_range_into_ip_list():
    ips, un = targets.expand(targets.parse("10.0.0.1-3"), resolve=False)
    assert ips == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    assert un == []


def test_expand_duplicate_ip_once():
    ips, _ = targets.expand(targets.parse("10.0.0.5\n10.0.0.4-6"), resolve=False)
    assert ips == ["10.0.0.4", "10.0.0.5", "10.0.0.6"]


def test_expand_unresolved_name_listed():
    ips, un = targets.expand(targets.parse("server.local"), resolve=False)
    assert ips == [] and un == ["server.local"]


def test_title_finder():
    assert scanner._find_title("<html><TITLE> NAS\nPanel </TITLE></html>") == "NAS\nPanel"
    assert scanner._find_title("<html>no title</html>") == ""


def test_smb_min_protocol_mapping():
    # Coverage level -> smbclient lowest protocol; "All" covers SMB1.
    assert scanner._SMB_MIN[settings.SMB_COVERAGE["All (SMB1 - 3.1.1)"]] == "NT1"
    assert scanner._SMB_MIN[settings.SMB_COVERAGE["2016 and later (SMB 3.1.1)"]] == "SMB3_11"


def _empty_scan():
    return scanner.Scan([], settings.defaults(), None, lambda *a: None, lambda *a: None, lambda *a: None)


class _Fake:
    def __init__(self, stdout="", rc=0, stderr=""):
        self.stdout, self.returncode, self.stderr = stdout, rc, stderr


def test_smb_output_parsed(monkeypatch):
    listing = "Disk|Muhasebe|\nDisk|ADMIN$|Remote Admin\nPrinter|HPLaser|\nIPC|IPC$|\n"
    commands = []

    def fake_run(cmd, **k):
        commands.append(cmd)
        return _Fake(stdout=listing)

    monkeypatch.setattr(scanner.subprocess, "run", fake_run)
    monkeypatch.setattr(scanner.shutil, "which", lambda name: "/usr/bin/" + name)
    shares = _empty_scan()._smb("1.2.3.4", 445)
    names = {s.name: s for s in shares}
    command, = commands
    assert "-L" in command
    assert "Muhasebe" in names and not names["Muhasebe"].accessible
    assert "ADMIN$" in names  # admin share on by default
    assert "HPLaser" not in names  # printer off by default
    assert all(s.service == "SMB" for s in shares)


def test_smb_reports_when_listing_fails(monkeypatch):
    monkeypatch.setattr(scanner.subprocess, "run", lambda cmd, **k: _Fake(rc=1, stderr="NT_STATUS_ACCESS_DENIED"))
    monkeypatch.setattr(scanner.shutil, "which", lambda name: "/usr/bin/" + name)
    shares = _empty_scan()._smb("1.2.3.4", 445)
    assert len(shares) == 1 and not shares[0].accessible
    assert "failed" in shares[0].access.lower()


def test_nfs_output_parsed(monkeypatch):
    out = "Export list for 1.2.3.4:\n/export/ortak *\n/export/db 10.0.0.5\n"
    monkeypatch.setattr(scanner.subprocess, "run", lambda cmd, **k: _Fake(stdout=out))
    monkeypatch.setattr(scanner.shutil, "which", lambda name: "/usr/bin/" + name)
    shares = {s.name: s for s in _empty_scan()._nfs("1.2.3.4", 2049)}
    assert shares["/export/ortak"].accessible  # * public
    assert not shares["/export/db"].accessible  # limited to one client
    assert shares["/export/db"].access == "10.0.0.5"


@pytest.mark.parametrize("output,expected", [
    (_Fake(stdout="Export list for test:\n"), "No exports"),
    (_Fake(stdout="/partial *\n", rc=1, stderr="RPC: Program not registered"), "Export query failed"),
    (scanner.subprocess.TimeoutExpired("showmount", 5), "Timed out"),
])
def test_nfs_distinguishes_failed_query_from_empty_export_list(monkeypatch, output, expected):
    run = Mock(side_effect=output) if isinstance(output, Exception) else Mock(return_value=output)
    monkeypatch.setattr(scanner.subprocess, "run", run)
    monkeypatch.setattr(scanner.shutil, "which", lambda name: "/usr/sbin/showmount")
    share, = _empty_scan()._nfs("192.0.2.1", 2049)
    assert (share.name, share.access, share.accessible) == ("", expected, False)


@pytest.mark.parametrize("service,port,helper", [("SMB", 445, "smbclient"), ("NFS", 2049, "showmount")])
def test_missing_helper_result_names_the_program(monkeypatch, service, port, helper):
    monkeypatch.setattr(scanner.shutil, "which", lambda _name: None)
    share, = _empty_scan()._enum("192.0.2.1", service, port, False)
    assert (share.access, share.title, share.accessible) == ("Missing helper", helper, False)
    assert share.display_name == f":{port}  {helper}"


def test_smb_listing_timeout_is_separate_from_a_failed_exit(monkeypatch):
    monkeypatch.setattr(scanner.shutil, "which", lambda _name: "/usr/bin/smbclient")
    monkeypatch.setattr(scanner.subprocess, "run", Mock(side_effect=scanner.subprocess.TimeoutExpired("smbclient", 5)))
    share, = _empty_scan()._smb("192.0.2.1", 445)
    assert share.access == "Timed out" and not share.accessible


def _scan_of(cfg):
    return scanner.Scan(["10.0.0.9"], cfg, None,
                        on_host=lambda m: None, on_progress=lambda *a: None, on_done=lambda d: None)


def test_port_concurrency_default():
    assert settings.defaults()["general"]["port_concurrency"] == 48


def test_ping_sweep_is_off_by_default():
    assert settings.defaults()["general"]["ping_first"] is False


def test_stealth_delay_defaults_zero():
    g = settings.defaults()["general"]
    assert g["delay"] == 0 and g["jitter"] == 0


class _FakeStop:
    def __init__(self):
        self.waited = []
        self._set = False
    def is_set(self):
        return self._set
    def wait(self, seconds):
        self.waited.append(seconds)
        return False


def test_throttle_off_by_default_does_not_wait():
    t = _empty_scan()
    t._stop = _FakeStop()
    t._throttle()
    assert t._stop.waited == []  # delay 0, jitter 0 -> no wait


def test_throttle_waits_delay_in_seconds(monkeypatch):
    monkeypatch.setattr(scanner.random, "uniform", lambda a, b: 0)  # no jitter noise
    a = settings.defaults(); a["general"]["delay"] = 250
    t = scanner.Scan([], a, None, lambda *x: None, lambda *x: None, lambda *x: None)
    t._stop = _FakeStop()
    t._throttle()
    assert t._stop.waited == [0.25]  # 250 ms -> 0.25 s


def test_throttle_wait_never_negative(monkeypatch):
    monkeypatch.setattr(scanner.random, "uniform", lambda a, b: b)  # jitter at its max negative swing via -jitter..jitter
    a = settings.defaults(); a["general"]["delay"] = 10; a["general"]["jitter"] = 500
    t = scanner.Scan([], a, None, lambda *x: None, lambda *x: None, lambda *x: None)
    t._stop = _FakeStop()
    # uniform returns +500 here; delay+jitter = 510 ms -> 0.51 s (positive); check the clamp path too
    monkeypatch.setattr(scanner.random, "uniform", lambda a, b: -1000)  # force very negative
    t._throttle()
    assert t._stop.waited == [0.0]  # clamped at 0, never a negative sleep


def test_ping_off_scans_without_pinging(monkeypatch):
    # Default (ping off): _alive is never called; every host is port-scanned.
    monkeypatch.setattr(scanner, "_tcp_open", lambda ip, port, *args, **kwargs: port == 445)
    monkeypatch.setattr(scanner, "_resolve_name", lambda ip: "h")
    monkeypatch.setattr(scanner.Scan, "_enum", lambda self, ip, s, p, tls: [scanner.Share("x", s, "Read", True, int(p))])
    pinged = {"n": 0}
    monkeypatch.setattr(scanner.Scan, "_alive", lambda self, ip: pinged.__setitem__("n", pinged["n"] + 1) or True)
    t = _scan_of(_fast_cfg())  # _fast_cfg leaves ping_first at its default (False)
    plan = [e for e in scanner.port_plan(t.settings) if not e[3]]
    h = t._host("10.0.0.9", plan)
    assert pinged["n"] == 0 and h.shares  # no ping, host scanned


def test_ping_on_skips_hosts_that_dont_respond(monkeypatch):
    monkeypatch.setattr(scanner, "_tcp_open", lambda *args, **kwargs: True)
    monkeypatch.setattr(scanner, "_resolve_name", lambda ip: "h")
    monkeypatch.setattr(scanner.Scan, "_enum", lambda self, ip, s, p, tls: [scanner.Share("x", s, "Read", True, int(p))])
    cfg = _fast_cfg(); cfg["general"]["ping_first"] = True
    # Dead host: _alive False -> no port scan, empty result
    monkeypatch.setattr(scanner.Scan, "_alive", lambda self, ip: False)
    t = _scan_of(cfg)
    plan = [e for e in scanner.port_plan(t.settings) if not e[3]]
    assert t._host("10.0.0.9", plan).shares == []
    # Live host: _alive True -> scanned normally
    monkeypatch.setattr(scanner.Scan, "_alive", lambda self, ip: True)
    assert t._host("10.0.0.9", plan).shares


def test_alive_fails_open_without_ping_binary(monkeypatch):
    monkeypatch.setattr(scanner.shutil, "which", lambda name: None)
    assert _empty_scan()._alive("10.0.0.9") is True


def test_host_returns_open_ports_in_plan_order(monkeypatch):
    # Treat only a few ports as "open"; order after parallel scan must keep plan order.
    open_ = {445, 80, 3306}
    monkeypatch.setattr(scanner, "_tcp_open", lambda ip, port, *args, **kwargs: port in open_)
    monkeypatch.setattr(scanner, "_resolve_name", lambda ip: "h")
    seen = []
    # capture _enum: return one marker share per open service
    def fake_enum(self, ip, service, port, tls):
        seen.append((service, port))
        return [scanner.Share("", service, "Responding", False, int(port))]
    monkeypatch.setattr(scanner.Scan, "_enum", fake_enum)
    t = _scan_of(_fast_cfg())
    plan = [e for e in scanner.port_plan(t.settings) if not e[3]]
    h = t._host("10.0.0.9", plan)
    ports = [s.port for s in h.shares]
    plan_ports = [p for _s, p, _t, _u in plan if p in open_]
    assert ports == plan_ports  # order kept (SMB 445+139 counted once → only the first)


def test_host_smb_tried_once_per_host(monkeypatch):
    # 445 and 139 can both respond, but the catalog specifies a single SMB listing per host.
    monkeypatch.setattr(scanner, "_tcp_open", lambda ip, port, *args, **kwargs: port in (445, 139))
    monkeypatch.setattr(scanner, "_resolve_name", lambda ip: "h")
    count = {"smb": 0}
    def fake_enum(self, ip, service, port, tls):
        if service == "SMB":
            count["smb"] += 1
        return [scanner.Share("x", service, "Read", True, int(port))]
    monkeypatch.setattr(scanner.Scan, "_enum", fake_enum)
    t = _scan_of(_fast_cfg())
    plan = [e for e in scanner.port_plan(t.settings) if not e[3]]
    t._host("10.0.0.9", plan)
    assert count["smb"] == 1


def test_host_also_works_when_port_concurrency_one(monkeypatch):
    # port_concurrency=1 (serial) path must give the same result.
    monkeypatch.setattr(scanner, "_tcp_open", lambda ip, port, *args, **kwargs: port == 21)
    monkeypatch.setattr(scanner, "_resolve_name", lambda ip: "h")
    monkeypatch.setattr(scanner.Scan, "_enum",
                        lambda self, ip, s, p, tls: [scanner.Share("/", s, "Anonymous", True, int(p))])
    cfg = _fast_cfg(); cfg["general"]["port_concurrency"] = 1
    t = _scan_of(cfg)
    plan = [e for e in scanner.port_plan(t.settings) if not e[3]]
    h = t._host("10.0.0.9", plan)
    assert any(s.service == "FTP" and s.port == 21 for s in h.shares)


def test_show_empty_emits_portless_host_too(monkeypatch):
    monkeypatch.setattr(scanner, "_tcp_open", lambda *args, **kwargs: False)
    for value, expect in ((True, True), (False, False)):
        a = _fast_cfg(); a["general"]["show_empty"] = value
        got = []
        t = scanner.Scan(["192.0.2.1"], a, None,
                         on_host=lambda m: got.append(m), on_progress=lambda *x: None, on_done=lambda d: None)
        t._run()
        assert bool(got) is expect


def test_stop_drains_active_hosts_without_starting_more(monkeypatch):
    ips = ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
    started = {ip: Event() for ip in ips}
    release = {ip: Event() for ip in ips[:2]}
    stopped = []
    done = Event()
    shutdown = Event()

    def fake_host(ip, _plan):
        started[ip].set()
        if ip in release:
            release[ip].wait(3)
        return scanner.Host(ip)

    def on_done(was_stopped):
        stopped.append(was_stopped)
        done.set()

    cfg = settings.defaults()
    cfg["general"]["concurrency"] = 2
    scan = scanner.Scan(ips, cfg, None, lambda _: None, lambda *_: None, on_done)
    monkeypatch.setattr(scan, "_host", fake_host)
    executor = scanner.concurrent.futures.ThreadPoolExecutor

    class ObservedExecutor(executor):
        def shutdown(self, *args, **kwargs):
            if kwargs.get("cancel_futures"):
                shutdown.set()
            super().shutdown(*args, **kwargs)

    monkeypatch.setattr(scanner.concurrent.futures, "ThreadPoolExecutor", ObservedExecutor)
    scan.start()
    try:
        assert all(started[ip].wait(2) for ip in ips[:2])
        scan.stop()
        release[ips[0]].set()
        assert shutdown.wait(2)
        assert not done.wait(0.05)
        assert not started[ips[2]].is_set()
    finally:
        for event in release.values():
            event.set()
        scan._thread.join(3)
    assert stopped == [True]


def test_stop_during_name_resolution_skips_remaining_names(monkeypatch):
    calls, ready, done = [], [], []
    scan = scanner.Scan(targets.parse("a.example b.example"), settings.defaults(), None,
                        lambda _: None, lambda *_: None, done.append, on_ready=lambda *args: ready.append(args))

    def resolve(name):
        calls.append(name)
        scan.stop()
        return "192.0.2.1"

    monkeypatch.setattr(scanner.socket, "gethostbyname", resolve)
    scan._run()
    assert calls == ["a.example"]
    assert ready == [] and done == [True]


def test_scan_rejects_an_oversized_iterator_without_consuming_it():
    def ips():
        yield from (str(i) for i in range(targets.MAX_TARGETS + 1))
        pytest.fail("scan continued consuming oversized input")

    with pytest.raises(ValueError, match=str(targets.MAX_TARGETS)):
        scanner.Scan(ips(), settings.defaults(), None, lambda _: None, lambda *_: None, lambda _: None)


class _Capture:
    def __init__(self):
        self.calls = []

    def __call__(self, cmd, **kwargs):
        self.calls.append((cmd, kwargs.get("env")))
        return _Fake(stdout="Disk|Muhasebe|\nDisk|Arsiv|\n")


def test_smb_uses_named_account_once_and_does_not_claim_read_access(monkeypatch):
    y = _Capture()
    monkeypatch.setattr(scanner.subprocess, "run", y)
    monkeypatch.setattr(scanner.shutil, "which", lambda name: "/usr/bin/" + name)
    c = credentials.Credentials(); c.shared = credentials.Account(username="can", password="secret123")
    t = scanner.Scan(["10.0.0.9"], settings.defaults(), c, lambda m: None, lambda *x: None, lambda d: None)
    shares = t._smb("10.0.0.9", 445)
    (cmd, env), = y.calls
    assert "-L" in cmd and "secret123" not in " ".join(cmd)
    assert env["PASSWD"] == "secret123"
    assert [s.name for s in shares] == ["Muhasebe", "Arsiv"]
    assert all(s.access == "Listed (read access unchecked)" and not s.accessible for s in shares)


def test_smb_required_protection_adds_option(monkeypatch):
    y = _Capture()
    monkeypatch.setattr(scanner.subprocess, "run", y)
    monkeypatch.setattr(scanner.shutil, "which", lambda name: "/usr/bin/" + name)
    a = settings.defaults(); a["smb"]["protection"] = "Signing required"
    t = scanner.Scan(["10.0.0.9"], a, None, lambda m: None, lambda *x: None, lambda d: None)
    t._smb("10.0.0.9", 445)
    assert any("signing=required" in arg for arg in y.calls[0][0])


def test_smb_not_tried_when_anonymous_and_guest_off(monkeypatch):
    monkeypatch.setattr(scanner.shutil, "which", lambda name: "/usr/bin/" + name)
    calls = {"n": 0}
    monkeypatch.setattr(scanner.subprocess, "run", lambda *a, **k: calls.__setitem__("n", calls["n"] + 1) or _Fake())
    a = settings.defaults(); a["smb"]["anonymous"] = False; a["smb"]["guest"] = False
    t = scanner.Scan(["10.0.0.9"], a, None, lambda m: None, lambda *x: None, lambda d: None)
    p = t._smb("10.0.0.9", 445)
    assert calls["n"] == 0 and "not tried" in p[0].access


def test_tcp_open_retries_only_on_timeout(monkeypatch):
    count = {"n": 0}
    def fake_conn(addr, timeout):
        count["n"] += 1
        raise TimeoutError()
    monkeypatch.setattr(scanner.socket, "create_connection", fake_conn)
    assert scanner._tcp_open("1.2.3.4", 80, 0.01, retries=2) is False
    assert count["n"] == 3  # 1 first + 2 retries

    count["n"] = 0
    def fake_refused(addr, timeout):
        count["n"] += 1
        raise ConnectionRefusedError()
    monkeypatch.setattr(scanner.socket, "create_connection", fake_refused)
    assert scanner._tcp_open("1.2.3.4", 80, 0.01, retries=2) is False
    assert count["n"] == 1  # refused: no retry


def test_tcp_open_does_not_retry_after_stop(monkeypatch):
    stop = Event()
    attempts = []

    def fake_connect(address, timeout):
        attempts.append(address)
        stop.set()
        raise TimeoutError

    monkeypatch.setattr(scanner.socket, "create_connection", fake_connect)
    assert not scanner._tcp_open("192.0.2.1", 80, 1, retries=3, stop=stop)
    assert attempts == [("192.0.2.1", 80)]


def _fast_cfg():
    """For tests: all timeouts short, UDP (SNMP/TFTP) off by default."""
    a = settings.defaults()
    for b in a.values():
        if "timeout" in b:
            b["timeout"] = 1
    a["snmp"]["enabled"] = a["tftp"]["enabled"] = False
    return a


def _s(cfg=None, creds=None):
    return scanner.Scan(["127.0.0.1"], cfg or _fast_cfg(), creds,
                        lambda m: None, lambda *x: None, lambda d: None)


def _mock_tcp_transport(monkeypatch, *reads):
    connection = Mock(spec_set=["settimeout", "recv", "sendall", "close"])
    connection.recv.side_effect = reads
    monkeypatch.setattr(scanner.socket, "create_connection", Mock(return_value=connection))
    return connection


@pytest.mark.parametrize("service,port", [
    ("MSSQL", 1433), ("MYSQL", 3306), ("POSTGRESQL", 5432), ("ORACLE", 1521), ("ISCSI", 3260),
])
def test_port_only_protocols_report_no_confirmed_access(monkeypatch, service, port):
    cfg = settings.defaults()
    for section, value in cfg.items():
        value["enabled"] = section == ("iscsi" if service == "ISCSI" else "db")
    monkeypatch.setattr(scanner, "_tcp_open", lambda ip, candidate, *args, **kwargs: candidate == port)
    monkeypatch.setattr(scanner, "_resolve_name", lambda _ip: "")
    host = _s(cfg)._host("192.0.2.1", scanner.port_plan(cfg))
    share, = host.shares
    assert (share.service, share.port, share.access, share.accessible) == (service, port, "Responding", False)


@pytest.mark.parametrize("service,port,banner", [
    ("SFTP", 22, b"SSH-2.0-TestServer\r\n"),
    ("TELNET", 23, b"Test terminal\r\n"),
])
def test_sftp_and_telnet_report_greeting_without_claiming_access(monkeypatch, service, port, banner):
    connection = _mock_tcp_transport(monkeypatch, banner)
    share, = _s()._enum("192.0.2.1", service, port, False)
    assert (share.service, share.port, share.title) == (service, port, banner.decode().strip())
    assert not share.accessible
    connection.sendall.assert_not_called()


@pytest.mark.parametrize("login_error,expected,accessible", [
    (None, "Anonymous", True), (error_perm("530 Login denied"), "Account required", False),
])
def test_ftp_reports_login_result(monkeypatch, login_error, expected, accessible):
    client = Mock(spec_set=FTP)
    client.getwelcome.return_value = "220 Test FTP"
    client.login.side_effect = login_error
    monkeypatch.setattr("ftplib.FTP", Mock(return_value=client))
    share, = _s()._enum("192.0.2.1", "FTP", 21, False)
    assert (share.access, share.accessible, share.title) == (expected, accessible, "220 Test FTP")
    assert share.tls is False
    client.login.assert_called_once()
    if login_error:
        client.close.assert_called_once()
    else:
        client.quit.assert_called_once()


@pytest.mark.parametrize("service,port,reads,access", [
    ("FTP", 1990, [b"220 Test FTPS\r\n"], "Encrypted (FTPS)"),
    ("SMTPS", 465, [b"220 Test SMTPS\r\n", b"250 OK\r\n"], "Responding"),
    ("POP3S", 995, [b"+OK Test POP3S\r\n"], "Responding"),
    ("IMAPS", 993, [b"* OK Test IMAPS\r\n"], "Responding"),
    ("LDAPS", 636, [b"\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x31\x04\x00\x04\x00"], "Anonymous bind denied"),
    ("LDAPS", 3269, [b"\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x31\x04\x00\x04\x00"], "Anonymous bind denied"),
    ("WINRM", 15986, [b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\n\r\n"], "Authentication required"),
])
def test_implicit_tls_variants_use_wrapped_transport(monkeypatch, service, port, reads, access):
    connection = _mock_tcp_transport(monkeypatch, *reads)
    context = Mock()
    context.wrap_socket.return_value = connection
    monkeypatch.setattr(scanner.ssl, "_create_unverified_context", lambda: context)
    share, = _s()._enum("192.0.2.1", service, port, True)
    context.wrap_socket.assert_called_once_with(connection)
    assert (share.service, share.port, share.access, share.accessible) == (service, port, access, False)
    if service in {"FTP", "WINRM"}:
        assert share.tls is True


@pytest.mark.parametrize("service,port", [("FTP", 1990), ("WINRM", 15986)])
def test_tls_failure_does_not_produce_plaintext_endpoint(monkeypatch, service, port):
    connection = _mock_tcp_transport(monkeypatch)
    context = Mock()
    context.wrap_socket.side_effect = scanner.ssl.SSLError("test handshake failure")
    monkeypatch.setattr(scanner.ssl, "_create_unverified_context", lambda: context)
    share, = _s()._enum("192.0.2.1", service, port, True)
    assert share.tls is True and share.access == "Protocol error" and not share.accessible
    connection.close.assert_called_once()


def test_redis_no_password_and_password(monkeypatch):
    _mock_tcp_transport(monkeypatch, b"+PONG\r\n")
    p = _s()._redis("192.0.2.1", 6379, 2.0)
    assert p[0].access == "No password" and p[0].accessible
    _mock_tcp_transport(monkeypatch, b"-NOAUTH Authentication required.\r\n")
    p = _s()._redis("192.0.2.1", 6379, 2.0)
    assert p[0].access == "Password required" and not p[0].accessible


def test_redis_non_protocol_reply_is_not_an_authentication_result(monkeypatch):
    _mock_tcp_transport(monkeypatch, b"<html>Authentication required</html>")
    share, = _s()._redis("192.0.2.1", 6379, 2.0)
    assert share.access == "Protocol error" and not share.accessible


def test_mongo_no_password_and_auth(monkeypatch):
    _mock_tcp_transport(monkeypatch, b"\x00" * 20 + b"...databases...totalSize...")
    p = _s()._mongo("192.0.2.1", 27017, 2.0)
    assert p[0].access == "No password"
    _mock_tcp_transport(monkeypatch, b"\x00" * 20 + b"errmsg: command requires authentication")
    p = _s()._mongo("192.0.2.1", 27017, 2.0)
    assert p[0].access == "Password required"


def test_db_general_response_when_no_password_off():
    a = settings.defaults(); a["db"]["no_password"] = False
    p = _s(a)._enum("127.0.0.1", "REDIS", 6379, False)
    assert p[0].access == "Responding"


def test_ldap_anonymous_bind_open_and_denied(monkeypatch):
    open_ = b"\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x00\x04\x00\x04\x00"   # resultCode 0
    _mock_tcp_transport(monkeypatch, open_)
    p = _s()._ldap("192.0.2.1", 389, False)
    assert p[0].access == "Anonymous bind" and p[0].accessible
    denied = b"\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x31\x04\x00\x04\x00"  # resultCode 49
    _mock_tcp_transport(monkeypatch, denied)
    p = _s()._ldap("192.0.2.1", 389, False)
    assert p[0].access == "Anonymous bind denied" and not p[0].accessible


def test_ldap_not_tried_when_anonymous_off():
    a = settings.defaults(); a["ldap"]["anonymous"] = False
    p = _s(a)._ldap("127.0.0.1", 389, False)
    assert p[0].access == "Responding"


def test_snmp_packet_and_sysdescr_parse():
    # Build a response with sysDescr added to our own packet and read it back.
    body = scanner._SYSDESCR
    oid = scanner._ber(0x06, body)
    val = scanner._ber(0x04, b"Linux nas 5.15")
    resp = scanner._ber(0x30, oid + val)  # enough for the parser
    assert scanner._snmp_sysdescr(resp) == "Linux nas 5.15"
    assert scanner._snmp_packet("public").startswith(b"\x30")


@pytest.mark.parametrize("description", ["", "Test device"])
def test_snmp_response_does_not_confirm_access(monkeypatch, description):
    scan = _s()
    monkeypatch.setattr(scan, "_snmp_get", lambda *_: description)
    result, = scan._snmp("192.0.2.1", 161)
    assert (result.access, result.accessible, result.title) == ("Responding", False, description)


def test_snmp_timeout_is_visible(monkeypatch):
    scan = _s()
    monkeypatch.setattr(scan, "_snmp_get", Mock(side_effect=TimeoutError))
    share, = scan._snmp("192.0.2.1", 161)
    assert share.access == "Timed out" and not share.accessible


def test_tftp_error_does_not_confirm_access(monkeypatch):
    scan = _s()
    monkeypatch.setattr(scan, "_tftp_rrq", lambda *_: 5)
    result, = scan._tftp("192.0.2.1", 69)
    assert (result.access, result.accessible) == ("Responding", False)


def test_tftp_unknown_reply_is_a_protocol_error(monkeypatch):
    scan = _s()
    monkeypatch.setattr(scan, "_tftp_rrq", lambda *_: 99)
    share, = scan._tftp("192.0.2.1", 69)
    assert share.access == "Protocol error" and not share.accessible


def test_udp_timeout_is_logged_without_counting_the_host_as_responding(monkeypatch):
    cfg = settings.defaults()
    for name, value in cfg.items():
        value["enabled"] = name == "tftp"
    connection = Mock(spec_set=["settimeout", "sendto", "recvfrom", "close"])
    connection.recvfrom.side_effect = TimeoutError
    monkeypatch.setattr(scanner.socket, "socket", Mock(return_value=connection))
    resolve = Mock()
    monkeypatch.setattr(scanner, "_resolve_name", resolve)
    hosts, progress = [], []
    scan = scanner.Scan(["192.0.2.1"], cfg, None, hosts.append, lambda *args: progress.append(args), lambda _: None)
    scan._run()

    host, = hosts
    share, = host.shares
    assert (share.service, share.access, share.accessible) == ("TFTP", "Timed out", False)
    assert progress == [(1, 1, 0)]
    resolve.assert_not_called()


@pytest.mark.parametrize("section,port,payload", [
    ("snmp", 161, b"\x30\x00"),
    ("tftp", 69, b"\x00\x05\x00\x01not found\x00"),
])
def test_udp_plan_reports_response_without_claiming_access(monkeypatch, section, port, payload):
    cfg = settings.defaults()
    for name, value in cfg.items():
        value["enabled"] = name == section
    connection = Mock(spec_set=["settimeout", "sendto", "recvfrom", "close"])
    connection.recvfrom.return_value = (payload, ("192.0.2.1", port))
    monkeypatch.setattr(scanner.socket, "socket", Mock(return_value=connection))
    monkeypatch.setattr(scanner, "_resolve_name", lambda _ip: "")
    host = _s(cfg)._host("192.0.2.1", scanner.port_plan(cfg))
    share, = host.shares
    assert (share.service, share.port, share.access, share.accessible) == (section.upper(), port, "Responding", False)
    connection.close.assert_called_once()


def _mock_http_transport(monkeypatch, code, headers=None, body=b""):
    requests = []

    def open_request(_handler, req):
        requests.append((req.host, req.full_url, req.get_method()))
        message = Message()
        for key, value in (headers or {}).items():
            message[key] = value
        reply = response.addinfourl(BytesIO(body), message, req.full_url, code)
        reply.msg = "Test response"
        return reply

    monkeypatch.setattr(request.HTTPHandler, "http_open", open_request)
    monkeypatch.setattr(request.HTTPSHandler, "https_open", open_request)
    return requests


@pytest.mark.parametrize("check,port,args,scheme", [
    ("_http", 80, (False,), "http"),
    ("_http", 443, (True,), "https"),
    ("_s3", 9000, (), "http"),
    ("_elastic", 9200, (1,), "http"),
])
def test_http_checks_stay_on_target(monkeypatch, check, port, args, scheme):
    target = f"192.0.2.1:{port}"
    url = f"{scheme}://{target}/"
    monkeypatch.setattr(request, "getproxies", lambda: {scheme: "http://proxy.invalid:8080"})
    monkeypatch.setattr(request, "proxy_bypass", lambda _host: False)
    requests = _mock_http_transport(monkeypatch, 302, {"Location": "http://outside.invalid/"})

    result, = getattr(_s(), check)("192.0.2.1", port, *args)
    expected = [(target, url, "GET")]
    if check == "_http":
        expected.append((target, url, "OPTIONS"))
    assert requests == expected
    assert not result.accessible


@pytest.mark.parametrize("code,expected", [(200, "HTTP 200"), (401, "Authentication required"), (403, "Access denied")])
def test_elastic_http_status_does_not_confirm_access(monkeypatch, code, expected):
    _mock_http_transport(monkeypatch, code, body=b"<html>Generic HTTP response</html>")
    result, = _s()._elastic("192.0.2.1", 9200, 1)
    assert (result.access, result.accessible) == (expected, False)


@pytest.mark.parametrize("service,port", [("HTTP", 80), ("ELASTIC", 9200), ("S3", 9000)])
@pytest.mark.parametrize("error,access", [
    (urlerror.URLError(TimeoutError()), "Timed out"),
    (scanner.HTTPException("test malformed reply"), "Protocol error"),
    (ConnectionResetError(), "Connection failed"),
])
def test_http_transport_failures_are_distinct(monkeypatch, service, port, error, access):
    monkeypatch.setattr(scanner, "_target_http_opener", lambda *_: Mock(open=Mock(side_effect=error)))
    share, = _s()._enum("192.0.2.1", service, port, False)
    assert (share.access, share.accessible) == (access, False)


def test_webdav_timeout_preserves_the_http_result(monkeypatch):
    scan = _s()
    _mock_http_transport(monkeypatch, 200)
    monkeypatch.setattr(scan, "_webdav", Mock(side_effect=TimeoutError))
    good, failure = scan._http("192.0.2.1", 80, False)
    assert good.access == "HTTP 200"
    assert (failure.access, failure.title, failure.accessible) == ("Timed out", "WebDAV", False)


def test_http_error_page_does_not_confirm_directory_access(monkeypatch):
    _mock_http_transport(monkeypatch, 403, body=b"<title>Index of /</title>")
    result, = _s()._http("192.0.2.1", 80, False)
    assert (result.access, result.accessible) == ("HTTP 403", False)


def test_webdav_support_does_not_confirm_access(monkeypatch):
    _mock_http_transport(monkeypatch, 200, {"DAV": "1"})
    result, = _s()._http("192.0.2.1", 80, False)
    assert (result.access, result.accessible) == ("WebDAV supported", False)


def test_http_can_hide_the_title(monkeypatch):
    _mock_http_transport(monkeypatch, 200, {"Server": "Test server"}, body=b"<title>Test title</title>")
    cfg = settings.defaults()
    cfg["http"]["page_title"] = False
    result, = _s(cfg)._http("192.0.2.1", 80, False)
    assert result.title == ""


@pytest.mark.parametrize("section,setting,service,port", [
    ("s3", "public_buckets", "S3", 9000),
    ("telnet", "banner", "TELNET", 23),
])
def test_disabled_protocol_checks_skip_additional_requests(monkeypatch, section, setting, service, port):
    cfg = settings.defaults()
    cfg[section][setting] = False
    requests = _mock_http_transport(monkeypatch, 200)
    banner_calls = []
    monkeypatch.setattr(scanner, "_read_banner", lambda *args: banner_calls.append(args))
    result, = _s(cfg)._enum("192.0.2.1", service, port, False)
    assert not requests and not banner_calls
    assert result.access == "Responding" and not result.accessible


def test_smtp_open_relay_detection(monkeypatch):
    _mock_tcp_transport(monkeypatch, b"220 mail.test ESMTP\r\n", b"250-mail.test\r\n250 STARTTLS\r\n",
                       b"250 ok\r\n", b"250 ok\r\n", b"250 ok\r\n")
    cfg = _fast_cfg()
    cfg["smtp"]["relay"] = True
    p = _s(cfg)._smtp("192.0.2.1", 25, False)
    assert p[0].access == "Open relay" and p[0].accessible
    assert "STARTTLS" in p[0].title and "ESMTP" in p[0].title


def test_smtp_closed_relay(monkeypatch):
    _mock_tcp_transport(monkeypatch, b"220 mail.test ESMTP\r\n", b"250 mail.test\r\n",
                       b"250 ok\r\n", b"554 relay denied\r\n", b"250 ok\r\n")
    cfg = _fast_cfg()
    cfg["smtp"]["relay"] = True
    p = _s(cfg)._smtp("192.0.2.1", 25, False)
    assert p[0].access == "Responding" and not p[0].accessible


def test_pop3_stls_detection(monkeypatch):
    _mock_tcp_transport(monkeypatch, b"+OK Dovecot ready\r\n", b"+OK\r\nSTLS\r\nUSER\r\n.\r\n")
    p = _s()._mail("192.0.2.1", 110, False, "POP3")
    assert p[0].access == "Responding" and "STLS" in p[0].title and "Dovecot" in p[0].title


def test_imap_starttls_detection(monkeypatch):
    _mock_tcp_transport(monkeypatch, b"* OK IMAP ready\r\n", b"* CAPABILITY IMAP4rev1 STARTTLS\r\na1 OK\r\n")
    p = _s()._mail("192.0.2.1", 143, False, "IMAP")
    assert "STARTTLS" in p[0].title


def test_vnc_no_auth_and_password(monkeypatch):
    _mock_tcp_transport(monkeypatch, b"RFB 003.008\n", b"\x01", b"\x01")
    p = _s()._vnc("192.0.2.1", 5900)
    assert p[0].access == "No-auth access" and p[0].accessible and "RFB 003.008" in p[0].title
    _mock_tcp_transport(monkeypatch, b"RFB 003.008\n", b"\x01", b"\x02")
    p = _s()._vnc("192.0.2.1", 5900)
    assert p[0].access == "Password required"


def test_rdp_nla_and_tls_and_unencrypted(monkeypatch):
    for sec, expect, accessible in ((b"\x02\x00\x00\x00", "NLA required", False),
                                    (b"\x01\x00\x00\x00", "TLS, no NLA", False),
                                    (b"\x00\x00\x00\x00", "Unencrypted RDP", True)):
        body = b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00" + b"\x02\x00\x08\x00" + sec
        _mock_tcp_transport(monkeypatch, body)
        p = _s()._rdp("192.0.2.1", 3389)
        assert p[0].access == expect and p[0].accessible is accessible


def test_winrm_401_and_method(monkeypatch):
    resp = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n"
    _mock_tcp_transport(monkeypatch, resp)
    p = _s()._winrm("192.0.2.1", 5985, False)
    assert p[0].access == "Authentication required" and "Negotiate" in p[0].title
    assert p[0].tls is False


def test_rsync_lists_modules(monkeypatch):
    _mock_tcp_transport(monkeypatch, b"@RSYNCD: 31.0\n", b"data\tYedekler\npub\n@RSYNCD: EXIT\n")
    p = _s()._rsync("192.0.2.1", 873)
    names = [x.name for x in p]
    assert "data" in names and "pub" in names and all(x.accessible for x in p)
    assert "31.0" in p[0].title


def test_rsync_only_response_when_modules_off(monkeypatch):
    cfg = _fast_cfg()
    cfg["rsync"]["modules"] = False
    connection = _mock_tcp_transport(monkeypatch, b"@RSYNCD: 31.0\n")
    p = _s(cfg)._rsync("192.0.2.1", 873)
    assert len(p) == 1 and p[0].access == "Responding"
    connection.sendall.assert_not_called()


def test_nfs_highlight_does_not_change_accessibility(monkeypatch):
    class R:
        stdout = "Export list for h:\n/pub *\n/home 10.0.0.0/24\n"
        returncode = 0
    monkeypatch.setattr(scanner.shutil, "which", lambda name: "/usr/sbin/showmount")
    monkeypatch.setattr(scanner.subprocess, "run", lambda *a, **k: R())
    p = _s()._nfs("10.0.0.1", 2049)
    pub = [x for x in p if x.name == "/pub"][0]
    assert pub.access == "Public" and pub.accessible  # highlight on
    a = _fast_cfg(); a["nfs"]["highlight"] = False
    p = scanner.Scan(["10.0.0.1"], a, None, lambda m: None, lambda *x: None, lambda d: None)._nfs("10.0.0.1", 2049)
    pub = [x for x in p if x.name == "/pub"][0]
    assert pub.access == "Public" and pub.accessible


def test_ftps_port_depends_on_setting():
    a = settings.defaults(); a["ftp"]["ftps"] = True
    assert ("FTP", 990, True, False) in scanner.port_plan(a)
    a["ftp"]["ftps"] = False
    assert ("FTP", 990, True, False) not in scanner.port_plan(a)


def test_s3_anonymous_listing_and_denied(monkeypatch):
    body = b"<ListAllMyBucketsResult></ListAllMyBucketsResult>"
    _mock_http_transport(monkeypatch, 200, {"Server": "MinIO"}, body)
    p = _s()._s3("192.0.2.1", 9000)
    assert p[0].access == "Anonymous listing" and p[0].accessible and "MinIO" in p[0].title
    err = b"<Error><Code>AccessDenied</Code></Error>"
    _mock_http_transport(monkeypatch, 403, body=err)
    p = _s()._s3("192.0.2.1", 9000)
    assert p[0].access == "Access denied" and not p[0].accessible


def test_afp_getstatus_reads_server_name(monkeypatch):
    resp = b"\x00" * 16 + b"\x00\x0bMyMacServer\x00Netatalk3.1AFP3.4"
    _mock_tcp_transport(monkeypatch, resp)
    p = _s()._afp("192.0.2.1", 548)
    assert p[0].service == "AFP" and "MyMacServer" in p[0].title
