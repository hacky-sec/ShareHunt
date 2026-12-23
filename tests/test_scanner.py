"""Tests for the network-free parts of the scan engine."""
from sharehunt import credentials, scanner, settings, targets


def test_port_plan_covers_enabled_protocols():
    plan = scanner.port_plan(settings.defaults())
    pairs = {(s, p) for s, p, _tls, _udp in plan}
    assert ("SMB", 445) in pairs and ("SMB", 139) in pairs
    assert ("HTTP", 8080) in pairs
    assert ("HTTPS", 443) in pairs
    assert ("MYSQL", 3306) in pairs and ("REDIS", 6379) in pairs
    assert ("LDAP", 3268) in pairs  # global catalog counts as LDAP


def test_port_plan_marks_tls_and_udp():
    plan = scanner.port_plan(settings.defaults())
    look = {(s, p): (tls, udp) for s, p, tls, udp in plan}
    assert look[("HTTPS", 443)] == (True, False)
    assert look[("SNMP", 161)] == (False, True)
    assert look[("TFTP", 69)] == (False, True)
    assert look[("SMB", 445)] == (False, False)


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

    def fake_run(cmd, **k):
        # -L list command; others are the read-only test (successful).
        return _Fake(stdout=listing) if "-L" in cmd else _Fake(rc=0)

    monkeypatch.setattr(scanner.subprocess, "run", fake_run)
    monkeypatch.setattr(scanner.shutil, "which", lambda name: "/usr/bin/" + name)
    shares = _empty_scan()._smb("1.2.3.4", 445)
    names = {s.name: s for s in shares}
    assert "Muhasebe" in names and names["Muhasebe"].accessible  # readable
    assert "ADMIN$" in names  # admin share on by default
    assert "HPLaser" not in names  # printer off by default
    assert all(s.service == "SMB" for s in shares)


def test_smb_reports_when_listing_fails(monkeypatch):
    monkeypatch.setattr(scanner.subprocess, "run", lambda cmd, **k: _Fake(stdout="", stderr="NT_STATUS_ACCESS_DENIED"))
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
    monkeypatch.setattr(scanner, "_tcp_open", lambda ip, port, timeout, retries=0: port == 445)
    monkeypatch.setattr(scanner, "_resolve_name", lambda ip: "h")
    monkeypatch.setattr(scanner.Scan, "_enum", lambda self, ip, s, p, tls: [scanner.Share("x", s, "Read", True, int(p))])
    pinged = {"n": 0}
    monkeypatch.setattr(scanner.Scan, "_alive", lambda self, ip: pinged.__setitem__("n", pinged["n"] + 1) or True)
    t = _scan_of(_fast_cfg())  # _fast_cfg leaves ping_first at its default (False)
    plan = [e for e in scanner.port_plan(t.settings) if not e[3]]
    h = t._host("10.0.0.9", plan)
    assert pinged["n"] == 0 and h.shares  # no ping, host scanned


def test_ping_on_skips_hosts_that_dont_respond(monkeypatch):
    monkeypatch.setattr(scanner, "_tcp_open", lambda ip, port, timeout, retries=0: True)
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
    monkeypatch.setattr(scanner, "_tcp_open", lambda ip, port, timeout, retries=0: port in open_)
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
    # 445 and 139 both open; SMB (_ONCE) must be listed only once.
    monkeypatch.setattr(scanner, "_tcp_open", lambda ip, port, timeout, retries=0: port in (445, 139))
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
    monkeypatch.setattr(scanner, "_tcp_open", lambda ip, port, timeout, retries=0: port == 21)
    monkeypatch.setattr(scanner, "_resolve_name", lambda ip: "h")
    monkeypatch.setattr(scanner.Scan, "_enum",
                        lambda self, ip, s, p, tls: [scanner.Share("/", s, "Anonymous", True, int(p))])
    cfg = _fast_cfg(); cfg["general"]["port_concurrency"] = 1
    t = _scan_of(cfg)
    plan = [e for e in scanner.port_plan(t.settings) if not e[3]]
    h = t._host("10.0.0.9", plan)
    assert any(s.service == "FTP" and s.port == 21 for s in h.shares)


def test_show_empty_emits_portless_host_too(monkeypatch):
    monkeypatch.setattr(scanner, "_tcp_open", lambda ip, port, timeout, retries=0: False)
    for value, expect in ((True, True), (False, False)):
        a = _fast_cfg(); a["general"]["show_empty"] = value
        got = []
        t = scanner.Scan(["192.0.2.1"], a, None,
                         on_host=lambda m: got.append(m), on_progress=lambda *x: None, on_done=lambda d: None)
        t._run()
        assert bool(got) is expect


class _Capture:
    def __init__(self): self.cmd, self.env = None, None
    def __call__(self, cmd, **k):
        self.cmd, self.env = cmd, k.get("env")
        return _Fake(stdout="Muhasebe|Disk|", stderr="")


def test_smb_password_in_env_not_argv(monkeypatch):
    y = _Capture()
    monkeypatch.setattr(scanner.subprocess, "run", y)
    monkeypatch.setattr(scanner.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(scanner.Scan, "_smb_read", lambda *a, **k: True)
    c = credentials.Credentials(); c.shared = credentials.Account(username="can", password="secret123")
    t = scanner.Scan(["10.0.0.9"], settings.defaults(), c, lambda m: None, lambda *x: None, lambda d: None)
    t._smb("10.0.0.9", 445)
    assert "secret123" not in " ".join(y.cmd)              # password NOT on the command line
    assert y.env and y.env.get("PASSWD") == "secret123"    # present in the env var


def test_smb_required_protection_adds_option(monkeypatch):
    y = _Capture()
    monkeypatch.setattr(scanner.subprocess, "run", y)
    monkeypatch.setattr(scanner.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(scanner.Scan, "_smb_read", lambda *a, **k: False)
    a = settings.defaults(); a["smb"]["protection"] = "Signing required"
    t = scanner.Scan(["10.0.0.9"], a, None, lambda m: None, lambda *x: None, lambda d: None)
    t._smb("10.0.0.9", 445)
    assert any("signing=required" in c for c in y.cmd)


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


def _local_server(reply_fn):
    """Short-lived TCP server returning reply_fn(data)->bytes to one connection; (port, close)."""
    import socket as s, threading as th
    srv = s.socket(s.AF_INET, s.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0)); srv.listen(1)
    port = srv.getsockname()[1]
    def run():
        try:
            c, _ = srv.accept()
            data = c.recv(256)
            c.sendall(reply_fn(data)); c.close()
        except OSError:
            pass
    th.Thread(target=run, daemon=True).start()
    return port, srv.close


def test_redis_no_password_and_password():
    port, close = _local_server(lambda v: b"+PONG\r\n")
    p = _s()._redis("127.0.0.1", port, 2.0); close()
    assert p[0].access == "No password" and p[0].accessible
    port, close = _local_server(lambda v: b"-NOAUTH Authentication required.\r\n")
    p = _s()._redis("127.0.0.1", port, 2.0); close()
    assert p[0].access == "Password required" and not p[0].accessible


def test_mongo_no_password_and_auth(monkeypatch):
    port, close = _local_server(lambda v: b"\x00" * 20 + b'...databases...totalSize...')
    p = _s()._mongo("127.0.0.1", port, 2.0); close()
    assert p[0].access == "No password"
    port, close = _local_server(lambda v: b"\x00" * 20 + b'errmsg: command requires authentication')
    p = _s()._mongo("127.0.0.1", port, 2.0); close()
    assert p[0].access == "Password required"


def test_db_general_response_when_no_password_off():
    a = settings.defaults(); a["db"]["no_password"] = False
    p = _s(a)._db("127.0.0.1", "REDIS", 6379)
    assert p[0].access == "Responding"


def test_ldap_anonymous_bind_open_and_denied():
    open_ = b"\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x00\x04\x00\x04\x00"   # resultCode 0
    port, close = _local_server(lambda v: open_)
    p = _s()._ldap("127.0.0.1", port, False); close()
    assert p[0].access == "Anonymous bind" and p[0].accessible
    denied = b"\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x31\x04\x00\x04\x00"  # resultCode 49
    port, close = _local_server(lambda v: denied)
    p = _s()._ldap("127.0.0.1", port, False); close()
    assert p[0].access == "Anonymous bind denied" and not p[0].accessible


def test_ldap_not_tried_when_anonymous_off():
    a = settings.defaults(); a["ldap"]["anonymous"] = False
    p = _s(a)._ldap("127.0.0.1", 389, False)
    assert p[0].access == "Responding"


def _udp_server(reply_fn):
    """Server answering one UDP request with reply_fn(data)->bytes (None=silent); (port, close)."""
    import socket as s, threading as th
    srv = s.socket(s.AF_INET, s.SOCK_DGRAM); srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    def run():
        try:
            srv.settimeout(3)
            data, addr = srv.recvfrom(2048)
            y = reply_fn(data)
            if y is not None:
                srv.sendto(y, addr)
        except OSError:
            pass
    th.Thread(target=run, daemon=True).start()
    return port, srv.close


def test_snmp_packet_and_sysdescr_parse():
    # Build a response with sysDescr added to our own packet and read it back.
    body = scanner._SYSDESCR
    oid = scanner._ber(0x06, body)
    val = scanner._ber(0x04, b"Linux nas 5.15")
    resp = scanner._ber(0x30, oid + val)  # enough for the parser
    assert scanner._snmp_sysdescr(resp) == "Linux nas 5.15"
    assert scanner._snmp_packet("public").startswith(b"\x30")


def test_snmp_reads_with_right_community():
    desc_val = scanner._ber(0x06, scanner._SYSDESCR) + scanner._ber(0x04, b"HP LaserJet")
    port, close = _udp_server(lambda v: b"\x30\x05" + desc_val)  # header irrelevant, parser finds the OID
    p = _s()._snmp("127.0.0.1", port)
    close()
    assert p and p[0].access == "Readable via community"
    assert "public" in p[0].title and "HP LaserJet" in p[0].title


def test_snmp_empty_when_no_response():
    port, close = _udp_server(lambda v: None)
    p = _s()._snmp("127.0.0.1", port)
    close()
    assert p == []


def test_tftp_alive_and_file():
    import struct as st
    port, close = _udp_server(lambda v: st.pack(">H", 5) + b"\x00\x01not found\x00")  # ERROR
    p = _s()._tftp("127.0.0.1", port)
    close()
    assert p and p[0].access == "Responding"
    a = settings.defaults(); a["tftp"]["files"] = True
    port, close = _udp_server(lambda v: st.pack(">HH", 3, 1) + b"data")  # DATA
    p = _s(a)._tftp("127.0.0.1", port)
    close()
    assert p and p[0].access == "File readable" and p[0].accessible


def _talking_server(greeting, rules):
    """Sends greeting on connect; then answers each line via rules(first_word)->reply.
    If rules returns None the connection is closed."""
    import socket as s, threading as th
    srv = s.socket(s.AF_INET, s.SOCK_STREAM); srv.bind(("127.0.0.1", 0)); srv.listen(1)
    port = srv.getsockname()[1]
    def run():
        try:
            c, _ = srv.accept(); c.settimeout(3)
            if greeting:
                c.sendall(greeting)
            while True:
                data = c.recv(256)
                if not data:
                    break
                y = rules(data.split()[0].upper() if data.split() else b"")
                if y is None:
                    break
                c.sendall(y)
            c.close()
        except OSError:
            pass
    th.Thread(target=run, daemon=True).start()
    return port, srv.close


def test_smtp_open_relay_detection():
    def rule(word):
        return {b"EHLO": b"250-mail.test\r\n250 STARTTLS\r\n", b"MAIL": b"250 ok\r\n",
                b"RCPT": b"250 ok\r\n", b"RSET": b"250 ok\r\n", b"QUIT": None}.get(word, b"250 ok\r\n")
    port, close = _talking_server(b"220 mail.test ESMTP\r\n", rule)
    a = settings.defaults(); a["smtp"]["relay"] = True
    for b in a.values():
        if "timeout" in b:
            b["timeout"] = 1
    p = scanner.Scan(["127.0.0.1"], a, None, lambda m: None, lambda *x: None, lambda d: None)._smtp("127.0.0.1", port, False)
    close()
    assert p[0].access == "Open relay" and p[0].accessible
    assert "STARTTLS" in p[0].title and "ESMTP" in p[0].title


def test_smtp_closed_relay():
    def rule(word):
        return {b"EHLO": b"250 mail.test\r\n", b"MAIL": b"250 ok\r\n",
                b"RCPT": b"554 relay denied\r\n", b"RSET": b"250 ok\r\n", b"QUIT": None}.get(word, b"250 ok\r\n")
    port, close = _talking_server(b"220 mail.test ESMTP\r\n", rule)
    a = settings.defaults(); a["smtp"]["relay"] = True
    for b in a.values():
        if "timeout" in b:
            b["timeout"] = 1
    p = scanner.Scan(["127.0.0.1"], a, None, lambda m: None, lambda *x: None, lambda d: None)._smtp("127.0.0.1", port, False)
    close()
    assert p[0].access == "Responding" and not p[0].accessible


def test_pop3_stls_detection():
    def rule(word):
        return {b"CAPA": b"+OK\r\nSTLS\r\nUSER\r\n.\r\n", b"QUIT": None}.get(word, b"+OK\r\n")
    port, close = _talking_server(b"+OK Dovecot ready\r\n", rule)
    p = _s()._mail("127.0.0.1", port, False, "POP3")
    close()
    assert p[0].access == "Responding" and "STLS" in p[0].title and "Dovecot" in p[0].title


def test_imap_starttls_detection():
    def rule(word):
        return {b"A1": b"* CAPABILITY IMAP4rev1 STARTTLS\r\na1 OK\r\n", b"A2": None}.get(word, b"a OK\r\n")
    port, close = _talking_server(b"* OK IMAP ready\r\n", rule)
    p = _s()._mail("127.0.0.1", port, False, "IMAP")
    close()
    assert "STARTTLS" in p[0].title


def test_vnc_no_auth_and_password():
    port, close = _talking_server(b"RFB 003.008\n", lambda word: b"\x01\x01")  # 1 type: None(1)
    p = _s()._vnc("127.0.0.1", port); close()
    assert p[0].access == "No-auth access" and p[0].accessible and "RFB 003.008" in p[0].title
    port, close = _talking_server(b"RFB 003.008\n", lambda word: b"\x01\x02")  # 1 type: VNC auth(2)
    p = _s()._vnc("127.0.0.1", port); close()
    assert p[0].access == "Password required"


def test_rdp_nla_and_tls_and_unencrypted():
    for sec, expect, accessible in ((b"\x02\x00\x00\x00", "NLA required", False),
                                    (b"\x01\x00\x00\x00", "TLS, no NLA", False),
                                    (b"\x00\x00\x00\x00", "Unencrypted RDP", True)):
        body = b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00" + b"\x02\x00\x08\x00" + sec
        port, close = _talking_server(None, lambda word, g=body: g)
        p = _s()._rdp("127.0.0.1", port); close()
        assert p[0].access == expect and p[0].accessible is accessible


def test_winrm_401_and_method():
    resp = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n"
    port, close = _talking_server(None, lambda word: resp)
    p = _s()._winrm("127.0.0.1", port, False); close()
    assert p[0].access == "Authentication required" and "Negotiate" in p[0].title


def test_rsync_lists_modules():
    port, close = _talking_server(b"@RSYNCD: 31.0\n",
                                  lambda word: b"data\tYedekler\npub\n@RSYNCD: EXIT\n")
    p = _s()._rsync("127.0.0.1", port); close()
    names = [x.name for x in p]
    assert "data" in names and "pub" in names and all(x.accessible for x in p)
    assert "31.0" in p[0].title


def test_rsync_only_response_when_modules_off():
    a = _fast_cfg(); a["rsync"]["modules"] = False
    port, close = _talking_server(b"@RSYNCD: 31.0\n", lambda word: b"x\n@RSYNCD: EXIT\n")
    p = scanner.Scan(["127.0.0.1"], a, None, lambda m: None, lambda *x: None, lambda d: None)._rsync("127.0.0.1", port)
    close()
    assert len(p) == 1 and p[0].access == "Responding"


def test_nfs_highlight_controls_accessible_flag(monkeypatch):
    class R:
        stdout = "Export list for h:\n/pub *\n/home 10.0.0.0/24\n"
    monkeypatch.setattr(scanner.shutil, "which", lambda name: "/usr/sbin/showmount")
    monkeypatch.setattr(scanner.subprocess, "run", lambda *a, **k: R())
    p = _s()._nfs("10.0.0.1", 2049)
    pub = [x for x in p if x.name == "/pub"][0]
    assert pub.access == "Public" and pub.accessible  # highlight on
    a = _fast_cfg(); a["nfs"]["highlight"] = False
    p = scanner.Scan(["10.0.0.1"], a, None, lambda m: None, lambda *x: None, lambda d: None)._nfs("10.0.0.1", 2049)
    pub = [x for x in p if x.name == "/pub"][0]
    assert pub.access == "Public" and not pub.accessible  # highlight off: no emphasis


def test_ftps_port_depends_on_setting():
    a = settings.defaults(); a["ftp"]["ftps"] = True
    assert ("FTP", 990, True, False) in scanner.port_plan(a)
    a["ftp"]["ftps"] = False
    assert ("FTP", 990, True, False) not in scanner.port_plan(a)


def test_s3_anonymous_listing_and_denied():
    body = b"<ListAllMyBucketsResult></ListAllMyBucketsResult>"
    resp = (b"HTTP/1.1 200 OK\r\nServer: MinIO\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body)) + body
    port, close = _talking_server(None, lambda word: resp)
    p = _s()._s3("127.0.0.1", port); close()
    assert p[0].access == "Anonymous listing" and p[0].accessible and "MinIO" in p[0].title
    err = b"<Error><Code>AccessDenied</Code></Error>"
    resp = (b"HTTP/1.1 403 Forbidden\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(err)) + err
    port, close = _talking_server(None, lambda word: resp)
    p = _s()._s3("127.0.0.1", port); close()
    assert p[0].access == "Access denied" and not p[0].accessible


def test_afp_getstatus_reads_server_name():
    resp = b"\x00" * 16 + b"\x00\x0bMyMacServer\x00Netatalk3.1AFP3.4"
    port, close = _talking_server(None, lambda word: resp)
    p = _s()._afp("127.0.0.1", port); close()
    assert p[0].service == "AFP" and "MyMacServer" in p[0].title
