import json

import pytest

from sharehunt import i18n, results, settings, targets
from sharehunt.results import Host, Share
from sample_data import SAMPLE


@pytest.fixture(autouse=True)
def _english():
    # The source strings are English; check them in English, then restore the default.
    i18n.set_language("English")
    yield
    i18n.set_language("Türkçe")


def test_mixed_separators_comment_and_range():
    h = targets.parse("# center\n10.0.0.0/24\n10.0.1.5, 10.0.1.6;10.0.1.7\n\n10.0.5.10 - 50 # floor 2\nfs01.sirket.local")
    assert h.count == 254 + 3 + 41 + 1
    assert h.names == ["fs01.sirket.local"] and not h.errors


def test_overlaps_counted_once():
    assert targets.parse("10.0.0.0/24, 10.0.0.5, 10.0.0.1-10.0.0.9, 10.0.0.5").count == 254


def test_invalid_entry_comes_with_line_number():
    h = targets.parse("10.0.0.1\n10.0.0.999, 10.0.0.2\n10.0.0.0/33\n10.0.0.9-3\nfe80::1")
    assert h.errors == [(2, "10.0.0.999"), (3, "10.0.0.0/33"), (4, "10.0.0.9-3"), (5, "fe80::1")]
    assert h.count == 2


def test_single_address_subnets():
    assert [targets.parse(x).count for x in ("10.0.0.1/32", "10.0.0.0/31", "10.0.0.7/30", "")] == [1, 2, 2, 0]


def test_target_limit_before_expansion():
    oversized = targets.parse("0.0.0.0/0, device.example")
    with pytest.raises(ValueError, match=str(targets.MAX_TARGETS)):
        targets.expand(oversized, resolve=False)
    exact = targets.parse("192.0.0.0-192.0.15.255, 192.0.2.1")
    ips, _ = targets.expand(exact, resolve=False)
    assert len(ips) == targets.MAX_TARGETS


@pytest.mark.parametrize("enc", ["utf-8", "utf-8-sig", "utf-16"])
def test_windows_file(tmp_path, enc):
    f = tmp_path / "h.txt"
    f.write_bytes("10.0.0.1\r\n10.0.0.2".encode(enc))
    h = targets.read_file(f)
    assert h.count == 2 and not h.errors


def test_settings_save_load_and_broken_value(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert settings.load() == settings.defaults()
    a = settings.defaults()
    a["smb"]["ports"] = [445, 1445]
    settings.save(a)
    assert settings.load() == a
    a["smb"]["timeout"] = 999
    a["nfs"] = "broken"
    settings.save(a)
    y = settings.load()
    assert y["smb"]["timeout"] == 5 and y["smb"]["ports"] == [445, 1445]
    assert y["nfs"] == settings.defaults()["nfs"]
    open(settings.config_path(), "w").write("{")
    assert settings.load() == settings.defaults()


def test_parse_ports():
    assert settings.parse_ports("445, 139;445 1445") == [445, 139, 1445]
    for bad in ("", "0", "65536", "abc", "-1", "²"):
        with pytest.raises(ValueError):
            settings.parse_ports(bad)


def test_new_port_defaults_preserve_saved_custom_ports(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    saved = {"http": {"ports": [18080]}, "ftp": {"ports": [2121], "ftps": False}}
    settings.save(saved)
    loaded = settings.load()
    assert loaded["http"]["ports"] == [18080]
    assert loaded["http"]["tls_ports"] == [443, 8443, 9443]
    assert loaded["ftp"]["ports"] == [2121]
    assert not loaded["ftp"]["ftps"] and loaded["ftp"]["ftps_ports"] == [990]


def test_remote_name_escaped_in_command_and_address():
    h, s = Host("10.0.0.1"), Share("a b;$(id)", "SMB", "Read", True)
    assert results.command(h, s) == "smbclient '//10.0.0.1/a b;$(id)'"
    assert results.address(h, s) == "smb://10.0.0.1/a%20b%3B%24%28id%29"


def test_filter_results():
    s = results.filter_results(SAMPLE, {"SMB", "NFS"}, True)
    assert [(h.ip, len(h.shares)) for h in s] == [("10.0.0.12", 2), ("10.0.0.20", 1)]


def test_check_errors_survive_saved_results_and_stay_out_of_accessible_filter(tmp_path):
    host = Host("192.0.2.1", shares=[
        Share("", "NFS", results.MISSING_HELPER, False, 2049, title="showmount"),
        Share("", "HTTPS", results.PROTOCOL_ERROR, False, 443),
        Share("", "TFTP", results.TIMED_OUT, False, 69),
    ])
    path = tmp_path / "errors.json"
    results.save_hosts([host], path)
    restored, = results.load_hosts(path)
    assert restored == host and all(share.failed for share in restored.shares)
    assert results.filter_results([restored], {"NFS", "HTTP", "TFTP"}, True) == []


def test_show_empty_keeps_only_hosts_that_had_no_results():
    empty = Host("192.0.2.1")
    filtered = Host("192.0.2.2", shares=[Share("/", "FTP", "Anonymous", True)])
    assert results.filter_results([empty, filtered], {"SMB"}, False, show_empty=True) == [empty]
    assert results.filter_results([empty], {"SMB"}, True, show_empty=True) == []


def test_export(tmp_path):
    h = [Host("10.0.0.1", "x", [Share("=1+1", "SMB", "Read", True)])]
    results.export_(h, tmp_path / "a.csv", "CSV")
    results.export_(h, tmp_path / "a.json", "JSON")
    assert ",'=1+1," in (tmp_path / "a.csv").read_text("utf-8-sig")
    assert json.loads((tmp_path / "a.json").read_text())[0]["share"] == "=1+1"


def test_web_rows():
    h = Host("10.0.0.20")
    login = Share("/", "HTTPS", "Login page", False, 443, "NAS")
    listing = Share("/yedekler", "HTTP", "Open directory", True, 8080)
    custom = Share("/", "HTTPS", "Login page", False, 8443)
    assert [s.display_name for s in (login, listing, custom)] == [":443  NAS", ":8080  /yedekler", ":8443  /"]
    assert [results.address(h, s) for s in (login, listing, custom)] == [
        "https://10.0.0.20/", "http://10.0.0.20:8080/yedekler", "https://10.0.0.20:8443/"]
    assert results.command(h, login) == "curl -ik https://10.0.0.20/"
    h.shares = [login, listing, Share("x", "SMB", "Read", True)]
    assert [len(x.shares) for x in results.filter_results([h], {"HTTP"}, False)] == [2]
    assert results.filter_results([h], {"HTTP"}, True)[0].shares == [listing]


def test_summary():
    login, listing = Share("/", "HTTP", "Login page", False), Share("/", "HTTP", "Open directory", True)
    assert [results.summary(x) for x in ([login, listing], [login], [listing], [])] == [
        "1 share, 1 web", "1 web", "1 share", "0 share"]


def test_custom_port_in_command():
    h = Host("10.0.0.1")
    assert results.command(h, Share("a", "SMB", "", True, 1445)) == "smbclient //10.0.0.1/a -p 1445"
    assert results.command(h, Share("/", "FTP", "", True, 2121)) == "ftp 10.0.0.1 2121"
    assert results.command(h, Share("/", "FTP", "", True, 21)) == "ftp 10.0.0.1"


def test_smb_default_covers_all_windows():
    s = settings.defaults()["smb"]
    assert s["ports"] == [445, 139] and s["protection"] == "Automatic"
    assert settings.smb_coverage(s["min_version"], s["protection"], s["ports"])[0]


@pytest.mark.parametrize("idx, protection, ports, expected", [
    (1, "Automatic", [445, 139], "2003"), (3, "Automatic", [445], "Server 2012"),
    (0, "Encryption required", [445, 139], "2008"), (0, "Signing required", [445, 139], "signing"),
    (0, "Automatic", [445], "Without 139"), (0, "Automatic", [139], "Without 445"),
    (0, "Automatic", [1445], "won't be found")])
def test_settings_that_narrow_smb_coverage_are_reported(idx, protection, ports, expected):
    complete, text = settings.smb_coverage(list(settings.SMB_COVERAGE)[idx], protection, ports)
    assert not complete and expected in text


def test_db_and_rdp_count_as_service_and_filter():
    db = next(h for h in SAMPLE if h.name == "DB01")
    assert results.summary(db.shares) == "3 service"
    assert [s.service for s in results.filter_results([db], {"DB"}, False)[0].shares] == ["MSSQL", "REDIS"]
    assert [s.service for s in results.filter_results([db], {"DB", "RDP"}, True)[0].shares] == ["REDIS"]
    assert db.shares[0].display_name == ":1433  SQL Server 2019"
    assert [results.address(db, s) for s in db.shares] == [
        "mssql://10.0.0.40:1433", "redis://10.0.0.40:6379", "rdp://10.0.0.40:3389"]
    assert results.command(db, db.shares[2]) == "xfreerdp3 /v:10.0.0.40:3389"


def test_every_service_has_address_and_command():
    h = Host("10.0.0.1")
    for s in results.DEFAULT_PORT:
        sh = Share("x", s, "", True)
        assert "10.0.0.1" in results.address(h, sh) and "10.0.0.1" in results.command(h, sh)


def test_db_port_may_be_blank(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert settings.parse_ports(" ", blank=True) == []
    a = settings.defaults()
    a["db"]["oracle"], a["smb"]["ports"] = [], []
    settings.save(a)
    assert settings.load()["db"]["oracle"] == [] and settings.load()["smb"]["ports"] == [445, 139]


def test_smtp_and_mail_split():
    h = next(h for h in SAMPLE if h.name == "MAIL01")
    smtp = [s for s in h.shares if s.group == "SMTP"]
    assert len(smtp) == 3
    assert [s.group for s in h.shares] == ["SMTP", "SMTP", "SMTP", "POP3", "IMAP"]
    assert [s.port for s in results.filter_results([h], {"SMTP"}, True)[0].shares] == [25]
    assert [results.command(h, s) for s in smtp] == [
        "nc -v 10.0.0.50 25", "openssl s_client -starttls smtp -crlf -connect 10.0.0.50:587",
        "openssl s_client -crlf -connect 10.0.0.50:465"]
    pop, imap = h.shares[3], h.shares[4]
    assert results.command(h, pop) == "nc -v 10.0.0.50 110"
    assert results.command(h, imap) == "nc -v 10.0.0.50 143"
    assert settings.defaults()["smtp"]["relay"] is False


def test_mysql_and_postgresql_sample():
    h = next(h for h in SAMPLE if h.name == "db02")
    assert [results.command(h, s) for s in h.shares] == [
        "mysql -h 10.0.0.41 -P 3306 -p", "psql -h 10.0.0.41 -p 5432"]
    assert len(results.filter_results([h], {"DB"}, False)[0].shares) == 2 and not results.filter_results([h], {"DB"}, True)


def test_new_protocols_kind_group_command():
    hosts = {h.name: h for h in SAMPLE}
    depo = hosts["depo"]
    assert results.summary(depo.shares) == "3 share, 1 service"  # AFP,S3,TFTP shares; iSCSI service
    kinds = {s.service: s.kind for s in depo.shares}
    assert kinds == {"ISCSI": "service", "AFP": "share", "S3": "share", "TFTP": "share"}
    dc = hosts["DC01"]
    assert [s.group for s in dc.shares] == ["LDAP", "LDAP"]  # LDAPS -> LDAP
    assert results.command(dc, dc.shares[1]).startswith("ldapsearch -x -H ldaps://10.0.0.10:636")
    cam = hosts["kamera-2"]
    assert results.command(cam, cam.shares[0]) == "vncviewer 10.0.5.60::5900"
    assert results.command(cam, cam.shares[2]) == "snmpwalk -v2c -c public 10.0.5.60"
    assert results.command(hosts["depo"], depo.shares[2]) == "aws s3 ls --no-sign-request --endpoint-url http://10.0.5.21:9000"


def test_every_schema_section_is_a_filter():
    # SCHEMA[1:] keys must match the filter values (no hidden protocol left)
    keys = {b[0].upper() for b in settings.SCHEMA[1:]}
    for h in SAMPLE:
        for s in h.shares:
            assert s.group in keys, (s.service, s.group)


def test_rdp_defined_once():
    assert sum(b[0] == "rdp" for b in settings.SCHEMA) == 1
    assert settings.defaults()["snmp"]["public"] is True


def test_subnet_24():
    assert results.subnet("10.0.5.60") == "10.0.5.0/24"
    assert results.subnet("10.0.0.12") == "10.0.0.0/24"


def test_group_by_splits_into_subnets_and_sorts():
    hs = [Host("10.0.5.60", "b"), Host("10.0.0.20", "a"), Host("10.0.0.5", "c")]
    groups = results.group_by(hs)
    labels = [e for e, _ in groups]
    assert labels == ["10.0.0.0/24", "10.0.5.0/24"]          # subnets sorted
    first_group_ips = [h.ip for h in groups[0][1]]
    assert first_group_ips == ["10.0.0.5", "10.0.0.20"]       # IPs sorted within group
    assert [h.ip for h in groups[1][1]] == ["10.0.5.60"]


def test_group_by_sample_data_two_groups():
    groups = results.group_by(SAMPLE)
    assert [e for e, _ in groups] == ["10.0.0.0/24", "10.0.5.0/24"]


def test_save_and_load_roundtrip(tmp_path):
    p = tmp_path / "scan.sharehunt.json"
    results.save_hosts(SAMPLE, p)
    back = results.load_hosts(p)
    assert [h.ip for h in back] == [h.ip for h in SAMPLE]
    assert [h.name for h in back] == [h.name for h in SAMPLE]
    first = back[1].shares  # nas
    assert (first[0].name, first[0].service, first[0].accessible) == ("/export/ortak", "NFS", True)
    assert back[1].shares[3].port == 80 and back[1].shares[3].title == "Synology DiskStation"
    # reloaded shares behave like originals (kind/group/address)
    assert results.summary(back[1].shares) == results.summary(SAMPLE[1].shares)


@pytest.mark.parametrize("service,port,tls,expected,command_prefix", [
    ("FTP", 1990, True, "ftps://192.0.2.1:1990/", "curl --ssl-reqd "),
    ("WINRM", 15986, True, "https://192.0.2.1:15986/wsman", "curl -i "),
    ("WINRM", 5986, False, "http://192.0.2.1:5986/wsman", "curl -i "),
])
def test_result_transport_survives_save_and_export(tmp_path, service, port, tls, expected, command_prefix):
    hosts = [Host("192.0.2.1", shares=[Share("/", service, "Responding", False, port, tls=tls)])]
    saved = tmp_path / "scan.sharehunt.json"
    results.save_hosts(hosts, saved)
    host, = results.load_hosts(saved)
    share, = host.shares
    assert share.tls is tls
    assert results.address(host, share) == expected
    assert results.command(host, share) == command_prefix + expected

    exported = tmp_path / "export.json"
    results.export_([host], exported, "JSON")
    assert json.loads(exported.read_text())[0]["address"] == expected
    exported = tmp_path / "export.csv"
    results.export_([host], exported, "CSV")
    assert expected in exported.read_text(encoding="utf-8-sig")


def test_legacy_ftps_and_winrm_results_use_tls_from_known_ports(tmp_path):
    saved = tmp_path / "legacy.sharehunt.json"
    saved.write_text(json.dumps({"version": 1, "hosts": [{"ip": "192.0.2.1", "shares": [
        {"name": "/", "service": "FTP", "port": 990, "access": "Encrypted (FTPS)", "accessible": False},
        {"name": "", "service": "WINRM", "port": 5986, "access": "Authentication required", "accessible": False},
    ]}]}))
    host, = results.load_hosts(saved)
    assert [results.address(host, share) for share in host.shares] == [
        "ftps://192.0.2.1:990/", "https://192.0.2.1:5986/wsman",
    ]


def test_search_matches_host_and_share_fields():
    # host name
    r = results.search(SAMPLE, "nas")
    assert [h.ip for h in r] == ["10.0.0.20"] and len(r[0].shares) == 6  # all shares kept
    # share name substring keeps only matching shares
    r = results.search(SAMPLE, "muhasebe")
    assert len(r) == 1 and [s.name for s in r[0].shares] == ["Muhasebe"]
    # service
    r = results.search(SAMPLE, "redis")
    assert len(r) == 1 and r[0].shares[0].service == "REDIS"
    # ip substring
    assert [h.ip for h in results.search(SAMPLE, "10.0.5.")] == ["10.0.5.21", "10.0.5.60"]
    # empty query returns everything
    assert results.search(SAMPLE, "   ") is SAMPLE
    # no match
    assert results.search(SAMPLE, "zzz-nope") == []


def test_search_is_case_insensitive():
    assert [h.ip for h in results.search(SAMPLE, "FS01")] == ["10.0.0.12"]
    assert [h.ip for h in results.search(SAMPLE, "diskstation")] == ["10.0.0.20"]  # from title
