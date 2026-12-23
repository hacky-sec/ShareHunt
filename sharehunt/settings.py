"""Settings schema, validation and persistence. Passwords are not stored here."""
import json
import os
import re
from dataclasses import dataclass

from . import i18n


@dataclass(frozen=True)
class Field:
    key: str
    label: str
    kind: str  # bool, number, choice, port
    default: object
    lo: int = 0
    hi: int = 0
    choices: tuple = ()
    blank: bool = False  # port list may be left empty


def _b(k, lbl, v=True):
    return Field(k, lbl, "bool", v)


def _n(k, lbl, v, lo, hi):
    return Field(k, lbl, "number", v, lo, hi)


def _s(k, lbl, *o):
    return Field(k, lbl, "choice", o[0], choices=tuple(o))


def _p(k, lbl, *v):
    return Field(k, lbl, "port", list(v))


def _db(k, lbl, *v):
    return Field(k, lbl, "port", list(v), blank=True)


_CONNECTION = [_n("timeout", "Timeout (s)", 5, 1, 60), _n("retries", "Retries", 1, 0, 3)]

# Option -> number of generations covered; generations ordered newest to oldest.
SMB_COVERAGE = {"All (SMB1 - 3.1.1)": 4, "2008 and later (SMB 2.0+)": 3,
                "2012 and later (SMB 3.0+)": 2, "2016 and later (SMB 3.1.1)": 1}
_GENERATIONS = ("Windows 10/11, Server 2016-2025", "Windows 8, Server 2012", "Vista/7, Server 2008", "XP, Server 2003")

# (key, title, icon, enabled by default, [(group, fields)])
SCHEMA = [
    ("general", "General", "preferences-system-symbolic", True, [
        ("Scan", [_n("concurrency", "Hosts scanned at once", 32, 1, 128),
                  _n("port_concurrency", "Ports scanned at once (total)", 48, 1, 256),
                  _b("ping_first", "Ping sweep first (skip hosts that don't respond)", False)]),
        ("Stealth", [_n("delay", "Delay between hosts (ms)", 0, 0, 10000),
                     _n("jitter", "Random jitter ± (ms)", 0, 0, 10000)]),
        ("Results", [_b("show_empty", "Show hosts with no shares", False),
                     _s("export_format", "Export format", "CSV", "JSON")]),
        ("Interface", [_s("language", "Dil / Language", *i18n.LANGUAGES)])]),
    ("smb", "SMB", "network-workgroup-symbolic", True, [
        ("Connection", [_p("ports", "Ports", 445, 139), *_CONNECTION]),
        ("Windows compatibility", [
            _s("min_version", "Windows versions", *SMB_COVERAGE),
            _s("protection", "Protection", "Automatic", "Signing required", "Encryption required")]),
        ("Session", [_b("account", "Provided account"), _b("guest", "Guest"), _b("anonymous", "Anonymous")]),
        ("Results", [_b("admin_shares", "Show admin shares (C$, ADMIN$)"),
                     _b("printers", "Show printers", False)])]),
    ("nfs", "NFS", "network-server-symbolic", True, [
        ("Connection", [_p("ports", "Ports", 111, 2049), *_CONNECTION]),
        ("Results", [_b("restricted", "Show restricted exports"),
                     _b("highlight", "Highlight public exports")])]),
    ("ftp", "FTP", "folder-remote-symbolic", True, [
        ("Connection", [_p("ports", "Ports", 21, 2121), *_CONNECTION, _b("ftps", "Report FTPS servers (990)")]),
        ("Session", [_b("anonymous", "Anonymous login"), _b("passive", "Passive mode")])]),
    ("http", "HTTP", "network-wired-symbolic", True, [
        ("Connection", [_p("ports", "HTTP ports", 80, 8080, 8000),
                        _p("tls_ports", "HTTPS ports", 443, 8443), *_CONNECTION]),
        ("Checks", [_b("page_title", "Page title and server name"), _b("listing", "Open directory listing"),
                    _b("webdav", "WebDAV support"), _b("cert", "Continue on invalid certificate")])]),
    ("rsync", "rsync", "view-refresh-symbolic", True, [
        ("Connection", [_p("ports", "Ports", 873), *_CONNECTION]),
        ("Results", [_b("modules", "List modules visible without an account")])]),
    ("sftp", "SFTP", "channel-secure-symbolic", False, [
        ("Connection", [_p("ports", "Ports", 22), *_CONNECTION]),
        ("Session", [_b("account", "List folders with the provided account", False)])]),
    ("db", "DB", "drive-harddisk-symbolic", True, [
        ("Ports (blank = not scanned)", [
            _db("mssql", "SQL Server", 1433), _db("mysql", "MySQL / MariaDB", 3306), _db("postgres", "PostgreSQL", 5432),
            _db("oracle", "Oracle", 1521), _db("mongo", "MongoDB", 27017), _db("redis", "Redis", 6379),
            _db("elastic", "Elasticsearch", 9200)]),
        ("Connection", list(_CONNECTION)),
        ("Checks", [_b("browser", "Ask for other SQL Server instances (UDP 1434)"),
                    _b("no_password", "Report password-less access (MongoDB, Redis, Elasticsearch)")])]),
    ("smtp", "SMTP", "mail-unread-symbolic", True, [
        ("Connection", [_p("ports", "SMTP ports", 25, 587), _p("tls_ports", "SMTPS ports", 465), *_CONNECTION]),
        ("Checks", [_b("version", "Show server name and version"), _b("starttls", "Show STARTTLS support"),
                    _b("relay", "Try relaying without an account (sends no email, leaves a trace)", False)])]),
    ("pop3", "POP3", "mail-unread-symbolic", True, [
        ("Connection", [_p("ports", "POP3 ports", 110), _p("tls_ports", "POP3S ports", 995), *_CONNECTION]),
        ("Checks", [_b("version", "Show server name and version"), _b("stls", "Show STLS support")])]),
    ("imap", "IMAP", "mail-unread-symbolic", True, [
        ("Connection", [_p("ports", "IMAP ports", 143), _p("tls_ports", "IMAPS ports", 993), *_CONNECTION]),
        ("Checks", [_b("version", "Show server name and version"), _b("starttls", "Show STARTTLS support")])]),
    ("ldap", "LDAP", "system-users-symbolic", True, [
        ("Connection", [_p("ports", "LDAP ports", 389), _p("tls_ports", "LDAPS ports", 636),
                        _p("gc_ports", "Global Catalog", 3268, 3269), *_CONNECTION]),
        ("Checks", [_b("anonymous", "Try anonymous bind"), _b("base", "Read base DN and naming contexts"),
                    _b("version", "Server and domain info")])]),
    ("vnc", "VNC", "video-display-symbolic", True, [
        ("Connection", [_p("ports", "Ports", 5900, 5901, 5902), *_CONNECTION]),
        ("Checks", [_b("no_password", "Report password-less screens"),
                    _b("method", "Show authentication type")])]),
    ("rdp", "RDP", "video-display-symbolic", True, [
        ("Connection", [_p("ports", "Ports", 3389), *_CONNECTION]),
        ("Checks", [_b("nla", "Show whether NLA is required"), _b("cert", "Read host name from certificate")])]),
    ("winrm", "WinRM", "system-run-symbolic", True, [
        ("Connection", [_p("ports", "HTTP port", 5985), _p("tls_ports", "HTTPS port", 5986), *_CONNECTION]),
        ("Checks", [_b("method", "Supported authentication methods")])]),
    ("telnet", "Telnet", "utilities-terminal-symbolic", True, [
        ("Connection", [_p("ports", "Ports", 23, 2323), *_CONNECTION]),
        ("Checks", [_b("banner", "Show greeting (banner) text")])]),
    ("snmp", "SNMP", "network-wired-symbolic", True, [
        ("Connection", [_p("ports", "Ports (UDP)", 161), *_CONNECTION]),
        ("Community strings (try)", [_b("public", "public"), _b("private", "private"),
                                     _b("community", "community"), _b("manager", "manager")]),
        ("Results", [_b("sysdescr", "Read device name and description (sysDescr)")])]),
    ("iscsi", "iSCSI", "drive-multidisk-symbolic", True, [
        ("Connection", [_p("ports", "Ports", 3260), *_CONNECTION]),
        ("Checks", [_b("targets", "Request target list (sendtargets)"),
                    _b("chap", "Also show targets requiring CHAP")])]),
    ("afp", "AFP", "folder-remote-symbolic", True, [
        ("Connection", [_p("ports", "Ports", 548), *_CONNECTION]),
        ("Results", [_b("guest", "Try guest (anonymous) volumes"),
                     _b("volumes", "Show volume list")])]),
    ("s3", "S3 / MinIO", "network-server-symbolic", True, [
        ("Connection", [_p("ports", "Ports", 9000, 9001), *_CONNECTION]),
        ("Checks", [_b("public_buckets", "List public buckets"), _b("tls", "Also try over HTTPS")])]),
    ("tftp", "TFTP", "folder-download-symbolic", True, [
        ("Connection", [_p("ports", "Ports (UDP)", 69), *_CONNECTION]),
        ("Checks", [_b("files", "Try common file names (leaves a trace)")])]),
]


def fields(section):
    return [a for _, group in section[4] for a in group]


def section_defaults(section):
    d = {a.key: list(a.default) if a.kind == "port" else a.default for a in fields(section)}
    d["enabled"] = section[3]
    return d


def defaults():
    return {b[0]: section_defaults(b) for b in SCHEMA}


def parse_ports(text, blank=False):
    """'445, 139' -> [445, 139]; ValueError if invalid."""
    parts = [p for p in re.split(r"[\s,;]+", text) if p]
    if blank and not parts:
        return []
    if not parts or not all(re.fullmatch(r"[0-9]{1,5}", p) and 0 < int(p) < 65536 for p in parts):
        raise ValueError(i18n.t("enter valid comma-separated ports"))
    return list(dict.fromkeys(map(int, parts)))


def smb_coverage(min_version, protection, ports):
    """(complete?, note): the Windows generations SMB can be spoken to with these settings."""
    if not {445, 139} & set(ports):
        return False, i18n.t("445 and 139 not listed: standard Windows servers won't be found.")
    n = SMB_COVERAGE[min_version]
    if protection == "Encryption required":  # encryption arrived with SMB 3.0
        n = min(n, 2)
    missing = []
    if n < 4:
        missing.append(i18n.t("Skipped: ") + "; ".join(_GENERATIONS[n:]) + ".")
    if protection == "Signing required":
        missing.append(i18n.t("Servers that don't support or disable signing are skipped."))
    if 139 not in ports and n == 4:
        missing.append(i18n.t("Without 139, legacy NetBIOS-only servers are skipped."))
    if 445 not in ports:
        missing.append(i18n.t("Without 445, servers with NetBIOS off are skipped."))
    if missing:
        return False, " ".join(missing)
    return True, i18n.t("All covered: from XP / Server 2003 to Windows 11 / Server 2025.")


def valid(a, d):
    if a.kind == "bool":
        return isinstance(d, bool)
    if a.kind == "number":
        return type(d) is int and a.lo <= d <= a.hi
    if a.kind == "choice":
        return d in a.choices
    return isinstance(d, list) and (bool(d) or a.blank) and all(type(p) is int and 0 < p < 65536 for p in d)


def config_path():
    root = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(root, "sharehunt", "settings.json")


def load():
    """Falls back to the default for broken or missing values."""
    out = defaults()
    try:
        with open(config_path(), encoding="utf-8") as f:
            saved = json.load(f)
    except (OSError, ValueError):
        i18n.set_language(out["general"]["language"])
        return out
    for b in SCHEMA:
        k = saved.get(b[0]) if isinstance(saved, dict) else None
        if not isinstance(k, dict):
            continue
        if isinstance(k.get("enabled"), bool) and b[0] != "general":
            out[b[0]]["enabled"] = k["enabled"]
        for a in fields(b):
            if a.key in k and valid(a, k[a.key]):
                out[b[0]][a.key] = k[a.key]
    i18n.set_language(out["general"]["language"])
    return out


def save(cfg):
    os.makedirs(os.path.dirname(config_path()), exist_ok=True)
    tmp = config_path() + ".new"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.replace(tmp, config_path())
