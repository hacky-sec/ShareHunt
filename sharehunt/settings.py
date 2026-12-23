"""Settings schema, validation and persistence. Passwords are not stored here."""
import json
import os
import re
from dataclasses import dataclass

from . import i18n
from .protocols import GROUP_BY_SECTION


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


def _ports(section):
    return [Field(item.key, item.label, "port", list(item.defaults), blank=protocol.kind == "db")
            for protocol in GROUP_BY_SECTION[section].protocols for item in protocol.ports]


def _section(key, groups):
    definition = GROUP_BY_SECTION[key]
    return definition.section, definition.title, definition.icon, definition.enabled, groups


_TIMEOUT = _n("timeout", "Timeout (s)", 5, 1, 60)
_CONNECTION = [_TIMEOUT, _n("retries", "Retries", 1, 0, 3)]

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
    _section("smb", [
        ("Connection", [*_ports("smb"), *_CONNECTION]),
        ("Windows compatibility", [
            _s("min_version", "Windows versions", *SMB_COVERAGE),
            _s("protection", "Protection", "Automatic", "Signing required", "Encryption required")]),
        ("Session", [_b("account", "Provided account"), _b("guest", "Guest"), _b("anonymous", "Anonymous")]),
        ("Results", [_b("admin_shares", "Show admin shares (C$, ADMIN$)"),
                     _b("printers", "Show printers", False)])]),
    _section("nfs", [
        ("Connection", [*_ports("nfs"), *_CONNECTION]),
        ("Results", [_b("restricted", "Show restricted exports"),
                     _b("highlight", "Highlight public exports")])]),
    _section("ftp", [
        ("Connection", [*_ports("ftp"), *_CONNECTION, _b("ftps", "Report implicit FTPS servers")]),
        ("Session", [_b("anonymous", "Anonymous login")])]),
    _section("http", [
        ("Connection", [*_ports("http"), *_CONNECTION]),
        ("Checks", [_b("page_title", "Page title and server name"), _b("listing", "Open directory listing"),
                    _b("webdav", "WebDAV support"), _b("cert", "Continue on invalid certificate")])]),
    _section("rsync", [
        ("Connection", [*_ports("rsync"), *_CONNECTION]),
        ("Results", [_b("modules", "List modules visible without an account")])]),
    _section("sftp", [
        ("Connection", [*_ports("sftp"), *_CONNECTION])]),
    _section("db", [
        ("Ports (blank = not scanned)", _ports("db")),
        ("Connection", list(_CONNECTION)),
        ("Checks", [_b("no_password", "Check database access (MongoDB, Redis, Elasticsearch)")])]),
    _section("smtp", [
        ("Connection", [*_ports("smtp"), *_CONNECTION]),
        ("Checks", [_b("version", "Show server name and version"), _b("starttls", "Show STARTTLS support"),
                    _b("relay", "Try relaying without an account (sends no email, leaves a trace)", False)])]),
    _section("pop3", [
        ("Connection", [*_ports("pop3"), *_CONNECTION]),
        ("Checks", [_b("version", "Show server name and version"), _b("stls", "Show STLS support")])]),
    _section("imap", [
        ("Connection", [*_ports("imap"), *_CONNECTION]),
        ("Checks", [_b("version", "Show server name and version"), _b("starttls", "Show STARTTLS support")])]),
    _section("ldap", [
        ("Connection", [*_ports("ldap"), *_CONNECTION]),
        ("Checks", [_b("anonymous", "Try anonymous bind")])]),
    _section("vnc", [
        ("Connection", [*_ports("vnc"), *_CONNECTION]),
        ("Checks", [_b("no_password", "Report password-less screens"),
                    _b("method", "Show protocol version")])]),
    _section("rdp", [
        ("Connection", [*_ports("rdp"), *_CONNECTION]),
        ("Checks", [_b("nla", "Show whether NLA is required")])]),
    _section("winrm", [
        ("Connection", [*_ports("winrm"), *_CONNECTION]),
        ("Checks", [_b("method", "Supported authentication methods")])]),
    _section("telnet", [
        ("Connection", [*_ports("telnet"), *_CONNECTION]),
        ("Checks", [_b("banner", "Show greeting (banner) text")])]),
    _section("snmp", [
        ("Connection", [*_ports("snmp"), _TIMEOUT]),
        ("Community strings (try)", [_b("public", "public"), _b("private", "private"),
                                     _b("community", "community"), _b("manager", "manager")]),
        ("Results", [_b("sysdescr", "Show device description (sysDescr)")])]),
    _section("iscsi", [
        ("Connection", [*_ports("iscsi"), *_CONNECTION])]),
    _section("afp", [
        ("Connection", [*_ports("afp"), *_CONNECTION])]),
    _section("s3", [
        ("Connection", [*_ports("s3"), *_CONNECTION]),
        ("Checks", [_b("public_buckets", "List public buckets")])]),
    _section("tftp", [
        ("Connection", [*_ports("tftp"), _TIMEOUT]),
        ("Checks", [_b("files", "Try common file names (leaves a trace)", False)])]),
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
