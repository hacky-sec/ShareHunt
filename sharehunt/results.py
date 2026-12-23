"""Result records, address/command generation and export."""
import csv
import ipaddress
import json
import shlex
from dataclasses import dataclass, field
from functools import lru_cache
from urllib.parse import quote

from . import i18n
from .protocols import BY_SERVICE, DEFAULT_PORT, GROUPS


_FTPS_PORT = BY_SERVICE["FTP"][1].default_tls_port
_WINRM_TLS_PORT = BY_SERVICE["WINRM"][1].default_tls_port
_MAIL_TLS_PORTS = {protocol.default_tls_port for group in GROUPS for protocol in group.protocols
                   if protocol.kind == "mail" and protocol.tls_service}

TIMED_OUT = "Timed out"
PROTOCOL_ERROR = "Protocol error"
CONNECTION_FAILED = "Connection failed"
MISSING_HELPER = "Missing helper"
CHECK_FAILED = "Check failed"
_FAILED_CHECKS = {TIMED_OUT, PROTOCOL_ERROR, CONNECTION_FAILED, MISSING_HELPER, CHECK_FAILED,
                  "Export query failed", "Listing failed"}


@dataclass
class Share:
    name: str
    service: str
    access: str
    accessible: bool
    port: int = 0  # 0: the service's default port
    title: str = ""  # web page title
    tls: bool | None = None  # FTP and WinRM transport, absent in older results

    @property
    def web(self):
        return self._protocol_kind == "web"

    @property
    def db(self):
        return self._protocol_kind == "db"

    @property
    def mail(self):
        return self._protocol_kind == "mail"

    @property
    def _protocol_kind(self):
        definition = BY_SERVICE.get(self.service)
        return definition[1].kind if definition else "share"

    @property
    def failed(self):
        return self.access in _FAILED_CHECKS

    @property
    def uses_tls(self):
        """Return the transport selected for FTP and WinRM, including older results."""
        if self.tls is not None:
            return self.tls
        # Recover the transport from legacy results where possible.
        if self.service == "FTP":
            return self.access == "Encrypted (FTPS)" or self.port == _FTPS_PORT
        return self.service == "WINRM" and self.port == _WINRM_TLS_PORT

    @property
    def group(self):
        """Return the filter shared by the protocol family and its variants."""
        definition = BY_SERVICE.get(self.service)
        return definition[0].filter_key if definition else self.service

    @property
    def kind(self):
        protocol_kind = self._protocol_kind
        if protocol_kind in {"db", "mail", "service"}:
            return "service"
        return "web" if protocol_kind == "web" and not self.accessible else "share"

    @property
    def display_name(self):
        if self.web or self.kind == "service":
            return f":{self.port or DEFAULT_PORT[self.service]}  {self.title or self.name}"
        if self.failed and not self.name:
            return f":{self.port or DEFAULT_PORT.get(self.service, '')}  {self.title}".rstrip()
        return self.name


@dataclass
class Host:
    ip: str
    name: str = ""
    shares: list = field(default_factory=list)


def summary(shares):
    """Only real shares count as shares: '4 share, 2 web, 1 service'."""
    kinds = [s.kind for s in shares]
    return ", ".join(f"{kinds.count(k)} {i18n.t(k)}" for k in ("share", "web", "service") if k in kinds) \
        or f"0 {i18n.t('share')}"


@lru_cache(maxsize=8192)
def _ip_key(ip):
    """For sorting: valid IPv4 to a number, unresolvable values last."""
    try:
        return (0, int(ipaddress.IPv4Address(ip)))
    except (ipaddress.AddressValueError, ValueError):
        return (1, 0)


@lru_cache(maxsize=8192)
def subnet(ip, length=24):
    """The subnet label an IP belongs to, e.g. '10.0.0.0/24'. Returns ip if not an IP."""
    try:
        return f"{ipaddress.ip_network(f'{ip}/{length}', strict=False).network_address}/{length}"
    except ValueError:
        return ip


def group_by(hosts, length=24):
    """Groups hosts by subnet → [(label, [host,...])] sorted by subnet and IP."""
    groups = {}
    for h in hosts:
        groups.setdefault(subnet(h.ip, length), []).append(h)
    ordered = sorted(groups.items(), key=lambda kv: _ip_key(kv[0].split("/", 1)[0]))
    for _label, members in ordered:
        members.sort(key=lambda h: _ip_key(h.ip))
    return ordered


def _custom_port(s):
    return s.port if s.port and s.port != DEFAULT_PORT.get(s.service) else 0


def address(h, s):
    if s.service == "FTP" and s.uses_tls:
        return f"ftps://{h.ip}:{s.port or _FTPS_PORT}/{quote(s.name.lstrip('/'))}"
    if s.service == "WINRM":
        scheme, default_port = ("https", _WINRM_TLS_PORT) if s.uses_tls else ("http", DEFAULT_PORT[s.service])
        return f"{scheme}://{h.ip}:{s.port or default_port}/wsman"
    if s.kind == "service":
        scheme = "http" if s.service == "ELASTIC" else s.service.lower()
        return f"{scheme}://{h.ip}:{s.port or DEFAULT_PORT[s.service]}"
    # Share names come from the remote host; special characters are encoded.
    return f"{s.service.lower()}://{h.ip}{f':{_custom_port(s)}' if _custom_port(s) else ''}/{quote(s.name.lstrip('/'))}"


def command(h, s):
    if s.service == "FTP" and s.uses_tls:
        return "curl --ssl-reqd " + shlex.quote(address(h, s))
    if s.service == "WINRM":
        return "curl -i " + shlex.quote(address(h, s))
    if s.kind == "service":
        ip, port = shlex.quote(h.ip), s.port or DEFAULT_PORT[s.service]
        if s.mail:
            if s.service == "SMTP" and port != DEFAULT_PORT[s.service]:
                return f"openssl s_client -starttls smtp -crlf -connect {ip}:{port}"
            if BY_SERVICE[s.service][1].tls_service == s.service or port in _MAIL_TLS_PORTS:
                return f"openssl s_client -crlf -connect {ip}:{port}"
            return f"nc -v {ip} {port}"
        return {"RDP": f"xfreerdp3 /v:{ip}:{port}", "MSSQL": f"sqlcmd -S {ip},{port}",
                "MYSQL": f"mysql -h {ip} -P {port} -p", "POSTGRESQL": f"psql -h {ip} -p {port}",
                "MONGODB": f"mongosh --host {ip} --port {port}", "REDIS": f"redis-cli -h {ip} -p {port}",
                "ELASTIC": f"curl -i http://{ip}:{port}/", "VNC": f"vncviewer {ip}::{port}",
                "ISCSI": f"iscsiadm -m discovery -t sendtargets -p {ip}:{port}",
                "LDAP": f"ldapsearch -x -H ldap://{ip}:{port} -s base -b '' namingContexts",
                "LDAPS": f"ldapsearch -x -H ldaps://{ip}:{port} -s base -b '' namingContexts",
                "SNMP": f"snmpwalk -v2c -c public {ip}", "TELNET": f"telnet {ip} {port}"}.get(
                    s.service, f"nmap -Pn -sV -p {port} {ip}")
    if s.service == "SMB":
        port = f" -p {_custom_port(s)}" if _custom_port(s) else ""
        return "smbclient " + shlex.quote(f"//{h.ip}/{s.name}") + port
    if s.service == "NFS":
        return "showmount -e " + shlex.quote(h.ip)
    if s.web:
        return ("curl -ik " if s.service == "HTTPS" else "curl -i ") + shlex.quote(address(h, s))
    if s.service == "RSYNC":
        return "rsync --list-only " + shlex.quote(address(h, s))
    if s.service == "SFTP":
        return "sftp " + (f"-P {_custom_port(s)} " if _custom_port(s) else "") + shlex.quote(h.ip)
    if s.service == "AFP":
        return "gio mount " + shlex.quote(address(h, s))
    if s.service == "S3":
        return f"aws s3 ls --no-sign-request --endpoint-url http://{shlex.quote(h.ip)}:{s.port or DEFAULT_PORT[s.service]}"
    if s.service == "TFTP":
        return "tftp " + shlex.quote(h.ip) + f" {s.port or DEFAULT_PORT[s.service]}"
    return "ftp " + shlex.quote(h.ip) + (f" {_custom_port(s)}" if _custom_port(s) else "")


def filter_results(hosts, services, only_accessible, show_empty=False):
    out = []
    for h in hosts:
        shares = [x for x in h.shares if x.group in services and (x.accessible or not only_accessible)]
        if shares or (show_empty and not only_accessible and not h.shares):
            out.append(Host(h.ip, h.name, shares))
    return out


def search(hosts, query):
    """Keeps hosts/shares matching the text (case-insensitive) across ip, name,
    service, access and title. A host whose ip/name matches keeps all its shares."""
    q = query.strip().lower()
    if not q:
        return hosts
    out = []
    for h in hosts:
        if q in h.ip.lower() or q in h.name.lower():
            out.append(h)
            continue
        kept = [s for s in h.shares
                if q in s.name.lower() or q in s.service.lower()
                or q in s.access.lower() or q in (s.title or "").lower()]
        if kept:
            out.append(Host(h.ip, h.name, kept))
    return out


def save_hosts(hosts, path):
    """Saves a scan to JSON so it can be reopened later (passwords are never in results)."""
    data = {"version": 1,
            "hosts": [{"ip": h.ip, "name": h.name,
                       "shares": [{"name": s.name, "service": s.service, "access": s.access,
                                   "accessible": s.accessible, "port": s.port, "title": s.title, "tls": s.tls}
                                  for s in h.shares]}
                      for h in hosts]}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def load_hosts(path):
    """Reads a scan saved by save_hosts back into Host/Share objects."""
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    hosts = []
    for h in data["hosts"]:
        shares = [Share(s["name"], s["service"], s["access"], bool(s["accessible"]),
                        int(s.get("port", 0)), s.get("title", ""), tls=s.get("tls")) for s in h.get("shares", [])]
        hosts.append(Host(h["ip"], h.get("name", ""), shares))
    return hosts


def export_(hosts, path, fmt):
    rows = [{"ip": h.ip, "name": h.name, "service": s.service,
             "port": str(s.port or DEFAULT_PORT.get(s.service, "")), "share": s.name, "title": s.title,
             "access": s.access, "address": address(h, s)} for h in hosts for s in h.shares]
    if fmt == "JSON":
        with open(path, "w", encoding="utf-8") as f:
            json.dump(rows, f, ensure_ascii=False, indent=2)
        return
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, ["ip", "name", "service", "port", "share", "title", "access", "address"])
        w.writeheader()
        for r in rows:
            # A name from the remote host must not run as a formula in a spreadsheet program.
            w.writerow({k: "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v for k, v in r.items()})
