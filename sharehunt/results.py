"""Result records, address/command generation and export."""
import csv
import ipaddress
import json
import shlex
from dataclasses import dataclass, field
from urllib.parse import quote

from . import i18n


DEFAULT_PORT = {"SMB": 445, "NFS": 2049, "FTP": 21, "HTTP": 80, "HTTPS": 443, "RSYNC": 873, "SFTP": 22,
                "RDP": 3389, "SMTP": 25, "SMTPS": 465, "MSSQL": 1433, "MYSQL": 3306, "POSTGRESQL": 5432, "ORACLE": 1521,
                "MONGODB": 27017, "REDIS": 6379, "ELASTIC": 9200,
                "ISCSI": 3260, "AFP": 548, "S3": 9000, "TFTP": 69, "LDAP": 389, "LDAPS": 636, "VNC": 5900,
                "SNMP": 161, "TELNET": 23, "WINRM": 5985, "POP3": 110, "POP3S": 995, "IMAP": 143, "IMAPS": 993}
DATABASES = {"MSSQL", "MYSQL", "POSTGRESQL", "ORACLE", "MONGODB", "REDIS", "ELASTIC"}
MAIL = {"SMTP", "SMTPS", "POP3", "POP3S", "IMAP", "IMAPS"}
# Protocols counted as a "service", not a share, and not opened via the file manager.
SERVICES = DATABASES | MAIL | {"RDP", "VNC", "ISCSI", "LDAP", "LDAPS", "SNMP", "TELNET", "WINRM"}
# Encrypted variant -> main filter.
TLS_VARIANTS = {"HTTPS": "HTTP", "SMTPS": "SMTP", "POP3S": "POP3", "IMAPS": "IMAP", "LDAPS": "LDAP"}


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
        return self.service in ("HTTP", "HTTPS")

    @property
    def db(self):
        return self.service in DATABASES

    @property
    def mail(self):
        return self.service in MAIL

    @property
    def uses_tls(self):
        """Return the transport selected for FTP and WinRM, including older results."""
        if self.tls is not None:
            return self.tls
        # Recover the transport from legacy results where possible.
        if self.service == "FTP":
            return self.access == "Encrypted (FTPS)" or self.port == 990
        return self.service == "WINRM" and self.port == 5986

    @property
    def group(self):
        """Maps the encrypted variant and every database onto the main filter."""
        return "DB" if self.db else TLS_VARIANTS.get(self.service, self.service)

    @property
    def kind(self):
        if self.service in SERVICES:
            return "service"
        return "web" if self.web and not self.accessible else "share"

    @property
    def display_name(self):
        if self.web or self.kind == "service":
            return f":{self.port or DEFAULT_PORT[self.service]}  {self.title or self.name}"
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


def _ip_key(ip):
    """For sorting: valid IPv4 to a number, unresolvable values last."""
    try:
        return (0, int(ipaddress.IPv4Address(ip)))
    except (ipaddress.AddressValueError, ValueError):
        return (1, 0)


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
        return f"ftps://{h.ip}:{s.port or 990}/{quote(s.name.lstrip('/'))}"
    if s.service == "WINRM":
        scheme, default_port = ("https", 5986) if s.uses_tls else ("http", 5985)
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
            if s.service == "SMTP" and port != 25:
                return f"openssl s_client -starttls smtp -crlf -connect {ip}:{port}"
            if s.service.endswith("S") or port in (465, 993, 995):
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
        return f"aws s3 ls --no-sign-request --endpoint-url http://{shlex.quote(h.ip)}:{s.port or 9000}"
    if s.service == "TFTP":
        return "tftp " + shlex.quote(h.ip) + f" {s.port or 69}"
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
