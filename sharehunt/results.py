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
_FILTER = {"HTTPS": "HTTP", "SMTPS": "SMTP", "POP3S": "POP3", "IMAPS": "IMAP", "LDAPS": "LDAP"}


@dataclass
class Share:
    name: str
    service: str
    access: str
    accessible: bool
    port: int = 0  # 0: the service's default port
    title: str = ""  # web page title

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
    def group(self):
        """Maps the encrypted variant and every database onto the main filter."""
        return "DB" if self.db else _FILTER.get(self.service, self.service)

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


SAMPLE = [
    Host("10.0.0.12", "FS01", [Share("Muhasebe", "SMB", "Read", True), Share("Yedek", "SMB", "Read", True),
                               Share("Yonetim", "SMB", "Denied", False)]),
    Host("10.0.0.20", "nas", [Share("/export/ortak", "NFS", "Public", True),
                              Share("/export/db", "NFS", "Limited to 10.0.0.5", False),
                              Share("/", "FTP", "Anonymous", True),
                              Share("/", "HTTP", "Login page", False, 80, "Synology DiskStation"),
                              Share("/yedekler", "HTTP", "Open directory", True, 8080),
                              Share("/", "HTTPS", "Login page", False, 443, "Synology DiskStation")]),
    Host("10.0.0.31", "yazici-3", [Share("/", "FTP", "Anonymous", True)]),
    Host("10.0.0.40", "DB01", [Share("", "MSSQL", "Password required", False, 1433, "SQL Server 2019"),
                               Share("", "REDIS", "No password", True, 6379, "Redis 6.2"),
                               Share("", "RDP", "NLA required", False, 3389, "DB01.sirket.local")]),
    Host("10.0.0.41", "db02", [Share("", "MYSQL", "Password required", False, 3306, "MySQL 8.0.36"),
                               Share("", "POSTGRESQL", "Password required", False, 5432, "PostgreSQL")]),
    Host("10.0.0.50", "MAIL01", [Share("", "SMTP", "Open relay", True, 25, "Microsoft Exchange"),
                                 Share("", "SMTP", "Account required", False, 587, "Microsoft Exchange"),
                                 Share("", "SMTPS", "Account required", False, 465, "Microsoft Exchange"),
                                 Share("", "POP3", "STLS supported", False, 110, "Dovecot"),
                                 Share("", "IMAP", "STARTTLS supported", False, 143, "Dovecot")]),
    Host("10.0.5.21", "depo", [Share("/sanal-makineler", "ISCSI", "Target open (no CHAP)", True, 3260, "iqn.2000-01.com.synology"),
                               Share("Ortak", "AFP", "Guest access", True, 548),
                               Share("yedekler", "S3", "Public bucket", True, 9000, "MinIO"),
                               Share("/boot", "TFTP", "Responding", True, 69)]),
    Host("10.0.0.10", "DC01", [Share("", "LDAP", "Anonymous bind", True, 389, "sirket.local"),
                               Share("", "LDAPS", "Account required", False, 636, "sirket.local")]),
    Host("10.0.5.60", "kamera-2", [Share("", "VNC", "No-password screen", True, 5900, "RealVNC"),
                                   Share("", "TELNET", "Open banner", True, 23, "BusyBox"),
                                   Share("", "SNMP", "Readable via public", True, 161, "HP LaserJet")]),
    Host("10.0.0.15", "WIN11-01", [Share("", "WINRM", "Negotiate; Basic off", False, 5985, "Windows 11")]),
]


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
    if s.kind == "service":
        scheme = "http" if s.service == "ELASTIC" else s.service.lower()
        return f"{scheme}://{h.ip}:{s.port or DEFAULT_PORT[s.service]}"
    # Share names come from the remote host; special characters are encoded.
    return f"{s.service.lower()}://{h.ip}{f':{_custom_port(s)}' if _custom_port(s) else ''}/{quote(s.name.lstrip('/'))}"


def command(h, s):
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
                "SNMP": f"snmpwalk -v2c -c public {ip}", "TELNET": f"telnet {ip} {port}",
                "WINRM": f"curl -i http://{ip}:{port}/wsman"}.get(s.service, f"nmap -Pn -sV -p {port} {ip}")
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


def filter_results(hosts, services, only_accessible):
    out = []
    for h in hosts:
        shares = [x for x in h.shares if x.group in services and (x.accessible or not only_accessible)]
        if shares:
            out.append(Host(h.ip, h.name, shares))
    return out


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
