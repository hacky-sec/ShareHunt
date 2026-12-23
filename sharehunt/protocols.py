"""Protocol catalog shared by settings, scan planning, dispatch, and results."""
from dataclasses import dataclass


@dataclass(frozen=True)
class PortList:
    key: str
    label: str
    defaults: tuple[int, ...]
    tls: bool = False
    toggle: str | None = None


@dataclass(frozen=True)
class Protocol:
    service: str
    ports: tuple[PortList, ...]
    handler: str | None = None
    kind: str = "share"
    tls_service: str | None = None
    udp: bool = False
    once_per_host: bool = False
    extra_args: tuple[str, ...] = ()
    check_option: str | None = None
    primary_port: int | None = None
    tls_only_ports: tuple[int, ...] = ()

    @property
    def default_port(self):
        return self.primary_port or self.ports[0].defaults[0]

    @property
    def default_tls_port(self):
        return next((item.defaults[0] for item in self.ports if item.tls), None)


@dataclass(frozen=True)
class ProtocolGroup:
    section: str
    title: str
    icon: str
    protocols: tuple[Protocol, ...]
    enabled: bool = True

    @property
    def filter_key(self):
        return self.section.upper()


def _ports(*defaults, key="ports", label="Ports", tls=False, toggle=None):
    return PortList(key, label, defaults, tls, toggle)


_GC_TLS_PORT = 3269

# Catalog order is scan order. Settings keep their own page order.
GROUPS = (
    ProtocolGroup("smb", "SMB", "network-workgroup-symbolic", (
        Protocol("SMB", (_ports(445, 139),), "smb", once_per_host=True),
    )),
    ProtocolGroup("nfs", "NFS", "network-server-symbolic", (
        Protocol("NFS", (_ports(111, 2049),), "nfs", once_per_host=True, primary_port=2049),
    )),
    ProtocolGroup("ftp", "FTP", "folder-remote-symbolic", (
        Protocol("FTP", (_ports(21, 2121, label="FTP ports"),
                         _ports(990, key="ftps_ports", label="Implicit FTPS ports", tls=True, toggle="ftps")),
                 "ftp", extra_args=("tls",)),
    )),
    ProtocolGroup("http", "HTTP", "network-wired-symbolic", (
        Protocol("HTTP", (_ports(80, 8080, 8000, 3000, 5000, 8888, label="HTTP ports"),
                          _ports(443, 8443, 9443, key="tls_ports", label="HTTPS ports", tls=True)),
                 "http", kind="web", tls_service="HTTPS", extra_args=("tls",)),
    )),
    ProtocolGroup("rsync", "rsync", "view-refresh-symbolic", (
        Protocol("RSYNC", (_ports(873),), "rsync"),
    )),
    ProtocolGroup("sftp", "SFTP", "channel-secure-symbolic", (
        Protocol("SFTP", (_ports(22, 2222),), "banner", extra_args=("tls", "service")),
    ), enabled=False),
    ProtocolGroup("db", "DB", "drive-harddisk-symbolic", (
        Protocol("MSSQL", (_ports(1433, key="mssql", label="SQL Server"),), kind="db"),
        Protocol("MYSQL", (_ports(3306, key="mysql", label="MySQL / MariaDB"),), kind="db"),
        Protocol("POSTGRESQL", (_ports(5432, key="postgres", label="PostgreSQL"),), kind="db"),
        Protocol("ORACLE", (_ports(1521, key="oracle", label="Oracle"),), kind="db"),
        Protocol("MONGODB", (_ports(27017, key="mongo", label="MongoDB"),),
                 "mongo", kind="db", extra_args=("timeout",), check_option="no_password"),
        Protocol("REDIS", (_ports(6379, key="redis", label="Redis"),),
                 "redis", kind="db", extra_args=("timeout",), check_option="no_password"),
        Protocol("ELASTIC", (_ports(9200, key="elastic", label="Elasticsearch"),),
                 "elastic", kind="db", extra_args=("timeout",), check_option="no_password"),
    )),
    ProtocolGroup("rdp", "RDP", "video-display-symbolic", (
        Protocol("RDP", (_ports(3389),), "rdp", kind="service"),
    )),
    ProtocolGroup("smtp", "SMTP", "mail-unread-symbolic", (
        Protocol("SMTP", (_ports(25, 587, label="SMTP ports"),
                          _ports(465, key="tls_ports", label="SMTPS ports", tls=True)),
                 "smtp", kind="mail", tls_service="SMTPS", extra_args=("tls",)),
    )),
    ProtocolGroup("pop3", "POP3", "mail-unread-symbolic", (
        Protocol("POP3", (_ports(110, label="POP3 ports"),
                          _ports(995, key="tls_ports", label="POP3S ports", tls=True)),
                 "mail", kind="mail", tls_service="POP3S", extra_args=("tls", "service")),
    )),
    ProtocolGroup("imap", "IMAP", "mail-unread-symbolic", (
        Protocol("IMAP", (_ports(143, label="IMAP ports"),
                          _ports(993, key="tls_ports", label="IMAPS ports", tls=True)),
                 "mail", kind="mail", tls_service="IMAPS", extra_args=("tls", "service")),
    )),
    ProtocolGroup("ldap", "LDAP", "system-users-symbolic", (
        Protocol("LDAP", (_ports(389, label="LDAP ports"),
                          _ports(636, key="tls_ports", label="LDAPS ports", tls=True),
                          _ports(3268, _GC_TLS_PORT, key="gc_ports", label="Global Catalog")),
                 "ldap", kind="service", tls_service="LDAPS", extra_args=("tls",), tls_only_ports=(_GC_TLS_PORT,)),
    )),
    ProtocolGroup("vnc", "VNC", "video-display-symbolic", (
        Protocol("VNC", (_ports(5900, 5901, 5902, 5903, 5904, 5905),), "vnc", kind="service"),
    )),
    ProtocolGroup("winrm", "WinRM", "system-run-symbolic", (
        Protocol("WINRM", (_ports(5985, label="HTTP port"),
                           _ports(5986, key="tls_ports", label="HTTPS port", tls=True)),
                 "winrm", kind="service", extra_args=("tls",)),
    )),
    ProtocolGroup("telnet", "Telnet", "utilities-terminal-symbolic", (
        Protocol("TELNET", (_ports(23, 2323),), "banner", kind="service",
                 extra_args=("tls", "service"), check_option="banner"),
    )),
    ProtocolGroup("snmp", "SNMP", "network-wired-symbolic", (
        Protocol("SNMP", (_ports(161, label="Ports (UDP)"),), "snmp", kind="service", udp=True),
    ), enabled=False),
    ProtocolGroup("iscsi", "iSCSI", "drive-multidisk-symbolic", (
        Protocol("ISCSI", (_ports(3260),), kind="service"),
    )),
    ProtocolGroup("afp", "AFP", "folder-remote-symbolic", (
        Protocol("AFP", (_ports(548),), "afp"),
    )),
    ProtocolGroup("s3", "S3 / MinIO", "network-server-symbolic", (
        Protocol("S3", (_ports(9000, 9001),), "s3"),
    )),
    ProtocolGroup("tftp", "TFTP", "folder-download-symbolic", (
        Protocol("TFTP", (_ports(69, label="Ports (UDP)"),), "tftp", udp=True),
    ), enabled=False),
)

GROUP_BY_SECTION = {group.section: group for group in GROUPS}
BY_SERVICE = {}
DEFAULT_PORT = {}
for group in GROUPS:
    for protocol in group.protocols:
        BY_SERVICE[protocol.service] = (group, protocol)
        DEFAULT_PORT[protocol.service] = protocol.default_port
        if protocol.tls_service:
            BY_SERVICE[protocol.tls_service] = (group, protocol)
            DEFAULT_PORT[protocol.tls_service] = protocol.default_tls_port


def port_plan(cfg):
    """Build one (service, port, tls, udp) entry per enabled protocol family and port."""
    unique = {}
    for group in GROUPS:
        options = cfg.get(group.section, {})
        if not options.get("enabled"):
            continue
        for protocol in group.protocols:
            for item in protocol.ports:
                if item.toggle and not options.get(item.toggle):
                    continue
                # Older settings can enable FTPS without specifying its port list.
                for value in options.get(item.key, item.defaults if item.toggle else ()):
                    try:
                        port = int(value)
                    except (TypeError, ValueError):
                        continue
                    tls = item.tls or port in protocol.tls_only_ports
                    service = protocol.tls_service if tls and protocol.tls_service else protocol.service
                    key = (protocol.service, port)
                    if key not in unique or tls:
                        unique[key] = (service, port, tls, protocol.udp)
    return list(unique.values())
