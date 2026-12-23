"""Scan engine: TCP port discovery + protocol probes.

For authorized internal tests only. No files are written to targets; each
account is tried once per host (to avoid lockouts); passwords are never
written to disk.
"""
import concurrent.futures
import os
import random
import re
import shutil
import socket
import ssl
import struct
import subprocess
import threading

from . import settings
from .results import DATABASES, Host, Share

# Services whose banner is read: they send a line as soon as you connect.
_BANNER = {"SMTP", "SMTPS", "POP3", "POP3S", "IMAP", "IMAPS", "TELNET", "SFTP"}
# Services queried once per host (regardless of port count).
_ONCE = {"SMB", "NFS"}
# Service -> settings section (for timeout and options).
_SECTION = {"SMB": "smb", "NFS": "nfs", "FTP": "ftp", "HTTP": "http", "HTTPS": "http", "RSYNC": "rsync",
            "SFTP": "sftp", "RDP": "rdp", "SMTP": "smtp", "SMTPS": "smtp", "POP3": "pop3", "POP3S": "pop3",
            "IMAP": "imap", "IMAPS": "imap", "LDAP": "ldap", "LDAPS": "ldap", "VNC": "vnc", "WINRM": "winrm",
            "TELNET": "telnet", "SNMP": "snmp", "ISCSI": "iscsi", "AFP": "afp", "S3": "s3", "TFTP": "tftp",
            "MSSQL": "db", "MYSQL": "db", "POSTGRESQL": "db", "ORACLE": "db", "MONGODB": "db",
            "REDIS": "db", "ELASTIC": "db"}
# SMB coverage level -> smbclient "client min protocol".
_SMB_MIN = {4: "NT1", 3: "SMB2", 2: "SMB3", 1: "SMB3_11"}
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def port_plan(cfg):
    """Builds [(service, port, tls, udp)] from enabled protocols; (service,port) not repeated."""
    plan = []

    def add(section, key, service, tls=False, udp=False):
        b = cfg.get(section, {})
        if not b.get("enabled"):
            return
        for p in b.get(key, []):
            try:
                plan.append((service, int(p), tls, udp))
            except (TypeError, ValueError):
                pass

    add("smb", "ports", "SMB")
    add("nfs", "ports", "NFS")
    add("ftp", "ports", "FTP")
    if cfg.get("ftp", {}).get("enabled") and cfg["ftp"].get("ftps"):
        plan.append(("FTP", 990, True, False))  # implicit FTPS
    add("http", "ports", "HTTP")
    add("http", "tls_ports", "HTTPS", tls=True)
    add("rsync", "ports", "RSYNC")
    add("sftp", "ports", "SFTP")
    db = cfg.get("db", {})
    if db.get("enabled"):
        for key, service in (("mssql", "MSSQL"), ("mysql", "MYSQL"), ("postgres", "POSTGRESQL"),
                             ("oracle", "ORACLE"), ("mongo", "MONGODB"), ("redis", "REDIS"),
                             ("elastic", "ELASTIC")):
            for p in db.get(key, []):
                try:
                    plan.append((service, int(p), False, False))
                except (TypeError, ValueError):
                    pass
    add("rdp", "ports", "RDP")
    add("smtp", "ports", "SMTP")
    add("smtp", "tls_ports", "SMTPS", tls=True)
    add("pop3", "ports", "POP3")
    add("pop3", "tls_ports", "POP3S", tls=True)
    add("imap", "ports", "IMAP")
    add("imap", "tls_ports", "IMAPS", tls=True)
    add("ldap", "ports", "LDAP")
    add("ldap", "tls_ports", "LDAPS", tls=True)
    add("ldap", "gc_ports", "LDAP")
    add("vnc", "ports", "VNC")
    add("winrm", "ports", "WINRM")
    add("winrm", "tls_ports", "WINRM", tls=True)
    add("telnet", "ports", "TELNET")
    add("snmp", "ports", "SNMP", udp=True)
    add("iscsi", "ports", "ISCSI")
    add("afp", "ports", "AFP")
    add("s3", "ports", "S3")
    add("tftp", "ports", "TFTP", udp=True)

    seen, unique = set(), []
    for e in plan:
        if (e[0], e[1]) in seen:
            continue
        seen.add((e[0], e[1]))
        unique.append(e)
    return unique


def _find_title(body):
    m = _TITLE_RE.search(body)
    return m.group(1).strip() if m else ""


def _tcp_open(ip, port, timeout, retries=0):
    """True if open. Retries only UNRESPONSIVE (timeout) ports 'retries' times;
    'connection refused' is definitely closed, so no needless waiting."""
    for _ in range(max(0, int(retries)) + 1):
        try:
            with socket.create_connection((ip, int(port)), timeout=timeout):
                return True
        except (TimeoutError, socket.timeout):
            continue  # no response: retry
        except OSError:
            return False  # refused/unreachable: definite
    return False


def _read_banner(ip, port, tls, service, timeout):
    """Connects to the open port, reads the greeting line; reports it as the service."""
    try:
        s = socket.create_connection((ip, int(port)), timeout=timeout)
        s.settimeout(timeout)
        if tls:
            s = ssl._create_unverified_context().wrap_socket(s)
        try:
            data = s.recv(256)
        except OSError:
            data = b""
        try:
            s.close()
        except OSError:
            pass
    except OSError:
        return [Share("", service, "Responding", False, int(port))]
    text = ""
    if data:
        lines = data.decode("latin-1", "replace").splitlines()
        text = (lines[0].strip() if lines else "")[:80]
    return [Share("", service, "Responding", False, int(port), title=text)]


def _resolve_name(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


# --- SNMP v2c (minimal BER) ---
_SYSDESCR = bytes([0x2b, 6, 1, 2, 1, 1, 1, 0])  # 1.3.6.1.2.1.1.1.0 body


def _ber(tag, body):
    n = len(body)
    if n < 128:
        length = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + length + body


def _ber_int(v):
    b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big") if v else b"\x00"
    return _ber(0x02, b)


def _ber_len(data, k):
    """(value, index where the value starts) — short and long form."""
    n = data[k]
    if n < 128:
        return n, k + 1
    nbytes = n & 0x7F
    return int.from_bytes(data[k + 1:k + 1 + nbytes], "big"), k + 1 + nbytes


def _snmp_packet(community):
    oid = _ber(0x06, _SYSDESCR)
    varbind = _ber(0x30, oid + _ber(0x05, b""))      # OID + NULL
    varbinds = _ber(0x30, varbind)
    pdu = _ber(0xA0, _ber_int(1) + _ber_int(0) + _ber_int(0) + varbinds)  # GetRequest
    return _ber(0x30, _ber_int(1) + _ber(0x04, community.encode()) + pdu)  # version v2c=1


def _snmp_sysdescr(data):
    """Extracts the sysDescr text from the response; '' if not found."""
    i = data.find(_SYSDESCR)
    if i < 0:
        return ""
    k = i + len(_SYSDESCR)
    if k < len(data) and data[k] == 0x04:  # OCTET STRING
        ln, start = _ber_len(data, k + 1)
        return data[start:start + ln].decode("latin-1", "replace")
    return ""


class Scan:
    """Scans a list of IPs in the background; reports results via callbacks.

    on_host(Host), on_progress(scanned, total, responded), on_done(stopped)
    callbacks are invoked FROM THE WORKER THREAD; wrap with GLib.idle_add in GTK.
    """

    def __init__(self, ips, cfg, creds, on_host, on_progress, on_done):
        self.ips = list(ips)
        self.settings = cfg
        self.creds = creds
        self.on_host = on_host
        self.on_progress = on_progress
        self.on_done = on_done
        self._stop = threading.Event()
        self._thread = None
        self._port_pool = None  # shared port-scan pool (_run sets it up)

    def start(self):
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()

    def _timeout(self, service):
        section = _SECTION.get(service, "general")
        try:
            return float(self.settings.get(section, {}).get("timeout", 5)) or 5.0
        except (TypeError, ValueError):
            return 5.0

    def _run(self):
        plan = port_plan(self.settings)  # TCP + UDP (SNMP/TFTP) together
        total, scanned, responded = len(self.ips), 0, 0
        workers = max(1, int(self.settings.get("general", {}).get("concurrency", 32) or 1))
        show_empty = bool(self.settings.get("general", {}).get("show_empty", False))
        # One shared pool for port scanning: total threads stay ≈ workers + port_concurrency
        # (a separate pool per host would reach workers×port_concurrency).
        self._port_pool = concurrent.futures.ThreadPoolExecutor(max_workers=self._port_workers())
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
        try:
            futures = {ex.submit(self._host, ip, plan): ip for ip in self.ips}
            for f in concurrent.futures.as_completed(futures):
                if self._stop.is_set():
                    break
                scanned += 1
                try:
                    h = f.result()
                except Exception:
                    h = None
                if h and (h.shares or show_empty):
                    if h.shares:
                        responded += 1
                    self.on_host(h)
                self.on_progress(scanned, total, responded)
        finally:
            ex.shutdown(wait=False, cancel_futures=True)
            self._port_pool.shutdown(wait=False, cancel_futures=True)
        self.on_done(self._stop.is_set())

    def _port_workers(self):
        try:
            return max(1, int(self.settings.get("general", {}).get("port_concurrency", 48) or 1))
        except (TypeError, ValueError):
            return 48

    def _retries(self, service):
        section = _SECTION.get(service, "general")
        try:
            return max(0, int(self.settings.get(section, {}).get("retries", 0)))
        except (TypeError, ValueError):
            return 0

    def _alive(self, ip):
        """One ICMP echo via the system ping; True if it replies. No ping binary -> treat as alive."""
        if not shutil.which("ping"):
            return True
        try:
            r = subprocess.run(["ping", "-n", "-c", "1", "-W", "1", ip],
                               capture_output=True, timeout=4)
            return r.returncode == 0
        except Exception:
            return True

    def _throttle(self):
        """Stealth pacing: wait delay (± jitter) ms before touching the next host.
        Uses the stop event so a running scan can still be cancelled during the wait."""
        g = self.settings.get("general", {})
        delay, jitter = g.get("delay", 0) or 0, g.get("jitter", 0) or 0
        if delay or jitter:
            self._stop.wait(max(0.0, (delay + random.uniform(-jitter, jitter)) / 1000.0))

    def _host(self, ip, plan):
        done, shares = set(), []
        if self._stop.is_set():
            return Host(ip)
        self._throttle()
        # Ping sweep is opt-in (off by default): no ICMP is sent unless the user enables it,
        # so a host that blocks or ignores ICMP is still port-scanned.
        if self.settings.get("general", {}).get("ping_first") and not self._alive(ip):
            return Host(ip)
        tcp = [e for e in plan if not e[3]]
        udp = [e for e in plan if e[3]]

        def _try(e):  # tries one TCP port; (service, port, tls) if open, else None
            service, port, tls, _udp = e
            if self._stop.is_set():
                return None
            return (service, port, tls) if _tcp_open(ip, port, self._timeout(service), self._retries(service)) else None

        # TCP port-scan phase: parallel in the shared pool (the real bottleneck is waiting on
        # closed/filtered ports). Without a pool (direct test call) it runs serially.
        if self._port_pool is not None and len(tcp) > 1:
            result = list(self._port_pool.map(_try, tcp))  # map keeps plan order
        else:
            result = [_try(e) for e in tcp]
        open_ = [s for s in result if s]

        # TCP enumeration phase: SERIALLY per host (the lockout-avoiding "once per host" rule).
        for service, port, tls in open_:
            if self._stop.is_set():
                break
            if service in _ONCE:
                if service in done:
                    continue
                done.add(service)
            try:
                shares += self._enum(ip, service, port, tls)
            except Exception:
                shares.append(Share("", service, "Responding", False, int(port)))

        # UDP (SNMP/TFTP): connectionless; a result is added only if it responds.
        for service, port, _tls, _udp in udp:
            if self._stop.is_set():
                break
            try:
                shares += self._enum_udp(ip, service, port)
            except Exception:
                pass
        return Host(ip, _resolve_name(ip) if shares else "", shares)

    def _enum_udp(self, ip, service, port):
        if service == "SNMP":
            return self._snmp(ip, port)
        if service == "TFTP":
            return self._tftp(ip, port)
        return []

    def _snmp(self, ip, port):
        """Tries the selected community strings; a response = readable with that string (v2c)."""
        snmp = self.settings.get("snmp", {})
        names = [c for c in ("public", "private", "community", "manager") if snmp.get(c, True)]
        timeout = self._timeout("SNMP")
        for c in names:
            if self._stop.is_set():
                break
            resp = self._snmp_get(ip, port, c, timeout)
            if resp is not None:
                desc = resp if snmp.get("sysdescr", True) else ""
                title = (c + (" · " + desc if desc else ""))[:80]
                return [Share("", "SNMP", "Readable via community", True, int(port), title=title)]
        return []

    def _tftp(self, ip, port):
        """If RRQ gets a reply, TFTP is alive; if DATA comes back, a file is readable."""
        tftp, timeout = self.settings.get("tftp", {}), self._timeout("TFTP")
        probe = "sharehunt-probe.bin"
        candidates = (["startup-config", "running-config", "pxelinux.0"] if tftp.get("files", False) else []) + [probe]
        alive = False
        for name in candidates:
            if self._stop.is_set():
                break
            op = self._tftp_rrq(ip, port, name, timeout)
            if op is None:
                continue
            alive = True
            if op == 3 and name != probe:  # DATA: file readable
                return [Share(name, "TFTP", "File readable", True, int(port))]
        return [Share("", "TFTP", "Responding", True, int(port))] if alive else []

    @staticmethod
    def _tftp_rrq(ip, port, name, timeout):
        """Sends RRQ; returns the reply opcode (3=DATA, 5=ERROR) or None."""
        packet = struct.pack(">H", 1) + name.encode() + b"\x00octet\x00"
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(timeout)
            s.sendto(packet, (ip, int(port)))
            data, _ = s.recvfrom(516)
        except OSError:
            return None
        finally:
            if s is not None:
                s.close()
        return struct.unpack(">H", data[:2])[0] if len(data) >= 2 else None

    @staticmethod
    def _snmp_get(ip, port, community, timeout):
        """sysDescr text (if a response arrives, may be empty) or None (no response)."""
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(timeout)
            s.sendto(_snmp_packet(community), (ip, int(port)))
            data, _ = s.recvfrom(2048)
        except OSError:
            return None
        finally:
            if s is not None:
                s.close()
        return _snmp_sysdescr(data)

    def _enum(self, ip, service, port, tls):
        if service == "SMB":
            return self._smb(ip, port)
        if service == "NFS":
            return self._nfs(ip, port)
        if service == "FTP":
            return self._ftp(ip, port, tls)
        if service in ("HTTP", "HTTPS"):
            return self._http(ip, port, tls)
        if service in DATABASES:
            return self._db(ip, service, port)
        if service in ("LDAP", "LDAPS"):
            return self._ldap(ip, port, tls)
        if service in ("SMTP", "SMTPS"):
            return self._smtp(ip, port, tls)
        if service in ("POP3", "POP3S", "IMAP", "IMAPS"):
            return self._mail(ip, port, tls, service)
        if service == "VNC":
            return self._vnc(ip, port)
        if service == "RDP":
            return self._rdp(ip, port)
        if service == "WINRM":
            return self._winrm(ip, port, tls)
        if service == "RSYNC":
            return self._rsync(ip, port)
        if service == "S3":
            return self._s3(ip, port)
        if service == "AFP":
            return self._afp(ip, port)
        if service in _BANNER:
            return _read_banner(ip, port, tls, service, self._timeout(service))
        return [Share("", service, "Responding", False, int(port))]

    def _db(self, ip, service, port):
        """Password-less access check (if enabled): Redis, Elasticsearch, MongoDB."""
        if self.settings.get("db", {}).get("no_password", True):
            timeout = self._timeout(service)
            if service == "REDIS":
                return self._redis(ip, port, timeout)
            if service == "ELASTIC":
                return self._elastic(ip, port, timeout)
            if service == "MONGODB":
                return self._mongo(ip, port, timeout)
        return [Share("", service, "Responding", False, int(port))]

    def _redis(self, ip, port, timeout):
        try:
            s = socket.create_connection((ip, int(port)), timeout=timeout)
            s.settimeout(timeout)
            s.sendall(b"PING\r\n")
            data = s.recv(128)
            s.close()
        except OSError:
            return [Share("", "REDIS", "Responding", False, int(port))]
        t = data.decode("latin-1", "replace")
        if t.startswith("+PONG"):
            return [Share("", "REDIS", "No password", True, int(port))]
        if "NOAUTH" in t or "WRONGPASS" in t or "auth" in t.lower():
            return [Share("", "REDIS", "Password required", False, int(port))]
        return [Share("", "REDIS", "Responding", False, int(port))]

    def _elastic(self, ip, port, timeout):
        import urllib.error
        import urllib.request
        req = urllib.request.Request("http://%s:%s/" % (ip, int(port)), headers={"User-Agent": "sharehunt"})
        try:
            r = urllib.request.urlopen(req, timeout=timeout)
            r.read(200)
            r.close()
            return [Share("", "ELASTIC", "No password", True, int(port))]
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                return [Share("", "ELASTIC", "Password required", False, int(port))]
            return [Share("", "ELASTIC", "Responding", False, int(port))]
        except OSError:
            return [Share("", "ELASTIC", "Responding", False, int(port))]

    @staticmethod
    def _bson(doc):
        body = b""
        for k, v in doc.items():
            name = k.encode() + b"\x00"
            if isinstance(v, int):
                body += b"\x10" + name + struct.pack("<i", v)
            else:
                val = v.encode() + b"\x00"
                body += b"\x02" + name + struct.pack("<i", len(val)) + val
        body += b"\x00"
        return struct.pack("<i", 4 + len(body)) + body

    def _mongo(self, ip, port, timeout):
        # listDatabases via OP_MSG: "Password required" if auth is demanded, "No password" if it lists.
        doc = self._bson({"listDatabases": 1, "$db": "admin"})
        payload = struct.pack("<i", 0) + b"\x00" + doc
        msg = struct.pack("<iiii", 16 + len(payload), 1, 0, 2013) + payload
        try:
            s = socket.create_connection((ip, int(port)), timeout=timeout)
            s.settimeout(timeout)
            s.sendall(msg)
            data = s.recv(4096)
            s.close()
        except OSError:
            return [Share("", "MONGODB", "Responding", False, int(port))]
        low = data.lower()
        if b"requires authentication" in low or b"unauthorized" in low:
            return [Share("", "MONGODB", "Password required", False, int(port))]
        if b"databases" in low or b"totalsize" in low:
            return [Share("", "MONGODB", "No password", True, int(port))]
        return [Share("", "MONGODB", "Responding", False, int(port))]

    # Anonymous simple bind (LDAPv3): msgID 1, name "", [0] "" — well-known 14-byte request.
    _LDAP_BIND = bytes.fromhex("300c020101600702010304008000")

    @staticmethod
    def _ldap_result(data):
        """BindResponse resultCode (0=success) or None."""
        i = data.find(b"\x61")  # [APPLICATION 1] BindResponse
        if 0 <= i and data[i + 2:i + 4] == b"\x0a\x01":  # ENUMERATED resultCode
            return data[i + 4]
        return None

    def _ldap(self, ip, port, tls):
        service = "LDAPS" if tls else "LDAP"
        if not self.settings.get("ldap", {}).get("anonymous", True):
            return [Share("", service, "Responding", False, int(port))]
        timeout = self._timeout(service)
        try:
            s = socket.create_connection((ip, int(port)), timeout=timeout)
            s.settimeout(timeout)
            if tls:
                s = ssl._create_unverified_context().wrap_socket(s)
            s.sendall(self._LDAP_BIND)
            data = s.recv(256)
            s.close()
        except OSError:
            return [Share("", service, "Responding", False, int(port))]
        rc = self._ldap_result(data)
        if rc == 0:
            return [Share("", service, "Anonymous bind", True, int(port))]
        if rc is not None:
            return [Share("", service, "Anonymous bind denied", False, int(port))]
        return [Share("", service, "Responding", False, int(port))]

    @staticmethod
    def _recv(s):
        try:
            return s.recv(1024).decode("latin-1", "replace")
        except OSError:
            return ""

    def _smtp(self, ip, port, tls):
        smtp = self.settings.get("smtp", {})
        timeout = self._timeout("SMTP")
        service = "SMTPS" if tls else "SMTP"
        banner, features, relay = "", [], False
        s = None
        try:
            s = socket.create_connection((ip, int(port)), timeout=timeout)
            s.settimeout(timeout)
            if tls:
                s = ssl._create_unverified_context().wrap_socket(s)
            banner = self._recv(s).strip()
            s.sendall(b"EHLO sharehunt.local\r\n")
            ehlo = self._recv(s)
            if smtp.get("starttls", True) and "STARTTLS" in ehlo.upper():
                features.append("STARTTLS")
            if smtp.get("relay", False):
                relay = self._smtp_relay(s)
            try:
                s.sendall(b"QUIT\r\n")
            except OSError:
                pass
        except OSError:
            if s is not None:
                s.close()
            return [Share("", service, "Responding", False, int(port))]
        finally:
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        title = banner[:80] if smtp.get("version", True) else ""
        if features:
            title = (title + " · " + ", ".join(features)).strip(" ·")
        if relay:
            return [Share("", service, "Open relay", True, int(port), title=title)]
        return [Share("", service, "Responding", False, int(port), title=title)]

    def _smtp_relay(self, s):
        """Is relaying to an external domain accepted via MAIL FROM/RCPT TO (NO DATA IS SENT)."""
        try:
            s.sendall(b"MAIL FROM:<probe@example.com>\r\n")
            if not self._recv(s).startswith("250"):
                return False
            s.sendall(b"RCPT TO:<probe@example.net>\r\n")
            reply = self._recv(s)
            s.sendall(b"RSET\r\n")
            self._recv(s)
            return reply[:3] in ("250", "251")
        except OSError:
            return False

    def _mail(self, ip, port, tls, service):
        """POP3/IMAP: version from the greeting, STLS/STARTTLS support from CAPA/CAPABILITY."""
        pop3 = service in ("POP3", "POP3S")
        section = self.settings.get("pop3" if pop3 else "imap", {})
        timeout = self._timeout(service)
        banner, caps = "", ""
        s = None
        try:
            s = socket.create_connection((ip, int(port)), timeout=timeout)
            s.settimeout(timeout)
            if tls:
                s = ssl._create_unverified_context().wrap_socket(s)
            banner = self._recv(s).strip()
            if not tls:
                s.sendall(b"CAPA\r\n" if pop3 else b"a1 CAPABILITY\r\n")
                caps = self._recv(s)
            try:
                s.sendall(b"QUIT\r\n" if pop3 else b"a2 LOGOUT\r\n")
            except OSError:
                pass
        except OSError:
            if s is not None:
                s.close()
            return [Share("", service, "Responding", False, int(port))]
        finally:
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        title = banner[:80] if section.get("version", True) else ""
        wanted = "STLS" if pop3 else "STARTTLS"
        cfg_on = section.get("stls", True) if pop3 else section.get("starttls", True)
        if cfg_on and wanted in caps.upper():
            title = (title + " · " + wanted).strip(" ·")
        return [Share("", service, "Responding", False, int(port), title=title)]

    def _s3(self, ip, port):
        """S3/MinIO: is anonymous GET / listing open (ListBucketResult) or is it denied."""
        import urllib.error
        import urllib.request
        timeout = self._timeout("S3")
        req = urllib.request.Request("http://%s:%s/" % (ip, int(port)), headers={"User-Agent": "sharehunt"})
        try:
            r = urllib.request.urlopen(req, timeout=timeout)
            body = r.read(2048).decode("latin-1", "replace")
            server = r.headers.get("Server", "")
            r.close()
        except urllib.error.HTTPError as e:
            body = ""
            try:
                body = e.read(1024).decode("latin-1", "replace")
            except Exception:
                pass
            if "AccessDenied" in body or e.code in (401, 403):
                return [Share("", "S3", "Access denied", False, int(port))]
            return [Share("", "S3", "Responding", False, int(port))]
        except OSError:
            return [Share("", "S3", "Responding", False, int(port))]
        if "ListBucketResult" in body or "ListAllMyBucketsResult" in body:
            return [Share("", "S3", "Anonymous listing", True, int(port), title=server[:80])]
        return [Share("", "S3", "Responding", False, int(port), title=server[:80])]

    # DSI GetStatus: flags=0(request) command=3 requestID=1, remaining length fields 0.
    _AFP_GETSTATUS = bytes.fromhex("00030001000000000000000000000000")

    def _afp(self, ip, port):
        """AFP DSIGetStatus: reads the server name and AFP versions (no credentials needed)."""
        timeout = self._timeout("AFP")
        s = None
        try:
            s = socket.create_connection((ip, int(port)), timeout=timeout)
            s.settimeout(timeout)
            s.sendall(self._AFP_GETSTATUS)
            data = s.recv(1024)
        except OSError:
            return [Share("", "AFP", "Responding", False, int(port))]
        finally:
            if s is not None:
                s.close()
        # Use the first meaningful readable ASCII run in the response as the title.
        text = re.sub(rb"[^\x20-\x7e]+", b" ", data[16:]).decode("latin-1", "replace").strip()
        title = text[:80]
        return [Share("", "AFP", "Responding", False, int(port), title=title)]

    def _vnc(self, ip, port):
        """RFB handshake: security type 1 (None) → no-auth access."""
        vnc = self.settings.get("vnc", {})
        timeout = self._timeout("VNC")
        s = None
        try:
            s = socket.create_connection((ip, int(port)), timeout=timeout)
            s.settimeout(timeout)
            hello = s.recv(12)  # "RFB 003.008\n"
            if not hello.startswith(b"RFB"):
                return [Share("", "VNC", "Responding", False, int(port))]
            s.sendall(hello)
            n = s.recv(1)
            types = s.recv(n[0]) if n and n[0] else b""
        except OSError:
            return [Share("", "VNC", "Responding", False, int(port))]
        finally:
            if s is not None:
                s.close()
        version = hello.decode("latin-1", "replace").strip()
        title = version if vnc.get("method", True) else ""
        if vnc.get("no_password", True) and 1 in types:
            return [Share("", "VNC", "No-auth access", True, int(port), title=title)]
        if types:
            return [Share("", "VNC", "Password required", False, int(port), title=title)]
        return [Share("", "VNC", "Responding", False, int(port), title=title)]

    # X.224 Connection Request + RDP Negotiation (SSL|HYBRID requested)
    _RDP_CR = bytes.fromhex("030000130ee00000000000010008000300000000")

    def _rdp(self, ip, port):
        rdp = self.settings.get("rdp", {})
        timeout = self._timeout("RDP")
        s = None
        try:
            s = socket.create_connection((ip, int(port)), timeout=timeout)
            s.settimeout(timeout)
            s.sendall(self._RDP_CR)
            data = s.recv(64)
        except OSError:
            return [Share("", "RDP", "Responding", False, int(port))]
        finally:
            if s is not None:
                s.close()
        if not rdp.get("nla", True):
            return [Share("", "RDP", "Responding", False, int(port))]
        i = data.find(b"\x02\x00\x08\x00")  # RDP_NEG_RSP header
        if 0 <= i and i + 8 <= len(data):
            chosen = int.from_bytes(data[i + 4:i + 8], "little")
            if chosen & 0x02:
                return [Share("", "RDP", "NLA required", False, int(port))]
            if chosen & 0x01:
                return [Share("", "RDP", "TLS, no NLA", False, int(port))]
            return [Share("", "RDP", "Unencrypted RDP", True, int(port))]
        return [Share("", "RDP", "Responding", False, int(port))]

    def _winrm(self, ip, port, tls):
        winrm = self.settings.get("winrm", {})
        timeout = self._timeout("WINRM")
        s = None
        try:
            s = socket.create_connection((ip, int(port)), timeout=timeout)
            s.settimeout(timeout)
            if tls:
                s = ssl._create_unverified_context().wrap_socket(s)
            req = ("POST /wsman HTTP/1.1\r\nHost: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" % ip)
            s.sendall(req.encode())
            data = s.recv(2048).decode("latin-1", "replace")
        except OSError:
            return [Share("", "WINRM", "Responding", False, int(port))]
        finally:
            if s is not None:
                s.close()
        status = data.split("\r\n", 1)[0]
        methods = []
        if winrm.get("method", True):
            for line in data.split("\r\n"):
                if line.lower().startswith("www-authenticate:"):
                    methods.append(line.split(":", 1)[1].strip())
        title = "; ".join(methods)[:80]
        if " 401" in status:
            return [Share("", "WINRM", "Authentication required", False, int(port), title=title)]
        return [Share("", "WINRM", "Responding", False, int(port), title=title)]

    def _smb(self, ip, port):
        if not shutil.which("smbclient"):
            return [Share("", "SMB", "Port open (smbclient missing)", False, int(port))]
        smb, timeout = self.settings.get("smb", {}), self._timeout("SMB")
        level = settings.SMB_COVERAGE.get(smb.get("min_version"), 4)
        minp = _SMB_MIN.get(level, "NT1")
        # One session type per host: account > anonymous > guest (least lockout/trace).
        cred_arg, env = None, None
        account = self.creds.account("smb") if self.creds else None
        if account and smb.get("account", True) and getattr(account, "username", ""):
            name = f"{account.domain}\\{account.username}" if account.domain else account.username
            # Password via the PASSWD env var, not the command line (not visible in ps, not written to disk).
            cred_arg = ["-U", name]
            env = {**os.environ, "PASSWD": account.password}
        elif smb.get("anonymous", True):
            cred_arg = ["-N"]
        elif smb.get("guest", True):
            cred_arg = ["-U", "guest", "-N"]
        else:
            return [Share("", "SMB", "Session not tried (anonymous and guest off)", False, int(port))]
        protections = []
        if smb.get("protection") == "Signing required":
            protections.append("--option=client signing=required")
        elif smb.get("protection") == "Encryption required":
            protections.append("--option=client smb encrypt=required")
        common = ["-t", str(int(timeout)), "-p", str(int(port)), "--option=client min protocol=%s" % minp] + protections
        try:
            r = subprocess.run(["smbclient", "-g"] + cred_arg + ["-L", "//%s" % ip] + common,
                               capture_output=True, text=True, timeout=timeout + 6, env=env)
        except Exception:
            return [Share("", "SMB", "Responding", False, int(port))]
        shares = []
        for line in r.stdout.splitlines():
            parts = line.split("|")
            if len(parts) < 2:
                continue
            typ, name = parts[0], parts[1]
            if typ not in ("Disk", "Printer"):
                continue
            if typ == "Printer" and not smb.get("printers", False):
                continue
            if name.endswith("$") and not smb.get("admin_shares", True):
                continue
            can_read = self._smb_read(ip, name, cred_arg, common, timeout, env)
            shares.append(Share(name, "SMB", "Read" if can_read else "Denied", can_read, int(port)))
        if not shares:
            return [Share("", "SMB", "Listing failed", False, int(port), title="Session required")]
        return shares

    def _smb_read(self, ip, name, cred_arg, common, timeout, env=None):
        # Read-only test: 'ls'. NOTHING is written to the target.
        try:
            r = subprocess.run(["smbclient", "-g"] + cred_arg + ["//%s/%s" % (ip, name), "-c", "ls"] + common,
                               capture_output=True, text=True, timeout=timeout + 6, env=env)
            return r.returncode == 0
        except Exception:
            return False

    def _nfs(self, ip, port):
        if not shutil.which("showmount"):
            return [Share("", "NFS", "Port open (showmount missing)", False, int(port))]
        timeout, nfs = self._timeout("NFS"), self.settings.get("nfs", {})
        try:
            r = subprocess.run(["showmount", "-e", ip], capture_output=True, text=True, timeout=timeout + 4)
        except Exception:
            return [Share("", "NFS", "Responding", False, int(port))]
        shares = []
        for line in r.stdout.splitlines():
            if line.startswith("Export list"):
                continue
            p = line.split()
            if not p:
                continue
            path, cl = p[0], " ".join(p[1:])
            anyone = ("*" in cl) or (cl == "") or ("everyone" in cl.lower())
            if not anyone and not nfs.get("restricted", True):
                continue
            # highlight: mark a public export in green (if off, just list it)
            highlighted = anyone and nfs.get("highlight", True)
            shares.append(Share(path, "NFS", "Public" if anyone else cl, highlighted, int(port)))
        return shares or [Share("", "NFS", "No exports", False, int(port))]

    def _rsync(self, ip, port):
        """Lists rsync daemon modules (shares visible without an account)."""
        timeout = self._timeout("RSYNC")
        rsync = self.settings.get("rsync", {})
        s = None
        try:
            s = socket.create_connection((ip, int(port)), timeout=timeout)
            s.settimeout(timeout)
            hello = self._recv(s).strip()
            if not hello.startswith("@RSYNCD"):
                return [Share("", "RSYNC", "Responding", False, int(port))]
            if not rsync.get("modules", True):
                return [Share("", "RSYNC", "Responding", False, int(port), title=hello[:80])]
            s.sendall((hello + "\n").encode())  # agree on the same version
            s.sendall(b"\n")                     # empty module = ask for the list
            listing = ""
            for _ in range(8):
                chunk = self._recv(s)
                if not chunk:
                    break
                listing += chunk
                if "@RSYNCD: EXIT" in chunk:
                    break
        except OSError:
            return [Share("", "RSYNC", "Responding", False, int(port))]
        finally:
            if s is not None:
                s.close()
        shares = []
        for line in listing.splitlines():
            line = line.strip()
            if not line or line.startswith("@RSYNCD"):
                continue
            name = line.split("\t")[0].split()[0]
            shares.append(Share(name, "RSYNC", "Listable", True, int(port), title=hello[:80]))
        return shares or [Share("", "RSYNC", "Responding", False, int(port), title=hello[:80])]

    def _ftp(self, ip, port, tls=False):
        if tls:  # implicit FTPS (990): encrypted, only its presence is reported
            timeout = self._timeout("FTP")
            s = None
            try:
                s = socket.create_connection((ip, int(port)), timeout=timeout)
                s.settimeout(timeout)
                s = ssl._create_unverified_context().wrap_socket(s)
                banner = self._recv(s).strip()[:80]
            except OSError:
                return [Share("", "FTP", "Responding", False, int(port))]
            finally:
                if s is not None:
                    s.close()
            return [Share("/", "FTP", "Encrypted (FTPS)", False, int(port), title=banner)]
        import ftplib
        ftp, timeout = self.settings.get("ftp", {}), self._timeout("FTP")
        attempts = []
        if ftp.get("anonymous", True):
            attempts.append(("anonymous", "anonymous@example.com"))
        account = self.creds.account("ftp") if self.creds else None
        if account and getattr(account, "username", ""):
            attempts.append((account.username, account.password))
        banner = ""
        for user, pw in attempts:
            if self._stop.is_set():
                break
            f = None
            try:
                f = ftplib.FTP()
                f.connect(ip, int(port), timeout=timeout)
                welcome = f.getwelcome() or ""
                banner = (welcome.splitlines()[0] if welcome else "")[:80]
                f.set_pasv(ftp.get("passive", True))
                f.login(user, pw)
                f.quit()
                access = "Anonymous" if user == "anonymous" else "Login: %s" % user
                return [Share("/", "FTP", access, True, int(port), title=banner)]
            except ftplib.error_perm:
                try:
                    f.close()
                except Exception:
                    pass
                continue
            except Exception:
                break
        return [Share("/", "FTP", "Account required", False, int(port), title=banner)]

    def _http(self, ip, port, tls):
        import urllib.error
        import urllib.request
        service = "HTTPS" if tls else "HTTP"
        timeout, hcfg = self._timeout(service), self.settings.get("http", {})
        url = "%s://%s:%s/" % ("https" if tls else "http", ip, int(port))
        ctx = None
        if tls:
            ctx = ssl.create_default_context()
            if hcfg.get("cert", True):
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None  # don't follow redirects

        handlers = [_NoRedirect()]
        if ctx is not None:
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        opener = urllib.request.build_opener(*handlers)
        req = urllib.request.Request(url, method="GET", headers={"User-Agent": "sharehunt"})
        body, server, code = "", "", 0
        try:
            r = opener.open(req, timeout=timeout)
            body = r.read(20000).decode("utf-8", "replace")
            server = r.headers.get("Server", "") or ""
            code = getattr(r, "status", 0) or r.getcode()
            r.close()
        except urllib.error.HTTPError as e:
            code = e.code
            server = (e.headers.get("Server", "") if e.headers else "") or ""
            try:
                body = e.read(20000).decode("utf-8", "replace")
            except Exception:
                body = ""
        except Exception:
            return [Share("/", service, "Responding", False, int(port))]
        title = (_find_title(body) or server or "")[:80]
        gl = body.lower()
        listing = hcfg.get("listing", True) and ("index of /" in gl or ">parent directory<" in gl
                                                 or 'id="indexlist"' in gl or "directory listing for" in gl)
        webdav = hcfg.get("webdav", True) and self._webdav(opener, url, timeout)
        if listing:
            access, ok = "Open directory", True
        elif webdav:
            access, ok = "WebDAV open", True
        else:
            access, ok = ("HTTP %s" % code if code else "Responding"), False
        return [Share("/", service, access, ok, int(port), title=title)]

    def _webdav(self, opener, url, timeout):
        import urllib.request
        req = urllib.request.Request(url, method="OPTIONS", headers={"User-Agent": "sharehunt"})
        try:
            r = opener.open(req, timeout=timeout)
            dav = bool(r.headers.get("DAV"))
            r.close()
            return dav
        except Exception:
            return False
