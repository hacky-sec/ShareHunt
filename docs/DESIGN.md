# ShareHunt: design notes

## Purpose

See, in a single window, the SMB, NFS and FTP shares (and many other services)
left open on an authorized internal test. A desktop app with its own window on
Ubuntu; it does not run in a browser.

## Approaches

- **Chosen: GTK4/libadwaita desktop app.** Looks native on Ubuntu.
- Terminal UI: works over SSH too, but doesn't give the wanted window feel.
- Web UI: the user did not want it to run in a browser.

## Main window

SoftPerfect Network Scanner layout, top to bottom:

1. Menu: File, Settings, Help
2. IP range field, start scan, credentials, export
3. Filters: per-protocol, only accessible; collapse/expand all
4. Tree table: subnet group → host → its shares. Columns: IP/share, name,
   service, access
5. Status bar: status, host and share counts

Each share row has three icons on the right: open in file manager, copy address,
copy command. There is no separate area at the bottom for them.

## Loading targets from a file

- Targets are read from a `.txt` file.
- Single IP and subnet are supported: `10.0.0.5`, `10.0.0.0/24`
- Targets may be one per line or comma-separated, mixed too.
- Semicolon, space and tab also count as separators.
- Ranges are accepted: `10.0.5.10-50`
- Empty lines and `#` comments are skipped.
- Duplicate targets are taken once.
- An invalid entry does not reject the whole file; it is shown with its line
  number and the valid ones load. The IP range field reads with the same rules.
- Next to the field is a file icon. After selecting, the file name and target
  count are shown; the scan does not start on its own.

Example:

```
# head office
10.0.0.0/24
10.0.1.5, 10.0.1.6
10.0.5.10-50
```

## Settings window

Classic SoftPerfect-style window: category list on the left, compact groups on
the right, Default / Cancel / OK at the bottom.

- General: hosts scanned at once (32), ports scanned at once across all hosts (48),
  ping pre-filter (off), show hosts with no shares (off), export
  format (CSV), interface language (Türkçe default / English)
- SMB, defaults set for the widest compatibility:
  - Ports: 445 and 139, extensible. Tried in order; a share is not listed twice.
  - Windows versions: All (default, SMB1 - 3.1.1), 2008+, 2012+, 2016+. The
    upper bound is always the newest. Settings that narrow coverage are shown in
    the window. SMB 2.0-3.1.1 is tried first, SMB1 only if negotiation fails.
  - Protection: automatic (default), signing required, encryption required
  - Session: provided account, anonymous, guest. Each host uses one listing command
    without separate read checks.
  - Timeout 5 s, retry of an unresponsive connection 1
  - Admin shares (on), printers (off). NTLMv1 is not offered.
- NFS: ports 111 and 2049, timeout 5 s, retry 1, show restricted exports (on),
  highlight public ones (on)
- FTP: ports 21 and 2121, implicit FTPS (editable, default 990), anonymous login (on), timeout 5 s, retry 1.
  When both plain and TLS lists include a port for the same protocol, the plan uses TLS.

Credentials live behind the key icon on the main window; passwords are not
written to disk.

## Extra protocols

- HTTP/HTTPS: ports 80, 8080, 8000, 3000, 5000, 8888 and TLS ports 443, 8443, 9443. Page title and server name,
  open directory listing, WebDAV support. An invalid certificate doesn't stop
  the scan.
- rsync (873): list of modules visible without an account. On by default.
- SFTP (22, 2222): reports the SSH greeting. Off by default.

Web rows: each port is its own row and shows the port and title. The HTTP filter
covers HTTPS. Login pages don't count as shares; the counter reads "4 shares,
2 web" and "only accessible" hides them. The open icon opens the browser on web
rows.

## Database and RDP

- DB: SQL Server 1433, MySQL 3306, PostgreSQL 5432, Oracle 1521, MongoDB 27017,
  Redis 6379, Elasticsearch 9200. A blank port is not scanned.
- RDP: 3389, reports the negotiated security mode.
- MongoDB and Redis check for password-less access. Elasticsearch reports the HTTP response status.
- Not counted as a share; shown as "service" in the counter.

## All protocols

Added: iSCSI 3260, AFP 548, S3/MinIO 9000-9001, TFTP 69, LDAP 389/636 + Global
Catalog (3268 and LDAPS on 3269), VNC 5900–5905, SNMP 161 (public/private/community/manager tried),
Telnet 23, WinRM 5985/5986, POP3 110/995, IMAP 143/993. AFP/S3/TFTP count as
shares; the others as "service". SNMP community-string and TFTP file-name
attempts are opt-in. The main-window filters moved to a wrapping FlowBox,
collapsible behind a "Protocols (n/m)" toggle.

## SMTP

- Ports 25, 587 and SMTPS 465; server name, version, STARTTLS support.
- The open-relay check is off by default; it closes the connection without
  sending mail. No username guessing, no password attempts, no real send.
- Counts as "service".

## Credentials (per protocol)

- SMB and FTP support no account, shared account, and custom account modes.
- SMB uses the shared account by default and supports a domain. FTP defaults to no account.
- Accounts stay in memory only.

## Scan engine — decisions

`sharehunt/protocols.py` defines the port fields, TLS variants, result filters and
probe handlers used by settings and the scan engine. Saved settings keep their existing keys.

The engine was verified only on localhost (127.0.0.1); no real network was
scanned. The tool is for authorized internal tests.

- Concurrency: a thread pool (ThreadPoolExecutor), workers = General > hosts at
  once; a second shared pool scans ports per host (General > ports at once), so
  total threads stay about hosts + ports rather than their product. Results are
  marshalled to GTK with GLib.idle_add.
- Target expansion and DNS run outside GTK. One scan accepts up to 4,096 targets
  and schedules at most one host job per worker at a time. Stop prevents additional
  checks and waits for in-flight operations before reporting completion.
- Discovery: TCP connect to each IP's selected ports. No ping pre-filter (since
  "also try hosts that don't answer ping" defaults on, every host is tried).
- SMB uses smbclient to list shares and labels them as unchecked for read access.
  A supplied password goes through the PASSWD environment variable rather than the command line.
- NFS: showmount -e. Query failures and successful empty export lists have separate statuses.
  Export listing requires the server's MNT service. FTP: ftplib tries anonymous login and a supplied account if configured.
- HTTP/HTTPS: urllib for title, Server header, open directory and WebDAV
  (OPTIONS). HTTP, S3 and Elasticsearch requests disable redirects and environment
  proxies. User-Agent fixed to "sharehunt" (no
  personal data).
- SMTP/POP3/IMAP: banner + STARTTLS/STLS capability; SMTP open relay (opt-in,
  sends no mail). Telnet: banner.
- Password-less DB access checks (Redis PING, Mongo listDatabases) and Elasticsearch HTTP status.
- LDAP anonymous bind (raw socket). SNMP v2c sysDescr and TFTP RRQ over UDP
  (both opt-in). VNC security types, RDP NLA negotiation, WinRM auth methods,
  rsync module list, S3 anonymous bucket listing, AFP DSIGetStatus.

## Language (TR/EN)

`sharehunt/i18n.py`: English source, Turkish dictionary. `t(text)` translates at
display time when the active language is Türkçe; text not in the dictionary
(technical terms: SMB, NFS, public, WinRM… and dynamic parts) is passed through
unchanged. The language is picked from Settings > General > Interface, written to
settings.json, and applied instantly (the main window is rebuilt with `_build()`;
results are kept). Child windows pick up the current language when opened. Default
language is Türkçe.

## Beyond the first release

- Searching for sensitive files inside shares
- IPv6, SMB over QUIC, FTPS listing
- Deeper SMB via nxc (deferred: writes its own DB, slower startup)

## Status (2026-12-23)

Feature-complete v1.0, packaged as a `.deb`, installed, and published to GitHub.
The whole codebase was then translated to English: modules renamed (i18n, targets,
results, settings, credentials, credentials_window, options, window, scanner),
every identifier, comment and UI string in English, with Turkish available at
runtime through the i18n dictionary. Default language stays Türkçe. 90 tests pass;
the three windows were smoke-tested headless under broadway. Verified only on
localhost; no real network has been scanned.
