# ShareHunt

A GTK4 / libadwaita desktop scanner for **authorized internal penetration tests**.
Point it at an IP range and it lists the open and accessible **shares and services**
across the network — SMB, NFS, FTP, HTTP, databases, and more — in one window,
without running a dozen separate commands.

> ⚠️ **Use only on networks you are authorized to test.** ShareHunt is a reconnaissance
> tool for internal security assessments. See [Responsible use](#responsible-use).

![Main window](screenshots/01-main.png)

---

## Features

- **One pass, many protocols** — discovers 20 protocols on a single IP, subnet, range or host list.
- **Accessibility, not just presence** — tells you *Read / Public / Anonymous / Open relay /
  No-password*, not merely "port open".
- **Per-protocol settings** — ports, timeouts, retries and protocol-specific options,
  each on its own page.
- **Credentials for SMB and FTP** — one shared account, then per protocol choose
  *No auth / Shared / Custom*. Passwords are never written to disk.
- **Maximum Windows compatibility** — SMB negotiates SMB1 → 3.1.1, so it talks to
  everything from Windows Server 2003 to Server 2025.
- **Turkish & English UI** — switch live in Settings.
- **Export** — results to CSV or JSON.
- **Safe defaults** — never writes files to targets. Noisy checks (SMTP open-relay,
  SNMP, TFTP) are opt-in.

## Protocols

| Category | Protocols |
|---|---|
| **File shares** | SMB, NFS, FTP/FTPS, rsync, SFTP, AFP, S3 / MinIO, TFTP |
| **Web** | HTTP, HTTPS (title, Server, open directory, WebDAV) |
| **Databases** | MS SQL, MySQL, PostgreSQL, Oracle, MongoDB, Redis, Elasticsearch |
| **Remote / directory** | RDP, VNC, WinRM, LDAP, Telnet, SNMP, iSCSI |
| **Mail** | SMTP, POP3, IMAP |

## Screenshots

| Settings (per protocol) | Credentials (per protocol) |
|---|---|
| ![Settings](screenshots/02-settings-smb.png) | ![Credentials](screenshots/03-credentials.png) |

## Install (Debian / Ubuntu)

```bash
sudo apt install ./sharehunt_1.1.3_all.deb
```

This installs the `sharehunt` command and a **ShareHunt** entry in your application menu.
Core dependencies (`python3-gi`, GTK 4.10 or later, libadwaita) are pulled in automatically; the scan
engine recommends `smbclient` and `nfs-common`.

Then launch it from the menu, or:

```bash
sharehunt
```

## Usage

1. Type one or more targets in **IP range** — single IPs, subnets (`10.0.0.0/24`),
   ranges (`10.0.5.10-50`) or hostnames, separated by commas or new lines.
   The folder icon loads targets from a `.txt` file. Each scan accepts up to 4,096 targets,
   counting distinct IPs from ranges and hostnames before DNS resolution.
2. (Optional) Open **Settings** to enable/disable protocols and tune ports/timeouts,
   and the **key icon** to set credentials.
3. Click **Start scan** to review the targets, protocol ports, and any configured accounts.
   Confirm in the preview to start. Results stream into the table as hosts respond. **Stop**
   prevents new work and returns to **Start scan** once active checks have ended.
4. Use **Only accessible** to hide login pages and denied/empty results, expand a host
   to see its shares, and the row icons to open a share in the file manager, copy its
   address, or copy a ready-made command.
   On a subnet row, use **Actions → Shares** to expand or collapse the results under
   all its hosts at once. The same options are in the subnet's right-click menu.
   Checks that fail report a timeout, protocol error, connection failure, or missing helper.
   An unanswered TCP discovery attempt does not create a service row.
5. Export from the toolbar (CSV / JSON).

The protocol filter row (the **Protocols (19/19)** chip) collapses by default to keep the
table roomy; click it to toggle individual protocols in the results view.

## How it works

ShareHunt is a thin, honest GUI over well-understood techniques — no magic, no exploits:

- **Discovery** connects to each selected TCP port (it does not rely on ICMP ping, so hosts
  that ignore ping are still probed); unanswered ports are retried once.
- **SMB** uses one `smbclient` listing command per host. Returned shares are marked
  *Listed (read access unchecked)*.
- **NFS** reads exports with `showmount` and flags world-readable ones.
- **FTP / HTTP / mail** read banners, detect anonymous login, open directories, WebDAV and
  STARTTLS/STLS.
- **Databases** check for passwordless access in Redis and MongoDB and report HTTP status for Elasticsearch.
- **HTTP-based checks** connect directly to the selected address, with redirects and environment proxies disabled.
- **LDAP / SNMP / VNC / RDP / WinRM / rsync / S3 / AFP** run light, read-only protocol probes
  (anonymous bind, community strings, auth-less screens, NLA requirement, listable modules,
  anonymous bucket listing, server identity).

The full design and the per-protocol decisions are in
[`docs/DESIGN.md`](docs/DESIGN.md).

### Safety model

- No files are ever written to a target.
- Passwords live only in memory and are cleared when the app closes.
- Checks that leave noticeable traces (**SMTP open-relay test, SNMP, TFTP**) are **off by default**.

## Build from source

Requires Python 3.10+, PyGObject, GTK 4.10 or later, and libadwaita.

```bash
# run the tests
python3 -m pytest -q

# run without installing
PYTHONPATH=. python3 -m sharehunt

# build the .deb (needs dpkg-deb + fakeroot)
./packaging/build-deb.sh
```

## Responsible use

ShareHunt is intended for security professionals testing systems **they own or are explicitly
authorized to assess**. Scanning networks or services without permission may be illegal in your
jurisdiction. You are responsible for how you use it. The authors provide it as-is, with no
warranty, and accept no liability for misuse or damage.

## License

MIT — see [LICENSE](LICENSE).
