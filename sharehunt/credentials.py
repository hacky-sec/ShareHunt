"""Per-protocol accounts. Kept in memory only, never written to disk."""
from dataclasses import dataclass, field, replace

from . import i18n

NO_ACCOUNT, SHARED, CUSTOM = "No account", "Shared account", "Custom account"
MODES = (NO_ACCOUNT, SHARED, CUSTOM)
AUTH = ("Automatic", "Kerberos only", "NTLMv2 only")

# (key, extra fields, note). NFS uses no account, so it is not listed.
PROTOCOLS = [
    ("smb", ("domain", "auth"), "When without an account, the guest and anonymous settings in Settings apply."),
    ("ftp", (), "FTP sends the password unencrypted."),
    ("http", (), "The account is sent to every web server found; over HTTP it's unencrypted."),
    ("rsync", (), "Used only on modules that require a password."),
    ("sftp", ("key",), "The account is tried on every SSH server found."),
]


@dataclass
class Account:
    username: str = ""
    password: str = field(default="", repr=False)
    domain: str = ""
    auth: str = AUTH[0]
    key: str = ""  # SSH private key file


class Credentials:
    def __init__(self):
        self.shared = Account()
        self.custom = {p[0]: Account() for p in PROTOCOLS}
        # So the shared account doesn't accidentally go to cleartext protocols, it is on only for SMB.
        self.mode = {p[0]: SHARED if p[0] == "smb" else NO_ACCOUNT for p in PROTOCOLS}

    def account(self, protocol):
        """The account to use; None if no-account should be tried."""
        mode = self.mode.get(protocol, NO_ACCOUNT)
        a = self.custom.get(protocol) if mode == CUSTOM else None
        if mode == SHARED:  # the auth type is protocol-specific even for the shared account
            a = replace(self.shared, auth=self.custom[protocol].auth)
        return a if a and a.username else None

    def error(self):
        """(protocol, message) or None."""
        for p, _extra, _note in PROTOCOLS:
            if self.mode[p] == CUSTOM and not self.custom[p].username:
                return p, "enter a username or choose no account"
            if self.mode[p] == SHARED and p != "smb" and not self.shared.username:
                return p, "shared account is empty"
        return None

    def summary(self):
        a = [f"{p.upper()}: {self.account(p).username}" for p, _e, _n in PROTOCOLS if self.account(p)]
        return i18n.t("Accounts: ") + ", ".join(a) if a else i18n.t("No account, anonymous will be tried")
