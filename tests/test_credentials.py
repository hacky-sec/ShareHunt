import pytest

from sharehunt import i18n, settings
from sharehunt.credentials import CUSTOM, NO_ACCOUNT, SHARED, Account, Credentials, scan_account


@pytest.fixture(autouse=True)
def _english():
    i18n.set_language("English")
    yield
    i18n.set_language("Türkçe")


def test_shared_account_goes_only_to_smb_by_default():
    c = Credentials()
    assert c.account("smb") is None and c.error() is None
    c.shared = Account("svc", "secret")
    assert c.account("smb").username == "svc"
    assert [c.account(p) for p in ("ftp", "http", "rsync", "sftp", "nfs")] == [None] * 5
    assert c.summary() == "Accounts: SMB: svc"


def test_custom_account_overrides_shared():
    c = Credentials()
    c.shared, c.custom["ftp"], c.mode["ftp"] = Account("svc"), Account("ftpuser"), CUSTOM
    assert c.account("ftp").username == "ftpuser"
    c.mode["ftp"] = SHARED
    assert c.account("ftp").username == "svc"
    c.mode["ftp"] = c.mode["smb"] = NO_ACCOUNT
    assert c.summary() == "No account, anonymous will be tried"


def test_missing_account_is_reported():
    c = Credentials()
    c.mode["ftp"] = CUSTOM
    assert c.error()[0] == "ftp"
    c.mode["ftp"] = SHARED
    assert c.error() == ("ftp", "shared account is empty")


def test_password_not_printed():
    assert "secret" not in repr(Account("a", "secret"))


def test_shared_smb_account_keeps_domain():
    c = Credentials()
    c.shared = Account("svc", "secret", "SIRKET")
    a = c.account("smb")
    assert (a.username, a.domain) == ("svc", "SIRKET")


def test_scan_account_matches_protocol_and_transport():
    cfg = settings.defaults()
    c = Credentials()
    c.shared = Account("shared")
    c.custom["ftp"], c.mode["ftp"] = Account("ftpuser"), CUSTOM

    assert scan_account(cfg, c, "SMB") is c.shared
    assert scan_account(cfg, c, "FTP") is c.custom["ftp"]
    assert scan_account(cfg, c, "FTP", tls=True) is None
    assert scan_account(cfg, c, "HTTP") is None
    cfg["smb"]["account"] = False
    assert scan_account(cfg, c, "SMB") is None
